//! Rustberg - Apache Iceberg REST Catalog Server
//!
//! The command line: flags and configuration become an [`App`] and a listener.

// `[[bin]]` is a crate of its own, which the attribute on `lib.rs` does not reach.
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use rustberg::auth::{ApiKeyBuilder, Auditor};
use rustberg::server::{ServerConfig, TlsConfig};
use rustberg::{App, start_server};
use std::path::PathBuf;
use std::sync::Arc;

/// Rustberg - Apache Iceberg REST Catalog
#[derive(Parser)]
#[command(name = "rustberg")]
#[command(version, about, long_about = None)]
struct Cli {
    /// Path to configuration file (TOML)
    #[arg(short, long, env = "RUSTBERG_CONFIG")]
    config: Option<PathBuf>,

    /// Server bind address (default: 0.0.0.0, every interface)
    //
    // No `default_value`, deliberately: clap cannot tell "not passed" from
    // "passed the default", so a default here silently outranks the
    // configuration file. The default is applied in `bind_address` instead —
    // and this stays a `//` comment, because a doc comment on a clap field is
    // what the user reads in `--help`, where an argument about clap's internals
    // is noise.
    #[arg(long, env = "RUSTBERG_HOST")]
    host: Option<String>,

    /// Server bind port
    #[arg(short, long, env = "RUSTBERG_PORT")]
    port: Option<u16>,

    /// Warehouse location for table storage
    #[arg(short, long, env = "RUSTBERG_WAREHOUSE")]
    warehouse: Option<String>,

    /// Where the catalog database lives: `file:///path`, `postgres://…`, or
    /// `memory://`.
    ///
    /// `file://` is an embedded redb file — one process, since redb holds an
    /// exclusive lock. `postgres://` is what multiple replicas share. Never an
    /// object-store URL: that is the *warehouse*, which is a separate setting.
    ///
    /// Required unless supplied in a config file or running with --dev.
    #[arg(long, env = "RUSTBERG_CATALOG_URL")]
    catalog_url: Option<String>,

    /// The operator's tenant: whose callers administer policy, and where a
    /// credential that names no tenant belongs (default: "default")
    #[arg(short, long, env = "RUSTBERG_TENANT_ID")]
    tenant_id: Option<String>,

    /// Disable authentication (NOT RECOMMENDED - for development only)
    /// Authentication is enabled by default for security.
    #[arg(long, env = "RUSTBERG_NO_AUTH")]
    no_auth: bool,

    /// Development mode: allows --no-auth, wildcard CORS origins and an
    /// ephemeral catalog, and generates a self-signed certificate when none is
    /// given
    #[arg(long, env = "RUSTBERG_DEV")]
    dev: bool,

    /// Log level, or a full filter such as `rustberg=debug,hyper=warn`
    /// (default: info)
    #[arg(long, env = "RUST_LOG")]
    log_level: Option<String>,

    // =========================================================================
    // TLS Configuration
    // =========================================================================
    /// Path to TLS certificate file (PEM format)
    #[arg(long, env = "RUSTBERG_TLS_CERT")]
    tls_cert: Option<String>,

    /// Path to TLS private key file (PEM format)
    #[arg(long, env = "RUSTBERG_TLS_KEY")]
    tls_key: Option<String>,

    /// Serve plain HTTP, because something in front of this server terminates
    /// TLS. Overrides a certificate named in the configuration file
    #[arg(long, env = "RUSTBERG_INSECURE_HTTP")]
    insecure_http: bool,

    /// Seconds to keep serving after SIGTERM, before draining.
    ///
    /// Zero — the default — drains immediately, which is right wherever nothing
    /// is routing to this process but whoever started it. Behind a load
    /// balancer it is not: taking an instance out of rotation takes time to
    /// propagate, and requests that arrive in that window are refused. Set it to
    /// a few seconds there. Ignored on Ctrl+C.
    #[arg(long, env = "RUSTBERG_SHUTDOWN_DELAY")]
    shutdown_delay: Option<u64>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new API key
    GenerateKey {
        /// Name for the API key
        #[arg(short, long)]
        name: String,

        /// Tenant ID for the key
        #[arg(short, long, default_value = "default")]
        tenant: String,

        /// Roles to assign (comma-separated)
        #[arg(short, long, default_value = "reader,writer")]
        roles: String,

        /// Description of the key
        #[arg(short, long)]
        description: Option<String>,
    },

    /// Generate a self-signed TLS certificate for development
    #[cfg(feature = "tls")]
    GenerateCert {
        /// Common name for the certificate
        #[arg(short, long, default_value = "localhost")]
        common_name: String,

        /// Output directory for cert and key files
        #[arg(short, long, default_value = ".")]
        output_dir: String,
    },

    /// Generate a sample configuration file
    GenerateConfig {
        /// Output file path, which must not exist yet (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Probe a running server's /ready endpoint and exit non-zero if it is not
    /// serving
    ///
    /// This exists so a container can check itself. The published image is
    /// distroless — no shell and no curl — so a HEALTHCHECK has to be the
    /// binary that is already there.
    Healthcheck {
        /// Full URL to probe. Defaults to this server's own address on
        /// localhost, taken from --port or the config file.
        #[arg(long)]
        url: Option<String>,
    },

    /// Measure the numbers this project claims, the way CI measures them
    Bench {
        /// Number of iterations
        #[arg(short, long, default_value = "10")]
        iterations: u32,
    },
}

/// Stack of the thread everything but a request runs on.
const STACK: usize = 8 * 1024 * 1024;

/// Runs [`run`] on a thread of its own rather than the process's first one.
///
/// Cedar asks how much stack is left before it checks or evaluates a policy. In
/// a musl build, which the image and the Linux releases are, the first thread
/// reports only what it has touched so far, and a policy read at startup is
/// refused for want of a stack that is there.
fn main() {
    let program = std::thread::Builder::new()
        .name("main".to_string())
        .stack_size(STACK)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("start the async runtime")
                .block_on(run());
        })
        .expect("start the main thread");
    // The panic hook has already said what happened.
    if program.join().is_err() {
        std::process::exit(101);
    }
}

async fn run() {
    let mut cli = Cli::parse();

    // The configuration file is read *before* logging is initialised, because
    // `[logging]` lives in it and a subscriber cannot be replaced once it is
    // installed. So the outcome is held and reported one step later — the two
    // lines below are the only place in this binary where something happens
    // before there is anywhere to log it.
    let loaded_config = cli.config.as_ref().map(|path| {
        (
            path.clone(),
            rustberg::config::RustbergConfig::from_file(path),
        )
    });

    let logging = loaded_config
        .as_ref()
        .and_then(|(_, result)| result.as_ref().ok())
        .map(|config| config.logging.clone())
        .unwrap_or_default();

    // `bench` builds and tears down twenty applications to time a cold start,
    // and each of them logs the same handful of startup lines. At the default
    // level that buries the table the command exists to print under several
    // hundred lines of its own scaffolding. `--log-level` still wins, for
    // debugging the harness itself.
    let level = match (&cli.log_level, &cli.command) {
        (Some(level), _) => level.as_str(),
        (None, Some(Commands::Bench { .. })) => "error",
        (None, _) => logging.level.as_str(),
    };
    init_logging(&logging, level);

    let file_config = match loaded_config {
        None => None,
        Some((path, Ok(config))) => {
            tracing::info!(path = %path.display(), "Loaded configuration from file");
            Some(config)
        }
        Some((path, Err(e))) => {
            tracing::error!(error = %e, path = %path.display(), "Failed to load configuration file");
            std::process::exit(1);
        }
    };

    // Object-store configuration, before any catalog opens. A `FileIO` captures
    // these when it is built, so setting them afterwards would configure nothing
    // that had already started.
    if let Some(config) = file_config.as_ref() {
        match config.storage.resolved_properties() {
            Ok(props) if props.is_empty() => {}
            Ok(props) => {
                let keys: Vec<&String> = props.keys().collect();
                // Names only. A value here can be an access key.
                tracing::info!(properties = ?keys, "Configured object storage");
                rustberg::catalog::file_io::set_storage_properties(props);
            }
            Err(e) => {
                tracing::error!("❌ Failed to start: {e}");
                std::process::exit(1);
            }
        }
    }

    // Handle subcommands
    if let Some(command) = cli.command.take() {
        match command {
            Commands::GenerateKey {
                name,
                tenant,
                roles,
                description,
            } => {
                generate_api_key(&name, &tenant, &roles, description.as_deref());
                return;
            }
            #[cfg(feature = "tls")]
            Commands::GenerateCert {
                common_name,
                output_dir,
            } => {
                generate_certificate(&common_name, &output_dir);
                return;
            }
            Commands::GenerateConfig { output } => {
                generate_config(output.as_deref());
                return;
            }
            Commands::Healthcheck { url } => {
                let (host, port) =
                    bind_address(cli.host.as_deref(), cli.port, file_config.as_ref());
                // Whatever this server was told to serve is what is probed, so
                // the check cannot disagree with the server it is checking.
                let plain = matches!(
                    transport(&cli.tls(), file_config.as_ref().map(|c| &c.tls), cli.dev),
                    Ok(Transport::Plain)
                );
                run_healthcheck(url.as_deref(), &quickstart_base_url(&host, port, !plain)).await;
                return;
            }
            Commands::Bench { iterations } => {
                run_benchmarks(iterations).await;
                return;
            }
        }
    }

    let settings = match settings(&cli, file_config.as_ref()) {
        Ok(settings) => settings,
        Err(e) => {
            tracing::error!("❌ Failed to start: {e}");
            std::process::exit(1);
        }
    };
    if cli.dev {
        tracing::warn!("⚠️  Development mode: security requirements relaxed");
        if settings.catalog_url.is_none() {
            tracing::warn!("⚠️  Ephemeral catalog: discarded on shutdown");
        }
    }
    let Settings {
        host,
        port,
        tenant_id,
        catalog_url,
        transport,
    } = settings;
    let tls_config = match transport {
        Transport::Plain => {
            tracing::warn!(
                "⚠️  Serving plain HTTP: credentials cross the network in the clear unless \
                 something in front of this server terminates TLS."
            );
            None
        }
        Transport::Certificate(config) => Some(config),
        Transport::SelfSigned => Some(self_signed(&host)),
    };

    // A CloudEvent per table change, when `[events]` is configured. Started
    // before the app so a misconfigured token stops startup, not delivery.
    let events = match file_config.as_ref().and_then(|c| c.events.as_ref()) {
        Some(config) => match rustberg::events::Events::spawn(config) {
            Ok(events) => {
                tracing::info!(url = %config.url, "posting a CloudEvent for every table change");
                Some(events)
            }
            Err(e) => {
                tracing::error!("{e}");
                std::process::exit(1);
            }
        },
        None => None,
    };

    let mut builder = App::builder()
        .with_default_tenant_id(&tenant_id)
        .with_auditor(build_auditor(file_config.as_ref().map(|c| &c.audit)))
        // `[rate_limit]`'s defaults hold with or without a file to write it in.
        .with_rate_limit_config(
            (&file_config
                .as_ref()
                .map(|c| c.rate_limit.clone())
                .unwrap_or_default())
                .into(),
        )
        .with_mounts(build_mounts(file_config.as_ref()).await);
    if let Some(events) = events {
        builder = builder.with_events(events);
    }
    if let Some(ref url) = catalog_url {
        builder = builder.with_catalog_url(url);
    }
    builder = apply_config(builder, file_config.as_ref(), cli.warehouse.as_deref());

    if cli.no_auth {
        tracing::warn!("⚠️  Authentication DISABLED via --no-auth - NOT SUITABLE FOR PRODUCTION!");
        tracing::warn!("⚠️  Any client can read and change everything without credentials.");
        builder = builder.with_open_access();
    } else {
        let auth = file_config.as_ref().map(|c| &c.server.auth);
        let mut keys = auth.map(configured_keys).unwrap_or_default();
        if let Some(auth) = auth {
            builder = apply_auth(builder, auth);
        }
        // With nothing to authenticate against, every request would be a `401`.
        if keys.is_empty() && auth.is_none_or(|auth| auth.jwt.is_none()) {
            let persistent = catalog_url.as_deref().is_some_and(|url| url != "memory://");
            // The address about to be served, so the printed `curl` can be pasted.
            let base = quickstart_base_url(&host, port, tls_config.is_some());
            keys.push(bootstrap_admin_key(&tenant_id, persistent, &base));
        }
        builder = builder.with_api_keys(keys);
    }

    let app = match builder.build().await {
        Ok(app) => app,
        Err(e) => {
            tracing::error!("❌ Failed to start: {e}");
            std::process::exit(1);
        }
    };

    let server_config = ServerConfig {
        host,
        port,
        tls: tls_config,
        // Zero unless the operator asked for one, which is right everywhere
        // nothing is routing to this process but whoever started it. See
        // `server::wait_for_shutdown` for the deployment that needs it.
        shutdown_delay: std::time::Duration::from_secs(cli.shutdown_delay.unwrap_or_else(|| {
            file_config
                .as_ref()
                .map_or(0, |c| c.server.shutdown_delay_seconds)
        })),
    };

    // Start the server
    let served = start_server(app.clone().into_router(), server_config).await;
    // Whatever ended it: files still being deleted, events still queued and an
    // open database do not depend on why the server stopped.
    app.shutdown().await;
    if let Err(e) = served {
        tracing::error!("Server error: {}", e);
        std::process::exit(1);
    }
}

/// What the command line says about TLS.
struct TlsFlags {
    cert: Option<String>,
    key: Option<String>,
    insecure_http: bool,
}

impl Cli {
    fn tls(&self) -> TlsFlags {
        TlsFlags {
            cert: self.tls_cert.clone(),
            key: self.tls_key.clone(),
            insecure_http: self.insecure_http,
        }
    }
}

/// Everything that decides whether this server may start, and where it listens:
/// the flags, then the file, then the defaults.
#[derive(Debug)]
struct Settings {
    host: String,
    port: u16,
    tenant_id: String,
    /// `None` only under `--dev`: an ephemeral catalog.
    catalog_url: Option<String>,
    transport: Transport,
}

/// Resolves [`Settings`], or says what has to be written down first.
///
/// One function without side effects, so the commands and configuration files
/// in the documentation are tested against the refusals an operator meets.
fn settings(
    cli: &Cli,
    file: Option<&rustberg::config::RustbergConfig>,
) -> Result<Settings, String> {
    if !cli.dev {
        if file.is_some_and(|f| f.server.cors.allowed_origins.iter().any(|o| o == "*")) {
            return Err(
                "server.cors.allowed_origins = [\"*\"] is allowed only with --dev. Name the \
                 origins, for example [\"https://dashboard.example.com\"]."
                    .to_string(),
            );
        }
        if cli.no_auth {
            return Err("--no-auth is allowed only with --dev".to_string());
        }
    }

    let catalog_url = cli
        .catalog_url
        .clone()
        .or_else(|| file.and_then(|f| f.storage.catalog_url.clone()));
    let warehouse = cli
        .warehouse
        .as_ref()
        .or_else(|| file.and_then(|f| f.storage.warehouse_location.as_ref()));
    // Defaulting either to a temporary directory would lose the operator's
    // tables on the next restart, so only `--dev` may.
    if !cli.dev {
        if catalog_url.is_none() {
            return Err(
                "no catalog location. Set --catalog-url or [storage] catalog_url, for \
                 example file:///var/lib/rustberg/data. --dev uses one that is discarded on \
                 shutdown."
                    .to_string(),
            );
        }
        if warehouse.is_none() {
            return Err("no warehouse location. Set --warehouse or [storage] \
                 warehouse_location, for example s3://my-bucket/warehouse. --dev uses a \
                 temporary directory."
                .to_string());
        }
    }

    let (host, port) = bind_address(cli.host.as_deref(), cli.port, file);
    Ok(Settings {
        host,
        port,
        tenant_id: cli
            .tenant_id
            .clone()
            .or_else(|| file.and_then(|f| f.server.tenant_id.clone()))
            .unwrap_or_else(|| DEFAULT_TENANT.to_string()),
        catalog_url,
        transport: transport(&cli.tls(), file.map(|f| &f.tls), cli.dev)?,
    })
}

/// How this server is reached.
#[derive(Debug)]
enum Transport {
    Plain,
    Certificate(TlsConfig),
    /// A certificate made up at startup, which only `--dev` allows.
    SelfSigned,
}

/// Decides between HTTPS and HTTP: the flags, then `[tls]`, then `--dev`.
///
/// Saying nothing is not a choice of plaintext, and in production it is not a
/// choice of a certificate no client can verify either.
fn transport(
    flags: &TlsFlags,
    file: Option<&rustberg::config::TlsConfigFile>,
    dev: bool,
) -> Result<Transport, String> {
    let certificate = |cert: &Option<String>, key: &Option<String>| match (cert, key) {
        (Some(cert_path), Some(key_path)) => Ok(Some(Transport::Certificate(TlsConfig {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        }))),
        (None, None) => Ok(None),
        _ => Err("--tls-cert and --tls-key go together".to_string()),
    };

    if let Some(chosen) = certificate(&flags.cert, &flags.key)? {
        if flags.insecure_http {
            return Err("--insecure-http and --tls-cert contradict each other".to_string());
        }
        return Ok(chosen);
    }
    if flags.insecure_http {
        return Ok(Transport::Plain);
    }
    if let Some(file) = file {
        if let Some(chosen) = certificate(&file.cert_path, &file.key_path)? {
            return Ok(chosen);
        }
        if file.insecure_http {
            return Ok(Transport::Plain);
        }
    }
    if dev {
        return Ok(Transport::SelfSigned);
    }
    Err(
        "no TLS certificate. Name one with --tls-cert and --tls-key or in [tls], or pass \
         --insecure-http if something in front of this server terminates TLS. --dev \
         generates a self-signed certificate."
            .to_string(),
    )
}

/// The certificate `--dev` serves when none was given.
fn self_signed(host: &str) -> TlsConfig {
    #[cfg(feature = "tls")]
    let generated = generate_dev_certificate(host);
    #[cfg(not(feature = "tls"))]
    let generated: Result<TlsConfig, String> = {
        let _ = host;
        Err("this binary was built without the `tls` feature".to_string())
    };

    match generated {
        Ok(config) => {
            tracing::warn!("⚠️  Using a generated self-signed certificate: development only");
            config
        }
        Err(e) => {
            tracing::error!("❌ Failed to start: {e}. Use --insecure-http to run without TLS");
            std::process::exit(1);
        }
    }
}

/// The API keys in `[[server.auth.api_keys]]`. Each secret is read from its
/// environment variable, and a missing one ends the process: serving without a
/// key the operator listed is not what they described.
fn configured_keys(auth: &rustberg::config::AuthConfig) -> Vec<rustberg::auth::ApiKey> {
    let keys: Vec<_> = auth
        .api_keys
        .iter()
        .map(|key| match key.to_api_key() {
            Ok(key) => key,
            Err(e) => {
                tracing::error!(error = %e, "Invalid API key configuration");
                std::process::exit(1);
            }
        })
        .collect();
    if !keys.is_empty() {
        tracing::info!(count = keys.len(), "Loaded API keys from configuration");
    }
    keys
}

/// OIDC and the policy file, from `[server.auth]`.
fn apply_auth(
    mut builder: rustberg::AppBuilder,
    auth: &rustberg::config::AuthConfig,
) -> rustberg::AppBuilder {
    if let Some(ref jwt) = auth.jwt {
        if let Some(ref uri) = jwt.oauth2_server_uri {
            builder = builder.with_oauth2_server_uri(uri);
        }
        builder = builder.with_jwt_config(jwt.clone().into());
    }
    if let Some(ref path) = auth.policy_file {
        match std::fs::read_to_string(path) {
            Ok(policies) => builder = builder.with_policies(policies),
            Err(e) => {
                tracing::error!(
                    error = %e,
                    path = %path.display(),
                    "Failed to read the policy file named in [server.auth]"
                );
                std::process::exit(1);
            }
        }
    }
    builder
}

/// Where to listen: the flag if given, then the file, then the built-in default.
///
/// One resolution for both halves, and one place the default lives. Two
/// defaults for one setting — one on the clap argument and one on the serde
/// field — lets `[server] host` and `port` be parsed from the file and then
/// overridden by a flag nobody passed.
fn bind_address(
    cli_host: Option<&str>,
    cli_port: Option<u16>,
    file: Option<&rustberg::config::RustbergConfig>,
) -> (String, u16) {
    let host = cli_host
        .map(str::to_string)
        .or_else(|| file.map(|config| config.server.host.clone()))
        .unwrap_or_else(|| DEFAULT_HOST.to_string());
    let port = cli_port
        .or_else(|| file.map(|config| config.server.port))
        .unwrap_or(DEFAULT_PORT);
    (host, port)
}

/// Applies the settings that do not depend on how a caller is identified.
///
/// `cli_warehouse` is applied last because a command-line flag overrides the
/// file.
fn apply_config(
    mut builder: rustberg::AppBuilder,
    file_config: Option<&rustberg::config::RustbergConfig>,
    cli_warehouse: Option<&str>,
) -> rustberg::AppBuilder {
    if let Some(config) = file_config {
        if let Some(ref warehouse) = config.storage.warehouse_location {
            builder = builder.with_warehouse_location(warehouse);
        }
        builder = builder.with_location_scope(location_scope(Some(config)));
        builder = builder.with_cors_config(config.server.cors.clone());
        builder = builder.with_console(config.server.ui.enabled);
        builder = builder.with_trusted_proxies(config.server.trusted_proxies.clone());
        builder = builder.with_credentials_config(config.credentials.clone());
        builder = builder.with_grant_max_days(config.grants.max_days);
    }

    if let Some(warehouse) = cli_warehouse {
        builder = builder.with_warehouse_location(warehouse);
    }

    builder
}

/// How far inside the warehouse a client may put a resource's files.
///
/// Read in one place and handed to everything that needs it — the app builder,
/// and every mount's own store — because the check runs on both sides of the
/// `CatalogStore` boundary and a mount reading a different answer from the
/// handler would be a bound that holds for a `createTable` and not for the
/// `registerTable` beside it.
///
/// An unparseable value ends the process. Falling back to the tight scope breaks
/// a deployment that meant the loose one; falling back to the loose one silently
/// removes a security bound. Neither is something to guess at on a value an
/// operator wrote down.
fn location_scope(
    file_config: Option<&rustberg::config::RustbergConfig>,
) -> rustberg::location::LocationScope {
    let Some(config) = file_config else {
        return rustberg::location::LocationScope::default();
    };

    match rustberg::location::LocationScope::parse(&config.storage.location_scope) {
        Ok(scope) => scope,
        Err(e) => {
            tracing::error!("❌ Failed to start: {e}");
            std::process::exit(1);
        }
    }
}

/// Opens every configured mount, in a stable order.
///
/// A mount that cannot be opened is a startup failure rather than a namespace
/// subtree that silently does not exist.
async fn build_mounts(
    file_config: Option<&rustberg::config::RustbergConfig>,
) -> Vec<rustberg::catalog::Mount> {
    let Some(config) = file_config else {
        return Vec::new();
    };

    // Sorted so startup logs and error messages are reproducible.
    let mut names: Vec<&String> = config.mount.keys().collect();
    names.sort();

    let mut mounts = Vec::with_capacity(names.len());
    for name in names {
        match rustberg::AppBuilder::build_mount(
            name,
            &config.mount[name],
            location_scope(file_config),
        )
        .await
        {
            Ok(mount) => mounts.push(mount),
            Err(e) => {
                tracing::error!("❌ Failed to start: {e}");
                std::process::exit(1);
            }
        }
    }

    mounts
}

fn build_auditor(config: Option<&rustberg::config::AuditConfig>) -> Arc<Auditor> {
    let Some(config) = config else {
        return Arc::new(Auditor::stdout());
    };

    let sink: Box<dyn rustberg::auth::AuditSink> = match config.sink.as_str() {
        "stdout" => Box::new(rustberg::auth::StdoutSink),
        "none" => {
            tracing::warn!("Audit trail disabled: authorization decisions will not be recorded");
            Box::new(rustberg::auth::NullSink)
        }
        "file" => {
            let Some(path) = config.path.as_ref() else {
                tracing::error!("❌ audit.sink = \"file\" requires audit.path");
                std::process::exit(1);
            };
            match rustberg::auth::FileSink::open(path) {
                Ok(sink) => Box::new(sink),
                Err(e) => {
                    tracing::error!("❌ Cannot open audit file {}: {e}", path.display());
                    std::process::exit(1);
                }
            }
        }
        other => {
            tracing::error!("❌ Unknown audit.sink '{other}'; expected stdout, file or none");
            std::process::exit(1);
        }
    };

    let auditor = Auditor::new(sink, config.fail_closed);
    tracing::info!("Audit: {}", auditor.describe());
    Arc::new(auditor)
}

/// Installs the tracing subscriber from `[logging]`, at the level `directive`.
///
/// # Application logs go to stderr
///
/// The audit trail is JSON Lines on **stdout**, so `rustberg | jq` has to be a
/// stream of records and nothing else. `tracing_subscriber::fmt()` defaults to
/// stdout, so the subscriber is pointed at stderr explicitly — where a
/// diagnostic belongs anyway. Getting it wrong is invisible from inside the
/// server and shows up only in whatever consumes the trail.
fn init_logging(config: &rustberg::config::LoggingConfig, directive: &str) {
    use tracing_subscriber::{EnvFilter, fmt};

    // `EnvFilter` rather than a bare level, so `RUST_LOG=rustberg=debug,hyper=warn`
    // — the syntax every Rust operator already knows — works. A directive that
    // does not parse falls back to `info` and says so, because silently serving
    // at the wrong verbosity is how a diagnostic session goes in circles.
    let filter = EnvFilter::try_new(directive).unwrap_or_else(|e| {
        eprintln!("Invalid log filter '{directive}' ({e}); falling back to 'info'");
        EnvFilter::new("info")
    });

    let span_events = if config.with_span_events {
        fmt::format::FmtSpan::NEW | fmt::format::FmtSpan::CLOSE
    } else {
        fmt::format::FmtSpan::NONE
    };

    let builder = fmt()
        .with_env_filter(filter)
        .with_span_events(span_events)
        .with_writer(std::io::stderr);

    if config.json_format {
        builder.json().init();
    } else {
        builder.init();
    }
}

/// Bind address when neither a flag nor the configuration file names one.
const DEFAULT_HOST: &str = "0.0.0.0";

/// Bind port when neither a flag nor the configuration file names one.
const DEFAULT_PORT: u16 = 8000;

/// The operator's tenant when neither a flag nor the file names one.
const DEFAULT_TENANT: &str = "default";

/// Generates a new API key and prints it.
fn generate_api_key(name: &str, tenant: &str, roles_str: &str, description: Option<&str>) {
    let roles: Vec<String> = roles_str.split(',').map(|s| s.trim().to_string()).collect();

    let (key, plaintext) = ApiKeyBuilder::new(name, tenant).with_roles(roles).build();
    let env: String = std::iter::once("RUSTBERG_KEY_".to_string())
        .chain(key.name.chars().map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase().to_string()
            } else {
                "_".to_string()
            }
        }))
        .collect();

    // Everything an operator needs next, in the order they need it; the secret is shown once.
    println!("\n✅ API key `{}` — shown once, store it now:\n", key.name);
    println!("export {env}=\"{}\"\n", plaintext.as_str());
    println!("Then add it to the configuration:\n");
    if let Some(desc) = description {
        println!("# {desc}");
    }
    println!("[[server.auth.api_keys]]");
    println!("name    = {:?}", key.name);
    println!("tenant  = {:?}", key.tenant_id);
    println!("roles   = {:?}", key.roles);
    println!("key_env = {env:?}\n");
    println!("A policy names it Rustberg::ApiKey::{:?}.\n", key.name);
}

/// Generates a self-signed TLS certificate.
#[cfg(feature = "tls")]
fn generate_certificate(common_name: &str, output_dir: &str) {
    use std::path::Path;

    let cert_path = Path::new(output_dir).join("server.crt");
    let key_path = Path::new(output_dir).join("server.key");

    match rustberg::server::write_self_signed_cert(common_name, &cert_path, &key_path) {
        Ok(()) => {
            println!("\n✅ Self-signed TLS Certificate Generated");
            println!("┌─────────────────────────────────────────────────────────┐");
            println!("│ WARNING: Self-signed certificates are for DEVELOPMENT  │");
            println!("│ Use properly signed certificates in production!        │");
            println!("└─────────────────────────────────────────────────────────┘\n");
            println!("Certificate: {}", cert_path.display());
            println!("Private Key: {}", key_path.display());
            println!("\n🚀 Start server with:");
            println!(
                "   rustberg --tls-cert {} --tls-key {}\n",
                cert_path.display(),
                key_path.display()
            );
        }
        Err(e) => {
            eprintln!("❌ Failed to generate certificate: {}", e);
            std::process::exit(1);
        }
    }
}

/// Writes a self-signed certificate for `host` to a temporary directory.
#[cfg(feature = "tls")]
fn generate_dev_certificate(host: &str) -> Result<TlsConfig, String> {
    // A fresh directory only this user can enter: a fixed name under a shared
    // temp directory is one somebody else can prepare.
    let directory = std::env::temp_dir().join(format!("rustberg-{}", uuid::Uuid::new_v4()));
    let mut create = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut create, 0o700);
    create
        .create(&directory)
        .map_err(|e| format!("could not create {}: {e}", directory.display()))?;

    let cert_path = directory.join("dev_server.crt");
    let key_path = directory.join("dev_server.key");

    // Determine the common name - use localhost if binding to 0.0.0.0 or 127.0.0.1
    let common_name = if host == "0.0.0.0" || host == "127.0.0.1" {
        "localhost"
    } else {
        host
    };

    rustberg::server::write_self_signed_cert(common_name, &cert_path, &key_path)
        .map_err(|e| format!("Failed to generate certificate: {}", e))?;

    Ok(TlsConfig {
        cert_path: cert_path.to_string_lossy().to_string(),
        key_path: key_path.to_string_lossy().to_string(),
    })
}

/// The commented example this repository ships, which is also what the
/// documentation and its tests read.
const EXAMPLE_CONFIG: &str = include_str!("../config.example.toml");

/// Writes the example configuration, never over a file that exists.
fn generate_config(output: Option<&std::path::Path>) {
    use std::io::Write as _;

    let Some(path) = output else {
        print!("{EXAMPLE_CONFIG}");
        return;
    };
    let written = std::fs::File::create_new(path)
        .and_then(|mut file| file.write_all(EXAMPLE_CONFIG.as_bytes()));
    if let Err(e) = written {
        eprintln!("❌ Could not write {}: {e}", path.display());
        std::process::exit(1);
    }
    println!("✅ Configuration written to {}", path.display());
    println!("\nEdit the file and start with:");
    println!("   rustberg --config {}", path.display());
}

/// The base URL a reader can paste, given what this process is about to serve.
///
/// A wildcard bind address is rendered as `localhost`: `0.0.0.0` is a valid
/// thing to listen on and not a valid thing to connect to, and printing it sends
/// the reader to a URL that does not work.
fn quickstart_base_url(host: &str, port: u16, tls: bool) -> String {
    let scheme = if tls { "https" } else { "http" };
    let host = match host {
        "0.0.0.0" | "::" | "[::]" => "localhost",
        // A bare IPv6 address needs brackets in a URL.
        other if other.contains(':') => return format!("{scheme}://[{other}]:{port}"),
        other => other,
    };
    format!("{scheme}://{host}:{port}")
}

/// Mints a single admin key when a deployment has no other way in.
///
/// # Why this exists
///
/// Authentication is on by default, which is right — but a `rustberg serve` with
/// no configuration file would then have *no* accepted credential, so the server
/// would come up and answer `401` to every request, including `/v1/config`, the
/// first call every Iceberg client makes. Nothing broken and nothing working is
/// the worst of both: an unusable server with no message explaining why.
///
/// The alternatives are to refuse to start, or to default to no authentication.
/// Refusing to start makes the quickstart a two-step, and defaulting to open
/// authentication is how a development shortcut reaches production. Minting one
/// key and printing it keeps the server secure *and* usable in one command, and
/// the key's existence is impossible to miss in the log.
///
/// Called only when nothing else is configured — a config file with API keys, or
/// OIDC, suppresses it entirely. The key lives in memory, so a restart mints a
/// new one; the banner says so, because a client that stops working after a
/// restart otherwise looks like a bug.
fn bootstrap_admin_key(
    tenant_id: &str,
    persistent: bool,
    base_url: &str,
) -> rustberg::auth::ApiKey {
    let (key, plaintext) = ApiKeyBuilder::new("bootstrap-admin", tenant_id)
        .with_role("admin")
        .build();

    tracing::warn!("No API keys or OIDC configured — minted a temporary admin key.");
    tracing::warn!("");
    tracing::warn!("    X-API-Key: {}", plaintext.as_str());
    tracing::warn!("");
    tracing::warn!(
        "    curl -H 'X-API-Key: {}' {base_url}/v1/config",
        plaintext.as_str()
    );
    tracing::warn!("");
    // Keys are configuration rather than state, so this one lives only in memory
    // and a restart mints a different one. Worth saying plainly: a client
    // configured with this key stops working after a restart, which looks like a
    // bug if you were not told.
    tracing::warn!("This key is held in memory only. Restarting mints a new one and");
    tracing::warn!("invalidates this one.");
    if persistent {
        // The catalog survives restarts but the key does not, so the mismatch is
        // more surprising here than in the fully ephemeral case.
        tracing::warn!("");
        tracing::warn!("The catalog is persistent but this credential is not. Configure");
        tracing::warn!("`[[server.auth.api_keys]]` or OIDC before relying on this deployment.");
    }
    key
}

// ============================================================================
// Healthcheck
// ============================================================================

/// `rustberg healthcheck` — probes a running server and sets the exit status.
///
/// # Why the binary probes itself
///
/// The published image is distroless: no shell, no `curl`, nothing else to write
/// a `HEALTHCHECK` with. A probe that shells out cannot succeed there, and a
/// check that fails the same way whether or not anything is wrong tells an
/// operator nothing. Kubernetes needs none of this — an `httpGet` probe is made
/// by the kubelet, outside the container.
///
/// # `/ready`, not `/health`
///
/// `/health` reports that the process is up, which is already implied by the
/// check running at all. `/ready` reports that the catalog store and the policy
/// set are actually usable, which is what "may this container receive traffic"
/// means.
async fn run_healthcheck(url: Option<&str>, own_address: &str) {
    let own = url.is_none();
    let url = url.map_or_else(|| format!("{own_address}/ready"), str::to_string);

    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        // The certificate names the host clients use, not the loopback address
        // this asks. Nothing is sent, and nothing leaves the machine. A URL
        // somebody passed in is verified like any other.
        .tls_danger_accept_invalid_certs(own)
        .build()
    {
        Ok(client) => client,
        Err(e) => {
            eprintln!("healthcheck: could not build an HTTP client: {e}");
            std::process::exit(1);
        }
    };

    match client.get(&url).send().await {
        Ok(response) if response.status().is_success() => {
            println!("healthcheck: {url} is ready");
        }
        Ok(response) => {
            // The body names which component is not ready, which is the only
            // thing worth printing from a probe that runs every ten seconds.
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            eprintln!("healthcheck: {url} answered {status}: {}", body.trim());
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("healthcheck: {url} is unreachable: {e}");
            std::process::exit(1);
        }
    }
}

// ============================================================================
// Benchmarks
// ============================================================================

/// Measures the numbers this project publishes, with the scenarios the CI gate
/// runs, so an operator can reproduce them.
async fn run_benchmarks(iterations: u32) {
    use rustberg::observability::perf;

    let iterations = iterations.max(1) as usize;

    println!("Rustberg {} — performance", env!("CARGO_PKG_VERSION"));
    println!("{}", "─".repeat(78));
    if cfg!(debug_assertions) {
        println!("⚠️  debug build; these numbers are several times slower than a release build");
    }
    println!("iterations: {iterations}\n");

    println!("{}", perf::authorization(iterations).await.describe());
    println!(
        "{}",
        perf::policy_compilation(iterations.min(100)).describe()
    );
    for measurement in perf::load_table(iterations).await {
        println!("{}", measurement.describe());
    }
    println!("{}", perf::cold_start(iterations.min(20)).await.describe());

    match perf::resident_bytes() {
        Some(bytes) => println!(
            "\n{:<28} {:.1} MiB resident",
            "idle footprint",
            bytes as f64 / (1024.0 * 1024.0)
        ),
        // macOS needs `task_info`, which this crate will not carry for a
        // diagnostic. `ps -o rss=` reports it from outside the process.
        None => println!(
            "\n{:<28} not readable here; use: ps -o rss= -p $(pgrep -n rustberg)",
            "idle footprint"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_config(host: &str, port: u16) -> rustberg::config::RustbergConfig {
        let mut config = rustberg::config::RustbergConfig::default();
        config.server.host = host.to_string();
        config.server.port = port;
        config
    }

    fn flags(cert: Option<&str>, key: Option<&str>, insecure_http: bool) -> TlsFlags {
        TlsFlags {
            cert: cert.map(str::to_string),
            key: key.map(str::to_string),
            insecure_http,
        }
    }

    fn tls_file(toml: &str) -> rustberg::config::TlsConfigFile {
        rustberg::config::RustbergConfig::parse_str(toml)
            .unwrap()
            .tls
    }

    fn cli(line: &str) -> Cli {
        Cli::try_parse_from(line.split_whitespace()).unwrap_or_else(|e| panic!("{line}: {e}"))
    }

    fn parse(toml: &str) -> rustberg::config::RustbergConfig {
        rustberg::config::RustbergConfig::parse_str(toml).unwrap()
    }

    /// Tables written to a temporary directory are gone after a restart, so
    /// that is never what a server does for having been told nothing.
    #[test]
    fn a_server_that_would_lose_its_tables_does_not_start() {
        let refused = |line: &str| settings(&cli(line), None).unwrap_err();
        assert!(refused("rustberg --insecure-http --warehouse s3://b/w").contains("--catalog-url"));
        assert!(
            refused("rustberg --insecure-http --catalog-url file:///var/lib/r")
                .contains("--warehouse")
        );
        let file = parse("[storage]\nwarehouse_location = \"s3://b/w\"\n");
        let named = cli("rustberg --insecure-http --catalog-url file:///var/lib/r");
        assert!(settings(&named, Some(&file)).is_ok());
        assert!(settings(&cli("rustberg --insecure-http"), Some(&file)).is_err());
    }

    /// `--dev` promises an ephemeral catalog, with a configuration file too —
    /// unless that file names one.
    #[test]
    fn a_development_server_is_ephemeral_with_a_file_too() {
        let dev = cli("rustberg --dev");
        let logging = parse("[logging]\nlevel = \"debug\"\n");
        assert_eq!(settings(&dev, Some(&logging)).unwrap().catalog_url, None);
        let named = parse("[storage]\ncatalog_url = \"file:///c\"\n");
        assert_eq!(
            settings(&dev, Some(&named)).unwrap().catalog_url.as_deref(),
            Some("file:///c")
        );
    }

    /// Whoever administers policy is a property of the deployment, so it can be
    /// written where the rest of the deployment is.
    #[test]
    fn the_operators_tenant_prefers_the_flag_then_the_file() {
        let file = parse("[server]\ntenant_id = \"acme\"\n");
        let tenant = |line: &str, file| settings(&cli(line), file).unwrap().tenant_id;
        assert_eq!(tenant("rustberg --dev", None), "default");
        assert_eq!(tenant("rustberg --dev", Some(&file)), "acme");
        assert_eq!(tenant("rustberg --dev -t ops", Some(&file)), "ops");
    }

    #[test]
    fn a_wildcard_origin_and_open_access_need_dev() {
        let start = "rustberg --insecure-http --catalog-url file:///c --warehouse file:///w";
        let origins = parse("[server.cors]\nallowed_origins = [\"*\"]\n");
        assert!(settings(&cli(start), None).is_ok());
        assert!(settings(&cli(start), Some(&origins)).is_err());
        assert!(settings(&cli(&format!("{start} --no-auth")), None).is_err());
        assert!(settings(&cli(&format!("{start} --no-auth --dev")), Some(&origins)).is_ok());
    }

    /// Every `rustberg …` a reader can copy parses and starts, and so does every
    /// complete configuration file.
    #[test]
    fn what_the_documentation_tells_you_to_run_starts() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut pages = vec![
            root.join("README.md"),
            root.join("config.example.toml"),
            root.join("packaging/docker/config.toml"),
        ];
        pages.extend(
            std::fs::read_dir(root.join("site/content/docs"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.extension().is_some_and(|e| e == "md")),
        );

        let (mut commands, mut files) = (0, 0);
        let mut refused = Vec::new();
        for path in pages {
            // Git may check a page out with CRLF line endings.
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let text = text.replace("\r\n", "\n");
            let page = path.display();
            let blocks: Vec<(&str, String)> = if path.extension().is_some_and(|e| e == "toml") {
                // The image leaves the transport to whoever runs it.
                vec![("toml", text.clone())]
            } else {
                text.split("```")
                    .skip(1)
                    .step_by(2)
                    .filter_map(|block| block.split_once('\n'))
                    .map(|(language, body)| (language, body.replace("\\\n", " ")))
                    .collect()
            };
            for (language, body) in blocks {
                if language.trim() == "toml" {
                    // One that names a server and its storage is a whole file.
                    let whole = |section: &str| body.lines().any(|line| line == section);
                    if !(whole("[server]") && whole("[storage]")) {
                        continue;
                    }
                    let starts = settings(&cli("rustberg --insecure-http"), Some(&parse(&body)))
                        .and_then(|_| {
                            // Its own transport, unless it says why it has none.
                            if page.to_string().contains("packaging") {
                                return Ok(());
                            }
                            settings(&cli("rustberg"), Some(&parse(&body))).map(|_| ())
                        });
                    if let Err(e) = starts {
                        refused.push(format!(
                            "{page}: {e}
{body}"
                        ));
                    }
                    files += 1;
                    continue;
                }
                for line in body.lines() {
                    let line = line.trim().trim_start_matches("$ ");
                    let line = line.split(" #").next().unwrap_or(line);
                    let line = line.split(['>', '|', '&']).next().unwrap_or(line).trim();
                    let line = line.trim_end_matches(" 2").trim_end();
                    let program = line.split_whitespace().next().unwrap_or("");
                    let usage = line.contains('[');
                    if usage || (program != "rustberg" && !program.ends_with("/rustberg")) {
                        continue;
                    }
                    let parsed = match Cli::try_parse_from(line.split_whitespace()) {
                        Ok(parsed) => parsed,
                        // `--help` and `--version` are reported this way.
                        Err(e) if !e.use_stderr() => continue,
                        Err(e) => panic!("{page}: `{line}`: {e}"),
                    };
                    commands += 1;
                    // A named file may hold whatever the line does not say.
                    if parsed.command.is_none()
                        && parsed.config.is_none()
                        && let Err(e) = settings(&parsed, None)
                    {
                        refused.push(format!("{page}: `{line}`: {e}"));
                    }
                }
            }
        }
        assert!(refused.is_empty(), "{}", refused.join("\n"));
        assert!(
            commands > 10 && files > 3,
            "{commands} commands, {files} files"
        );
    }

    /// Neither plaintext nor an unverifiable certificate is what an operator
    /// gets for having said nothing.
    #[test]
    fn a_server_told_nothing_about_tls_does_not_start() {
        let refused = transport(&flags(None, None, false), Some(&tls_file("")), false);
        assert!(refused.unwrap_err().contains("--tls-cert"));
        assert!(matches!(
            transport(&flags(None, None, false), None, true),
            Ok(Transport::SelfSigned)
        ));
    }

    /// `[tls]` works without flags, in development mode too.
    #[test]
    fn a_certificate_named_in_the_file_is_served() {
        let file = tls_file("[tls]\ncert_path = \"c\"\nkey_path = \"k\"\n");
        for dev in [false, true] {
            let chosen = transport(&flags(None, None, false), Some(&file), dev);
            assert!(matches!(chosen, Ok(Transport::Certificate(tls)) if tls.cert_path == "c"));
        }
    }

    #[test]
    fn a_tls_flag_wins_over_the_file() {
        let file = tls_file("[tls]\ncert_path = \"c\"\nkey_path = \"k\"\n");
        assert!(matches!(
            transport(&flags(None, None, true), Some(&file), false),
            Ok(Transport::Plain)
        ));
        let plain = tls_file("[tls]\ninsecure_http = true\n");
        assert!(matches!(
            transport(&flags(Some("a"), Some("b"), false), Some(&plain), false),
            Ok(Transport::Certificate(tls)) if tls.cert_path == "a"
        ));
        assert!(matches!(
            transport(&flags(None, None, false), Some(&plain), false),
            Ok(Transport::Plain)
        ));
    }

    #[test]
    fn half_a_keypair_is_refused() {
        assert!(transport(&flags(Some("a"), None, true), None, true).is_err());
    }

    /// The flag wins, then the file, then the built-in default.
    ///
    /// A `default_value` on the clap argument would make the third case
    /// indistinguishable from the first, so `[server] host` and `port` would be
    /// parsed from the file and then silently overridden by a flag nobody
    /// passed.
    #[test]
    fn the_bind_address_prefers_the_flag_then_the_file() {
        let file = file_config("127.0.0.1", 9000);

        assert_eq!(
            bind_address(Some("10.0.0.1"), Some(1234), Some(&file)),
            ("10.0.0.1".to_string(), 1234)
        );
        assert_eq!(
            bind_address(None, None, Some(&file)),
            ("127.0.0.1".to_string(), 9000)
        );
        assert_eq!(
            bind_address(None, None, None),
            (DEFAULT_HOST.to_string(), DEFAULT_PORT)
        );
    }

    /// Each half resolves on its own: a `--port` alone must not drag the
    /// default host in over the file's.
    #[test]
    fn the_host_and_the_port_resolve_independently() {
        let file = file_config("127.0.0.1", 9000);

        assert_eq!(
            bind_address(None, Some(1234), Some(&file)),
            ("127.0.0.1".to_string(), 1234)
        );
        assert_eq!(
            bind_address(Some("10.0.0.1"), None, Some(&file)),
            ("10.0.0.1".to_string(), 9000)
        );
    }

    /// One setting, one default. Two — one on the flag and one on the serde
    /// field — put a deployment on a port neither its config nor its flags name.
    #[test]
    fn the_cli_and_the_file_agree_on_the_default_port() {
        assert_eq!(
            rustberg::config::RustbergConfig::default().server.port,
            DEFAULT_PORT
        );
        assert_eq!(
            rustberg::config::RustbergConfig::default().server.host,
            DEFAULT_HOST
        );
    }

    /// Every environment variable the documentation names must exist on the CLI.
    ///
    /// The two drifted: the configuration page listed `RUSTBERG_LOG_LEVEL`, which
    /// has never been read by anything — the flag's variable is `RUST_LOG` — and
    /// gave `127.0.0.1` as the default bind address, which is `0.0.0.0`. A reader
    /// setting the first gets no effect and no error, which is the worst shape a
    /// configuration mistake can take.
    ///
    /// Read out of `clap` rather than out of a second list, so there is nothing
    /// here to keep in sync.
    #[test]
    fn every_documented_environment_variable_exists() {
        use clap::CommandFactory;

        let known: std::collections::HashSet<String> = Cli::command()
            .get_arguments()
            .filter_map(|arg| arg.get_env())
            .map(|env| env.to_string_lossy().into_owned())
            .collect();

        // Secrets are named *by* a setting rather than fixed — a `*_env` value or
        // an `env:NAME` property — so such a name in an example is an
        // illustration of the convention and not a variable Rustberg reads.
        const EXAMPLES: &[&str] = &[
            "RUSTBERG_KEY_",
            "RUSTBERG_STS_",
            "RUSTBERG_AZURE_",
            "RUSTBERG_PARTNER_",
            "RUSTBERG_EVENTS_",
            "RUSTBERG_TEST_",
            // `[storage.properties]` values written as `env:NAME`.
            "RUSTBERG_S3_",
            "RUSTBERG_GCS_",
            "RUSTBERG_ADLS_",
        ];

        let pages: &[(&str, &str)] = &[
            (
                "configuration",
                include_str!("../site/content/docs/configuration.md"),
            ),
            (
                "getting-started",
                include_str!("../site/content/docs/getting-started.md"),
            ),
        ];

        let mut checked = 0;
        for (page, text) in pages {
            for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if !token.starts_with("RUSTBERG_") {
                    continue;
                }
                if EXAMPLES.iter().any(|prefix| token.starts_with(prefix)) {
                    continue;
                }
                assert!(
                    known.contains(token),
                    "the {page} page documents `{token}`, which no CLI argument reads. \
                     Either add the argument or correct the page."
                );
                checked += 1;
            }
        }

        assert!(
            checked > 5,
            "expected to find documented variables, found {checked} — has the table moved?"
        );
    }

    /// The printed quickstart is the first thing anyone runs, so the URL in it
    /// has to name the address this process is about to listen on.
    #[test]
    fn the_quickstart_url_names_the_address_being_served() {
        assert_eq!(
            quickstart_base_url("0.0.0.0", 8099, false),
            "http://localhost:8099"
        );
        assert_eq!(
            quickstart_base_url("127.0.0.1", 8000, false),
            "http://127.0.0.1:8000"
        );
        assert_eq!(
            quickstart_base_url("0.0.0.0", 8443, true),
            "https://localhost:8443"
        );
    }

    /// A wildcard bind is a valid thing to listen on and not a valid thing to
    /// connect to, so it is rendered as `localhost` rather than echoed.
    #[test]
    fn a_wildcard_bind_is_rendered_as_localhost() {
        for wildcard in ["0.0.0.0", "::", "[::]"] {
            assert_eq!(
                quickstart_base_url(wildcard, 8000, false),
                "http://localhost:8000",
                "{wildcard} is not connectable"
            );
        }
    }

    /// A literal IPv6 address needs brackets, or the port reads as another
    /// group of the address.
    #[test]
    fn a_literal_ipv6_address_is_bracketed() {
        assert_eq!(quickstart_base_url("::1", 8000, false), "http://[::1]:8000");
    }
}
