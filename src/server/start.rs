//! Server startup and TLS configuration.
//!
//! This module provides both HTTP and HTTPS server implementations
//! with graceful shutdown support.

use axum::Router;
use std::net::SocketAddr;
#[cfg(feature = "tls")]
use std::path::Path;
use tokio::net::TcpListener;
use tokio::signal;
use tracing::{info, warn};

/// Configuration for the Axum server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub tls: Option<TlsConfig>,
    /// How long to keep serving after `SIGTERM` before draining.
    ///
    /// Zero begins the drain immediately, which is right wherever nothing routes
    /// to this process but whoever started it. Behind a load balancer, taking an
    /// instance out of rotation takes time to propagate and requests arriving in
    /// that window would be refused, so a few seconds covers it. Applies to
    /// `SIGTERM` only, never to `Ctrl+C`.
    pub shutdown_delay: std::time::Duration,
}

/// How long a drain waits for in-flight requests before closing the rest.
///
/// Both transports, because where TLS is terminated is not something a
/// deployment should have to know to predict how it drains — and the plaintext
/// path is the one behind a proxy.
///
/// Comfortably over the request timeout, so a request that is going to finish
/// has.
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// TLS configuration for HTTPS.
#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// Path to the TLS certificate file (PEM format)
    pub cert_path: String,
    /// Path to the TLS private key file (PEM format)
    pub key_path: String,
}

impl ServerConfig {
    /// The address to bind: `host` as an IP address, or a name such as
    /// `localhost`, whose IPv4 address is preferred.
    ///
    /// # Errors
    ///
    /// When the name does not resolve.
    pub async fn address(&self) -> std::io::Result<SocketAddr> {
        let host = self.host.trim_start_matches('[').trim_end_matches(']');
        let found: Vec<SocketAddr> = tokio::net::lookup_host((host, self.port)).await?.collect();
        found
            .iter()
            .find(|address| address.is_ipv4())
            .or(found.first())
            .copied()
            .ok_or_else(|| std::io::Error::other(format!("'{host}' has no address")))
    }

    /// Creates a default HTTP server config (`0.0.0.0:8000`)
    pub fn default_http() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 8000,
            tls: None,
            shutdown_delay: std::time::Duration::ZERO,
        }
    }

    /// Sets how long to keep serving after `SIGTERM` before draining.
    #[must_use]
    pub fn with_shutdown_delay(mut self, delay: std::time::Duration) -> Self {
        self.shutdown_delay = delay;
        self
    }

    /// Creates a default HTTPS server config (`0.0.0.0:8443`)
    pub fn default_https(cert_path: impl Into<String>, key_path: impl Into<String>) -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 8443,
            tls: Some(TlsConfig {
                cert_path: cert_path.into(),
                key_path: key_path.into(),
            }),
            shutdown_delay: std::time::Duration::ZERO,
        }
    }

    /// Checks if TLS is enabled.
    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }
}

/// Starts the Axum server (HTTP or HTTPS based on config).
pub async fn start_server(
    app: Router,
    config: ServerConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if let Some(tls_config) = &config.tls {
        #[cfg(feature = "tls")]
        {
            start_server_tls(app, &config, tls_config).await
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = tls_config;
            Err("TLS support not compiled in. Enable the 'tls' feature.".into())
        }
    } else {
        start_server_http(app, &config).await
    }
}

/// Starts an HTTP server (plaintext).
async fn start_server_http(
    app: Router,
    config: &ServerConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let addr = config.address().await?;
    let listener = TcpListener::bind(addr).await?;

    warn!(
        "⚠️  Server starting at http://{} (PLAINTEXT - NOT SECURE)",
        addr
    );
    warn!("⚠️  Use --tls-cert and --tls-key for production deployments");

    // `ConnectInfo` must be supplied here, or the peer address never reaches the
    // request. Everything that identifies a caller by address depends on it:
    // per-IP rate limiting, auth-failure banning, `context.source_ip` in a
    // policy, and the client address in an audit record. Without it they do not
    // error — they silently do nothing.
    // `axum::serve`'s graceful shutdown waits for in-flight connections with no
    // deadline of its own, so the drain is bounded here: the shutdown future
    // signals when it fires, and the timer starts from that point rather than
    // from process start.
    //
    // The same bound the TLS path gets from `Handle::graceful_shutdown`. Where
    // TLS is terminated should not change how a deployment drains, and the
    // plaintext path is the one behind a proxy.
    let (draining, drained) = tokio::sync::oneshot::channel();
    let delay = config.shutdown_delay;

    let serve = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        wait_for_shutdown(delay).await;
        // The receiver is dropped once serving ends, so a send that fails means
        // there is nothing left to time out.
        let _ = draining.send(());
    });

    tokio::select! {
        result = serve => result?,
        () = async move {
            if drained.await.is_ok() {
                tokio::time::sleep(DRAIN_TIMEOUT).await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {
            warn!(
                seconds = DRAIN_TIMEOUT.as_secs(),
                "Connections were still open when the drain ran out; closing them"
            );
        }
    }

    info!("🛑 Server has shut down gracefully");

    Ok(())
}

/// How often the certificate files are read again. A renewed certificate
/// replaces one with days left, so a minute is soon.
#[cfg(feature = "tls")]
const RENEWAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// The certificate being served, and the files it came from.
#[cfg(feature = "tls")]
struct Certificate {
    files: TlsConfig,
    /// What was read last, whether or not it could be used.
    read: (Vec<u8>, Vec<u8>),
    serving: axum_server::tls_rustls::RustlsConfig,
}

#[cfg(feature = "tls")]
impl Certificate {
    async fn read(files: &TlsConfig) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
        Ok((
            tokio::fs::read(&files.cert_path).await?,
            tokio::fs::read(&files.key_path).await?,
        ))
    }

    async fn load(files: &TlsConfig) -> std::io::Result<Self> {
        let read = Self::read(files).await?;
        let (cert, key) = read.clone();
        Ok(Self {
            files: files.clone(),
            serving: axum_server::tls_rustls::RustlsConfig::from_pem(cert, key).await?,
            read,
        })
    }

    /// Serves what the files hold now, when that has changed. An error leaves
    /// the certificate as it was, which is also what happens while only one of
    /// the two files has been replaced.
    async fn renew(&mut self) -> std::io::Result<bool> {
        let read = Self::read(&self.files).await?;
        if read == self.read {
            return Ok(false);
        }
        self.read = read.clone();
        self.serving.reload_from_pem(read.0, read.1).await?;
        Ok(true)
    }
}

/// Starts an HTTPS server with TLS.
#[cfg(feature = "tls")]
async fn start_server_tls(
    app: Router,
    config: &ServerConfig,
    tls_config: &TlsConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use axum_server::Handle;

    // Install the ring crypto provider for rustls 0.23+
    // This must be done before any TLS operations
    let _ = rustls::crypto::ring::default_provider().install_default();

    let addr = config.address().await?;

    let mut certificate = Certificate::load(tls_config)
        .await
        .map_err(|e| format!("Failed to load TLS certificates: {e}"))?;
    let rustls_config = certificate.serving.clone();
    // Ends with the server: the guard aborts it on every way out of here.
    let _renewal = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            tokio::time::sleep(RENEWAL_INTERVAL).await;
            match certificate.renew().await {
                Ok(true) => info!("Serving the renewed TLS certificate"),
                Ok(false) => {}
                Err(e) => warn!("Keeping the current TLS certificate, the new one is bad: {e}"),
            }
        }
    }));

    info!("🔐 HTTPS server starting at https://{}", addr);
    info!("   Certificate: {}", tls_config.cert_path);
    info!("   Private key: {}", tls_config.key_path);

    // Create a handle for graceful shutdown
    let handle = Handle::new();
    let shutdown_handle = handle.clone();

    // Spawn shutdown listener
    let delay = config.shutdown_delay;
    tokio::spawn(async move {
        wait_for_shutdown(delay).await;
        info!("Initiating graceful shutdown...");
        shutdown_handle.graceful_shutdown(Some(DRAIN_TIMEOUT));
    });

    axum_server::bind_rustls(addr, rustls_config)
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;

    info!("🛑 Server has shut down gracefully");

    Ok(())
}

/// Waits for a shutdown signal, then holds the door open for `delay`.
///
/// # Why the wait is here and not in a `preStop` hook
///
/// Kubernetes removes a pod from its Service's endpoints and sends it `SIGTERM`
/// concurrently, and the removal has to reach every kube-proxy and ingress
/// before they stop routing to it. A server that stops accepting the instant it
/// is signalled refuses whatever arrives in that window, which clients see as
/// connection errors on every rolling update.
///
/// The usual answer is a `preStop` hook that sleeps, and it cannot work here:
/// the runtime image is distroless, so there is no shell to run `sleep` in.
/// In-process is better regardless — it does not depend on the orchestrator, and
/// it is one number rather than two that have to be kept in step.
///
/// **`SIGTERM` only.** `Ctrl+C` is a person who wants this to stop now, not an
/// orchestrator taking it out of rotation, and making them wait through a drain
/// that protects nothing is the wrong trade.
async fn wait_for_shutdown(delay: std::time::Duration) {
    let signal = handle_shutdown_signal().await;

    if signal == Signal::Terminate && !delay.is_zero() {
        info!(
            seconds = delay.as_secs(),
            "SIGTERM received; still serving while this instance is taken out of rotation"
        );
        tokio::time::sleep(delay).await;
    }
}

/// Which signal asked for the shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    /// An orchestrator taking this instance out of rotation.
    Terminate,
    /// A person at a terminal.
    Interrupt,
}

async fn handle_shutdown_signal() -> Signal {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut terminate =
            signal(SignalKind::terminate()).expect("Failed to install SIGTERM handler");

        tokio::select! {
            _ = signal::ctrl_c() => {
                info!("Received Ctrl+C signal");
                Signal::Interrupt
            },
            _ = terminate.recv() => {
                info!("Received SIGTERM signal");
                Signal::Terminate
            },
        }
    }

    #[cfg(not(unix))]
    {
        // Only handle Ctrl+C on non-Unix platforms
        if let Err(e) = signal::ctrl_c().await {
            tracing::error!("Failed to listen for Ctrl+C: {}", e);
        } else {
            info!("Received Ctrl+C");
        }
        Signal::Interrupt
    }
}

/// Generates a self-signed TLS certificate for development/testing.
///
/// Returns (cert_pem, key_pem) as strings.
#[cfg(feature = "tls")]
pub fn generate_self_signed_cert(
    common_name: &str,
) -> Result<(String, String), Box<dyn std::error::Error + Send + Sync>> {
    use rcgen::{CertifiedKey, generate_simple_self_signed};

    let subject_alt_names = vec![common_name.to_string(), "localhost".to_string()];

    let CertifiedKey { cert, signing_key } = generate_simple_self_signed(subject_alt_names)?;

    Ok((cert.pem(), signing_key.serialize_pem()))
}

/// Writes a self-signed certificate and key to files.
#[cfg(feature = "tls")]
pub fn write_self_signed_cert(
    common_name: &str,
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (cert_pem, key_pem) = generate_self_signed_cert(common_name)?;

    std::fs::write(&cert_path, cert_pem)?;
    write_private(key_path.as_ref(), &key_pem)?;

    info!(
        "Generated self-signed certificate: {}",
        cert_path.as_ref().display()
    );
    info!("Generated private key: {}", key_path.as_ref().display());

    Ok(())
}

/// Writes a file only its owner can read, replacing any that is there: a mode
/// given on open applies to a file being created and not to one being reused.
#[cfg(feature = "tls")]
fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;

    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(contents.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_name_binds_like_an_address() {
        for (host, expected) in [
            ("0.0.0.0", "0.0.0.0:8000"),
            ("localhost", "127.0.0.1:8000"),
            ("::1", "[::1]:8000"),
            ("[::]", "[::]:8000"),
        ] {
            let config = ServerConfig {
                host: host.to_string(),
                ..ServerConfig::default_http()
            };
            let address = config.address().await.unwrap();
            assert_eq!(address, expected.parse().unwrap(), "{host}");
        }
    }

    /// cert-manager and certbot replace the files under a running server.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn a_renewed_certificate_is_served_without_a_restart() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let files = TlsConfig {
            cert_path: dir.path().join("c.pem").display().to_string(),
            key_path: dir.path().join("k.pem").display().to_string(),
        };
        write_self_signed_cert("localhost", &files.cert_path, &files.key_path).unwrap();
        let mut certificate = Certificate::load(&files).await.unwrap();
        let first = certificate.serving.get_inner();

        assert!(!certificate.renew().await.unwrap());

        // Half a renewal keeps the pair that works.
        std::fs::write(&files.cert_path, "not a certificate").unwrap();
        assert!(certificate.renew().await.is_err());
        assert!(std::sync::Arc::ptr_eq(
            &first,
            &certificate.serving.get_inner()
        ));

        write_self_signed_cert("localhost", &files.cert_path, &files.key_path).unwrap();
        assert!(certificate.renew().await.unwrap());
        assert!(!std::sync::Arc::ptr_eq(
            &first,
            &certificate.serving.get_inner()
        ));
    }

    #[test]
    fn test_tls_detection() {
        let http_config = ServerConfig::default_http();
        assert!(!http_config.is_tls());

        let https_config = ServerConfig::default_https("cert.pem", "key.pem");
        assert!(https_config.is_tls());
    }

    #[cfg(all(feature = "tls", unix))]
    #[test]
    fn a_generated_key_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        // As left behind by an earlier run, readable by everybody.
        std::fs::write(&key, "old").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_self_signed_cert("localhost", &cert, &key).unwrap();
        let mode = std::fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(feature = "tls")]
    #[test]
    fn test_generate_self_signed_cert() {
        let (cert, key) = generate_self_signed_cert("test.local").unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("BEGIN PRIVATE KEY"));
    }
}
