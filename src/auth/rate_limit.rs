//! Bounding what one client can spend.
//!
//! Two things are limited, for two different reasons.
//!
//! **Authentication failures** are limited because a `401` is cheap to provoke
//! and expensive to serve: verifying a JWT signature is public-key
//! cryptography, and an unauthenticated caller can ask for it as fast as it can
//! open sockets. Past a threshold the client is banned for a fixed interval.
//!
//! **Requests** are limited because a catalog is a small number of shared
//! replicas in front of an object store, and one client looping on
//! `listNamespaces` starves the rest. Two token buckets apply: one per client
//! address, one per authenticated tenant. The tenant bucket is the one that
//! matters for a distributed client — a Spark cluster is fifty addresses and
//! one identity.
//!
//! # The bucket is not the address
//!
//! Both per-address maps are keyed by [`ClientBucket`], which collapses IPv6 to
//! its `/64`. Keying by the full address is the difference between a limit and
//! the appearance of one; see that type.
//!
//! # Which address
//!
//! From [`crate::remote_ip`], resolved once per request and shared with
//! `context.source_ip` and the audit record. Rate limiting does not resolve its
//! own: a client that could pick its bucket by writing a header would have no
//! limit at all.
//!
//! # Configuration
//!
//! Each limit is present or absent; there is no switch beside them that could
//! disagree. The default is the lockout alone, because a host embedding the
//! catalog has its own ideas about how much traffic it serves. The server's
//! defaults are `[rate_limit]`'s.
//!
//! ```rust
//! use rustberg::auth::{Quota, RateLimitConfig};
//!
//! let config = RateLimitConfig {
//!     per_ip: Some(Quota { per_minute: 1_000, burst: 100 }),
//!     per_tenant: Some(Quota { per_minute: 10_000, burst: 1_000 }),
//!     ..Default::default()
//! };
//! # let _ = config;
//! ```

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use moka::sync::Cache;
use parking_lot::Mutex;
use serde::Serialize;

// ============================================================================
// Rate Limit Configuration
// ============================================================================

/// A sustained rate, and how far a client may run ahead of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    /// Requests per minute, sustained.
    pub per_minute: u32,
    /// Requests that may arrive at once.
    pub burst: u32,
}

/// When an address that keeps failing to authenticate is shut out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lockout {
    /// Rejected credentials within an hour before the address is shut out.
    pub max_failures: u32,
    /// How long it stays out.
    pub duration: Duration,
}

impl Default for Lockout {
    fn default() -> Self {
        Self {
            max_failures: 5,
            duration: Duration::from_secs(300),
        }
    }
}

/// What one client may spend. An absent limit is not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Requests from one client address.
    pub per_ip: Option<Quota>,
    /// Requests from one authenticated tenant, across all its addresses.
    pub per_tenant: Option<Quota>,
    /// Shutting out an address that keeps presenting bad credentials.
    pub lockout: Option<Lockout>,
}

impl Default for RateLimitConfig {
    /// The lockout, and no request limits.
    fn default() -> Self {
        Self {
            per_ip: None,
            per_tenant: None,
            lockout: Some(Lockout::default()),
        }
    }
}

impl RateLimitConfig {
    /// Limits nothing.
    pub const fn unlimited() -> Self {
        Self {
            per_ip: None,
            per_tenant: None,
            lockout: None,
        }
    }
}

impl From<&crate::config::RateLimitConfigFile> for RateLimitConfig {
    /// The file counts per second and the limiter per minute, so the products
    /// saturate: a value meaning "effectively unlimited" must not wrap to a
    /// limit near zero.
    fn from(file: &crate::config::RateLimitConfigFile) -> Self {
        if !file.enabled {
            return Self::unlimited();
        }
        Self {
            per_ip: Some(Quota {
                per_minute: file.requests_per_second.saturating_mul(60),
                burst: file.burst_size,
            }),
            // Ten times the per-address allowance: a tenant is many clients.
            per_tenant: Some(Quota {
                per_minute: file.requests_per_second.saturating_mul(600),
                burst: file.burst_size.saturating_mul(10),
            }),
            lockout: file.track_auth_failures.then_some(Lockout {
                max_failures: file.max_auth_failures,
                duration: Duration::from_secs(file.lockout_duration_seconds),
            }),
        }
    }
}

// ============================================================================
// Token Bucket Rate Limiter
// ============================================================================

/// A token bucket rate limiter implementation.
///
/// Uses the token bucket algorithm where tokens are added at a constant rate
/// and requests consume tokens. Requests are rejected when no tokens are available.
#[derive(Debug)]
struct TokenBucket {
    /// Maximum tokens (bucket capacity).
    capacity: u32,
    /// Current token count.
    tokens: f64,
    /// Tokens added per second.
    refill_rate: f64,
    /// Last refill timestamp.
    last_refill: std::time::Instant,
}

impl TokenBucket {
    fn new(quota: Quota) -> Self {
        Self {
            capacity: quota.burst,
            tokens: quota.burst as f64,
            refill_rate: quota.per_minute as f64 / 60.0,
            last_refill: std::time::Instant::now(),
        }
    }

    fn shared(quota: Quota) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self::new(quota)))
    }

    /// Seconds until the bucket is full again.
    fn full_in(&self) -> u64 {
        ((self.capacity as f64 - self.tokens) / self.refill_rate).ceil() as u64
    }

    /// Attempts to consume a token. Returns true if successful.
    fn try_acquire(&mut self) -> bool {
        self.refill();

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Refills tokens based on elapsed time.
    fn refill(&mut self) {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();

        self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.capacity as f64);
        self.last_refill = now;
    }

    /// Returns the number of remaining tokens (floored to integer).
    fn remaining(&self) -> u32 {
        self.tokens as u32
    }

    /// Returns estimated seconds until a token is available.
    fn retry_after(&self) -> u64 {
        if self.tokens >= 1.0 {
            0
        } else {
            let needed = 1.0 - self.tokens;
            (needed / self.refill_rate).ceil() as u64
        }
    }
}

// ============================================================================
// Auth Failure Tracker
// ============================================================================

/// Tracks failed authentication attempts per IP.
#[derive(Debug)]
struct AuthFailureEntry {
    /// Number of consecutive failures.
    failures: u32,
    /// Time of first failure in current window.
    first_failure: std::time::Instant,
    /// Ban expiration time (if banned).
    ban_until: Option<std::time::Instant>,
}

impl AuthFailureEntry {
    fn new() -> Self {
        Self {
            failures: 0,
            first_failure: std::time::Instant::now(),
            ban_until: None,
        }
    }

    fn ban_remaining_secs(&self) -> Option<u64> {
        self.ban_until.and_then(|until| {
            let now = std::time::Instant::now();
            if now < until {
                Some((until - now).as_secs())
            } else {
                None
            }
        })
    }
}

// ============================================================================
// Rate Limiter
// ============================================================================

/// Largest number of distinct clients tracked at once.
///
/// Every map here is keyed by something the *client* controls — its address, or
/// its tenant. An unbounded map is therefore a memory-exhaustion vector in the
/// component whose job is preventing exhaustion: a single IPv6 /64 offers more
/// source addresses than there are bytes of RAM, and NAT churn grows the map
/// without any attacker at all.
///
/// 100k entries is roughly 10 MB and far more concurrent clients than a catalog
/// sees. Past it, the least-recently-used entry is dropped.
const MAX_TRACKED_CLIENTS: u64 = 100_000;

/// Prefix length one IPv6 client is assumed to control.
///
/// A `/64` is the smallest allocation any residential or cloud IPv6 assignment
/// comes in, so it is the smallest unit that corresponds to *one* customer.
const IPV6_CLIENT_PREFIX_BITS: u32 = 64;

/// The unit a rate limit and an auth-failure ban apply to.
///
/// # Why this is not just the address
///
/// Every map here is keyed by something the client controls, and for IPv6 that
/// is far more than one address. A single `/64` — the smallest allocation anyone
/// receives — holds 2^64 of them, so keying by address gives an attacker a fresh
/// token bucket and a fresh auth-failure counter per request. Per-IP limiting
/// then limits nothing, and the LRU eviction that bounds the map becomes the
/// attack: 100k requests from one prefix evict every real client's bucket.
///
/// So IPv6 is bucketed by `/64` and IPv4 by address. Two hosts behind one prefix
/// share an allowance, which is the trade NAT already imposes on IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientBucket(IpAddr);

impl ClientBucket {
    /// The bucket `address` belongs to.
    pub fn of(address: IpAddr) -> Self {
        match address {
            // A dual-stack listener reports an IPv4 peer as `::ffff:a.b.c.d`.
            // Bucketing that by `/64` would put the entire IPv4 internet in one
            // bucket, so it is unwrapped first.
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self(IpAddr::V4(v4)),
                None => {
                    let mut octets = v6.octets();
                    octets[(IPV6_CLIENT_PREFIX_BITS / 8) as usize..].fill(0);
                    Self(IpAddr::V6(std::net::Ipv6Addr::from(octets)))
                }
            },
            v4 => Self(v4),
        }
    }
}

impl std::fmt::Display for ClientBucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            IpAddr::V4(v4) => write!(f, "{v4}"),
            IpAddr::V6(v6) => write!(f, "{v6}/{IPV6_CLIENT_PREFIX_BITS}"),
        }
    }
}

/// How long an idle entry is kept.
///
/// A bucket refills continuously, so one untouched for this long is
/// indistinguishable from a fresh one. Auth-failure entries are held longer by
/// their own window, checked on read.
const ENTRY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Thread-safe rate limiter with per-IP and per-tenant limiting.
///
/// # Bounded by construction
///
/// State is held in LRU caches with a capacity and an idle timeout, not in
/// unbounded maps swept by a periodic task. That is a deliberate change: the
/// sweep existed, was tested, and was **never scheduled**, so the maps grew for
/// the life of the process. A bound that depends on somebody remembering to call
/// a cleanup function is not a bound.
///
/// Eviction is safe in both directions. Dropping a bucket early gives that client
/// a fresh allowance — bounded by the LRU order, so it costs an attacker more
/// traffic than it saves. Dropping a *ban* early would be worse, so bans are
/// checked against a deadline stored in the entry and the ban duration is well
/// inside the idle timeout.
pub struct RateLimiter {
    config: RateLimitConfig,
    /// Per-client token buckets. Keyed by [`ClientBucket`], not by address.
    ip_limiters: Cache<ClientBucket, Arc<Mutex<TokenBucket>>>,
    /// Per-tenant token buckets.
    tenant_limiters: Cache<String, Arc<Mutex<TokenBucket>>>,
    /// Auth failure tracker, keyed the same way.
    auth_failures: Cache<ClientBucket, Arc<Mutex<AuthFailureEntry>>>,
}

impl RateLimiter {
    /// Creates a new rate limiter with the given configuration.
    pub fn new(config: RateLimitConfig) -> Self {
        fn bounded<K, V>() -> Cache<K, V>
        where
            K: std::hash::Hash + Eq + Send + Sync + 'static,
            V: Clone + Send + Sync + 'static,
        {
            Cache::builder()
                .max_capacity(MAX_TRACKED_CLIENTS)
                .time_to_idle(ENTRY_IDLE_TIMEOUT)
                .build()
        }

        Self {
            config,
            ip_limiters: bounded(),
            tenant_limiters: bounded(),
            // Held for the auth-failure window rather than the shorter bucket
            // idle timeout, so a slow brute-force cannot reset its own counter by
            // simply pausing.
            auth_failures: Cache::builder()
                .max_capacity(MAX_TRACKED_CLIENTS)
                .time_to_idle(Duration::from_secs(3600))
                .build(),
        }
    }

    /// Returns the ban remaining seconds for an IP.
    pub fn ip_ban_remaining(&self, ip: &IpAddr) -> Option<u64> {
        self.auth_failures
            .get(&ClientBucket::of(*ip))
            .and_then(|entry| entry.lock().ban_remaining_secs())
    }

    /// Records a failed authentication attempt for an IP.
    pub fn record_auth_failure(&self, ip: &IpAddr) {
        let Some(lockout) = self.config.lockout else {
            return;
        };

        let bucket = ClientBucket::of(*ip);
        let entry = self
            .auth_failures
            .get_with(bucket, || Arc::new(Mutex::new(AuthFailureEntry::new())));

        let mut entry = entry.lock();

        // Reset if first failure was more than 1 hour ago
        if entry.first_failure.elapsed() > Duration::from_secs(3600) {
            *entry = AuthFailureEntry::new();
        }

        // Use saturating_add to prevent overflow (defense-in-depth)
        entry.failures = entry.failures.saturating_add(1);

        // Check if we should ban
        if entry.failures >= lockout.max_failures {
            entry.ban_until = Some(std::time::Instant::now() + lockout.duration);
            tracing::warn!(
                client = %bucket,
                failures = entry.failures,
                ban_duration_secs = lockout.duration.as_secs(),
                "IP banned due to excessive auth failures"
            );
        }
    }

    /// Records a successful authentication, resetting failure count.
    pub fn record_auth_success(&self, ip: &IpAddr) {
        if self.config.lockout.is_some() {
            self.auth_failures.invalidate(&ClientBucket::of(*ip));
        }
    }

    /// Admits a request from `ip`, or says when to come back.
    ///
    /// `None` means no per-address limit applies, so there is nothing to tell
    /// the client.
    pub fn check_ip_limit(&self, ip: &IpAddr) -> Result<Option<RateLimitInfo>, RateLimitExceeded> {
        if let Some(retry_after) = self.ip_ban_remaining(ip) {
            return Err(RateLimitExceeded {
                limit: None,
                retry_after: retry_after.max(1),
                limit_type: LimitType::IpBanned,
            });
        }
        let Some(quota) = self.config.per_ip else {
            return Ok(None);
        };
        let bucket = self
            .ip_limiters
            .get_with(ClientBucket::of(*ip), || TokenBucket::shared(quota));
        spend(&bucket, quota, LimitType::PerIp).map(Some)
    }

    /// Admits a request from an authenticated tenant, or says when to come back.
    pub fn check_tenant_limit(&self, tenant_id: &str) -> Result<(), RateLimitExceeded> {
        let Some(quota) = self.config.per_tenant else {
            return Ok(());
        };
        let bucket = self
            .tenant_limiters
            .get_with_by_ref(tenant_id, || TokenBucket::shared(quota));
        spend(&bucket, quota, LimitType::PerTenant).map(drop)
    }

    /// Number of clients currently tracked, for tests and diagnostics.
    ///
    /// There is deliberately no `cleanup()`. Eviction is a property of the data
    /// structure rather than an obligation on the caller: a method nothing calls
    /// leaves the maps it was meant to bound growing for the life of the
    /// process.
    pub fn tracked_clients(&self) -> u64 {
        self.ip_limiters.run_pending_tasks();
        self.ip_limiters.entry_count()
    }
}

/// Takes one token, or refuses.
fn spend(
    bucket: &Mutex<TokenBucket>,
    quota: Quota,
    limit_type: LimitType,
) -> Result<RateLimitInfo, RateLimitExceeded> {
    let mut bucket = bucket.lock();
    if bucket.try_acquire() {
        Ok(RateLimitInfo {
            limit: quota.per_minute,
            remaining: bucket.remaining(),
            reset_secs: bucket.full_in(),
        })
    } else {
        Err(RateLimitExceeded {
            limit: Some(quota.per_minute),
            retry_after: bucket.retry_after(),
            limit_type,
        })
    }
}

// ============================================================================
// Rate Limit Info
// ============================================================================

/// What a client has left after an admitted request.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitInfo {
    /// Requests per minute, sustained.
    pub limit: u32,
    /// Requests that would be admitted right now.
    pub remaining: u32,
    /// Seconds until the full burst is available again.
    pub reset_secs: u64,
}

impl RateLimitInfo {
    /// Returns response headers for this rate limit info.
    pub fn headers(&self) -> [(HeaderName, HeaderValue); 3] {
        [
            (LIMIT_HEADER, HeaderValue::from(self.limit)),
            (REMAINING_HEADER, HeaderValue::from(self.remaining)),
            (
                HeaderName::from_static("x-ratelimit-reset"),
                HeaderValue::from(self.reset_secs),
            ),
        ]
    }
}

const LIMIT_HEADER: HeaderName = HeaderName::from_static("x-ratelimit-limit");
const REMAINING_HEADER: HeaderName = HeaderName::from_static("x-ratelimit-remaining");

/// Which limit refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitType {
    /// Per-IP address limit.
    PerIp,
    /// Per-tenant limit.
    PerTenant,
    /// The address is shut out after repeated authentication failures.
    IpBanned,
}

// ============================================================================
// Rate Limit Exceeded
// ============================================================================

/// Error returned when rate limit is exceeded.
#[derive(Debug, Clone)]
pub struct RateLimitExceeded {
    /// Requests per minute allowed; `None` when the address is shut out.
    pub limit: Option<u32>,
    /// Seconds until retry is allowed.
    pub retry_after: u64,
    /// Type of limit that was exceeded.
    pub limit_type: LimitType,
}

impl std::fmt::Display for RateLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let retry = self.retry_after;
        match (self.limit_type, self.limit) {
            (LimitType::IpBanned, _) | (_, None) => write!(
                f,
                "This address is shut out after repeated authentication failures. Retry after {retry} seconds."
            ),
            (LimitType::PerIp, Some(limit)) => write!(
                f,
                "Rate limit exceeded for this address: {limit} requests/minute. Retry after {retry} seconds."
            ),
            (LimitType::PerTenant, Some(limit)) => write!(
                f,
                "Rate limit exceeded for this tenant: {limit} requests/minute. Retry after {retry} seconds."
            ),
        }
    }
}

/// Error response body for rate limit exceeded.
#[derive(Debug, Serialize)]
pub struct RateLimitErrorResponse {
    pub error: RateLimitErrorBody,
}

/// Error body with details.
#[derive(Debug, Serialize)]
pub struct RateLimitErrorBody {
    pub code: u16,
    pub message: String,
    #[serde(rename = "type")]
    pub error_type: String,
    pub retry_after: u64,
}

impl IntoResponse for RateLimitExceeded {
    fn into_response(self) -> Response {
        let body = RateLimitErrorResponse {
            error: RateLimitErrorBody {
                code: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                message: self.to_string(),
                // Named once, in `crate::error`. This layer having its own copy
                // is how the API reference came to document a type nothing
                // emitted.
                error_type: crate::error::RATE_LIMITED_TYPE.to_string(),
                retry_after: self.retry_after,
            },
        };

        let mut response = (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();

        let headers = response.headers_mut();
        headers.insert(
            axum::http::header::RETRY_AFTER,
            HeaderValue::from(self.retry_after),
        );
        if let Some(limit) = self.limit {
            headers.insert(LIMIT_HEADER, HeaderValue::from(limit));
            headers.insert(REMAINING_HEADER, HeaderValue::from(0));
        }

        response
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// The attack the module's own bound was written about and did not stop:
    /// one `/64` is 2^64 addresses, so a limiter keyed by address hands the
    /// attacker a fresh bucket per request and evicts every real client's.
    #[test]
    fn one_ipv6_prefix_is_one_client() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();

        assert_eq!(ClientBucket::of(a), ClientBucket::of(b));
        assert_ne!(ClientBucket::of(a), ClientBucket::of(other));
    }

    #[test]
    fn ipv4_clients_are_still_bucketed_individually() {
        let a: IpAddr = "203.0.113.1".parse().unwrap();
        let b: IpAddr = "203.0.113.2".parse().unwrap();
        assert_ne!(ClientBucket::of(a), ClientBucket::of(b));
    }

    /// A dual-stack listener reports an IPv4 peer as `::ffff:a.b.c.d`. Masking
    /// that to a `/64` would put the whole IPv4 internet in one bucket.
    #[test]
    fn a_mapped_ipv4_address_is_bucketed_as_ipv4() {
        let mapped: IpAddr = "::ffff:203.0.113.1".parse().unwrap();
        let plain: IpAddr = "203.0.113.1".parse().unwrap();
        let neighbour: IpAddr = "::ffff:203.0.113.2".parse().unwrap();

        assert_eq!(ClientBucket::of(mapped), ClientBucket::of(plain));
        assert_ne!(ClientBucket::of(mapped), ClientBucket::of(neighbour));
    }

    #[test]
    fn an_ipv6_flood_exhausts_one_bucket_rather_than_minting_one_each() {
        let limiter = RateLimiter::new(per_ip(60, 5));

        // Every request from a different address inside one /64.
        let mut refused = 0;
        for i in 0..50u16 {
            let ip: IpAddr = format!("2001:db8::{i:x}").parse().unwrap();
            if limiter.check_ip_limit(&ip).is_err() {
                refused += 1;
            }
        }

        assert!(
            refused > 0,
            "rotating addresses inside one /64 must not buy a fresh allowance"
        );
    }

    #[test]
    fn an_absurd_configured_rate_saturates_rather_than_wrapping() {
        let file = crate::config::RateLimitConfigFile {
            enabled: true,
            requests_per_second: u32::MAX,
            ..Default::default()
        };
        let config = RateLimitConfig::from(&file);
        assert_eq!(config.per_ip.unwrap().per_minute, u32::MAX);
        assert_eq!(config.per_tenant.unwrap().per_minute, u32::MAX);
    }

    fn test_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
    }

    fn per_ip(per_minute: u32, burst: u32) -> RateLimitConfig {
        RateLimitConfig {
            per_ip: Some(Quota { per_minute, burst }),
            ..RateLimitConfig::unlimited()
        }
    }

    fn lockout(max_failures: u32) -> RateLimitConfig {
        RateLimitConfig {
            lockout: Some(Lockout {
                max_failures,
                duration: Duration::from_secs(10),
            }),
            ..RateLimitConfig::unlimited()
        }
    }

    /// An embedded catalog limits no traffic unless told to, and still stops
    /// somebody guessing credentials.
    #[test]
    fn the_default_is_the_lockout_alone() {
        let limiter = RateLimiter::new(RateLimitConfig::default());
        let ip = test_ip();
        for _ in 0..10_000 {
            assert!(limiter.check_ip_limit(&ip).unwrap().is_none());
            assert!(limiter.check_tenant_limit("acme").is_ok());
        }
        for _ in 0..5 {
            limiter.record_auth_failure(&ip);
        }
        assert!(limiter.check_ip_limit(&ip).is_err());
    }

    #[test]
    fn failures_are_not_counted_when_tracking_is_off() {
        let limiter =
            RateLimiter::new(RateLimitConfig::from(&crate::config::RateLimitConfigFile {
                track_auth_failures: false,
                ..Default::default()
            }));
        let ip = test_ip();
        for _ in 0..50 {
            limiter.record_auth_failure(&ip);
        }
        assert!(limiter.check_ip_limit(&ip).is_ok());
    }

    #[test]
    fn a_burst_is_admitted_and_the_next_request_is_not() {
        let limiter = RateLimiter::new(per_ip(10, 5));
        let ip = test_ip();
        for left in (0..5).rev() {
            assert_eq!(
                limiter.check_ip_limit(&ip).unwrap().unwrap().remaining,
                left
            );
        }
        let refused = limiter.check_ip_limit(&ip).unwrap_err();
        assert_eq!(refused.limit_type, LimitType::PerIp);
        assert!(refused.retry_after >= 1);
    }

    #[test]
    fn repeated_failures_shut_an_address_out() {
        let limiter = RateLimiter::new(lockout(3));
        let ip = test_ip();
        limiter.record_auth_failure(&ip);
        limiter.record_auth_failure(&ip);
        assert!(limiter.check_ip_limit(&ip).is_ok());

        limiter.record_auth_failure(&ip);
        let refused = limiter.check_ip_limit(&ip).unwrap_err();
        assert_eq!(refused.limit_type, LimitType::IpBanned);
    }

    #[test]
    fn a_successful_authentication_clears_the_count() {
        let limiter = RateLimiter::new(lockout(3));
        let ip = test_ip();
        for _ in 0..5 {
            limiter.record_auth_failure(&ip);
            limiter.record_auth_failure(&ip);
            limiter.record_auth_success(&ip);
        }
        assert!(limiter.check_ip_limit(&ip).is_ok());
    }

    #[test]
    fn a_tenant_has_one_allowance_across_its_addresses() {
        let limiter = RateLimiter::new(RateLimitConfig {
            per_tenant: Some(Quota {
                per_minute: 5,
                burst: 3,
            }),
            ..RateLimitConfig::unlimited()
        });
        for _ in 0..3 {
            assert!(limiter.check_tenant_limit("acme").is_ok());
        }
        let refused = limiter.check_tenant_limit("acme").unwrap_err();
        assert_eq!(refused.limit_type, LimitType::PerTenant);
        assert!(limiter.check_tenant_limit("other").is_ok());
    }

    #[test]
    fn a_refusal_says_when_to_come_back() {
        let limiter = RateLimiter::new(per_ip(60, 1));
        let ip = test_ip();
        let _ = limiter.check_ip_limit(&ip);
        let response = limiter.check_ip_limit(&ip).unwrap_err().into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["retry-after"], "1");
        assert_eq!(response.headers()["x-ratelimit-limit"], "60");
        assert_eq!(response.headers()["x-ratelimit-remaining"], "0");
    }

    /// Tracking state is keyed by the client's own address, so it must be
    /// bounded by the data structure rather than by a sweep somebody has to
    /// remember to schedule.
    ///
    /// The previous implementation used unbounded maps with a `cleanup()` that
    /// was tested here and called from nowhere in the server, so a flood of
    /// distinct source addresses grew memory for the life of the process — a
    /// denial of service in the denial-of-service defence.
    #[test]
    fn tracked_clients_are_bounded() {
        let limiter = RateLimiter::new(per_ip(1000, 1000));

        // Far more distinct addresses than a real deployment sees, and trivial
        // for one host to produce from an IPv6 range.
        for i in 0..250_000u32 {
            let ip: IpAddr = std::net::Ipv4Addr::from(i).into();
            let _ = limiter.check_ip_limit(&ip);
        }

        let tracked = limiter.tracked_clients();
        assert!(
            tracked <= MAX_TRACKED_CLIENTS,
            "tracked {tracked} clients, over the {MAX_TRACKED_CLIENTS} bound"
        );
    }

    /// Eviction must not drop an active limit while it is still doing work: a
    /// client under the cap keeps its bucket across consecutive requests.
    #[test]
    fn an_active_client_keeps_its_bucket() {
        let limiter = RateLimiter::new(per_ip(10, 3));
        let ip: IpAddr = "192.168.1.1".parse().unwrap();

        assert!(limiter.check_ip_limit(&ip).is_ok());
        assert!(limiter.check_ip_limit(&ip).is_ok());
        assert!(limiter.check_ip_limit(&ip).is_ok());

        // The burst is spent; a fourth request must be refused rather than
        // served from a freshly created bucket.
        assert!(
            limiter.check_ip_limit(&ip).is_err(),
            "the bucket was recreated, so the limit did not apply"
        );
    }
}
