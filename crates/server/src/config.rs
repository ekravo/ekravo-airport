use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

use airport_protocol::DEFAULT_HEARTBEAT_MS;
use axum::http::header::HeaderValue;
use axum::http::uri::Authority;

/// How logs are emitted. JSON is the default in containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

/// In-process TLS, for deployments that do not terminate TLS at a proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("missing required environment variable {0}")]
    Missing(&'static str),
    #[error("invalid value for {name}: {message}")]
    Invalid { name: &'static str, message: String },
}

impl ConfigError {
    fn invalid(name: &'static str, message: impl Into<String>) -> Self {
        ConfigError::Invalid {
            name,
            message: message.into(),
        }
    }
}

/// Every runtime knob comes from the environment. See `.env.example` for the
/// documented list and defaults.
#[derive(Clone)]
pub struct Config {
    pub bind_addr: SocketAddr,
    /// Public origin used to build absolute WebSocket URLs in API responses.
    pub public_url: Option<String>,
    pub database_url: String,
    pub jwt_secret: String,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub pairing_ttl_secs: i64,
    pub ticket_ttl_secs: i64,
    pub max_payload_bytes: usize,
    pub max_frame_bytes: usize,
    pub max_queue_depth: usize,
    pub offline_queue_limit: i64,
    pub message_ttl_secs: i64,
    pub retention_secs: i64,
    pub heartbeat_interval_secs: u64,
    pub messages_per_second: u32,
    pub message_burst: u32,
    pub auth_attempts_per_minute: u32,
    /// Separate budget for `/tickets`, so a device reconnecting cannot spend
    /// its owner's login budget and every connection slot can obtain a ticket.
    pub ticket_attempts_per_minute: u32,
    /// Connection attempts per client IP per minute. `/v1/connect` is the only
    /// unauthenticated route that writes (it consumes a ticket), so it needs a
    /// bound of its own; the budget is per IP rather than per account because a
    /// caller that has not been authenticated yet has no account.
    pub connect_attempts_per_minute: u32,
    pub allow_registration: bool,
    pub trusted_origins: Vec<String>,
    pub log_format: LogFormat,
    pub max_connections_per_user: usize,
    pub max_devices_per_user: i64,
    pub replay_batch: i64,
    pub require_e2ee: bool,
    /// Operator-held secret that lets a `service` owner act across owner
    /// boundaries. `None` disables cross-owner access entirely, which is the
    /// safe default: today's shared-account behaviour then has to be opted
    /// into. See [`crate::owner`].
    pub service_admin_token: Option<String>,
    pub tls: Option<TlsConfig>,
    pub trust_proxy: bool,
}

/// Never print the signing key, even if a future caller logs the whole config.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("bind_addr", &self.bind_addr)
            .field("public_url", &self.public_url)
            .field("database_url", &self.database_url)
            .field("jwt_secret", &"<redacted>")
            .field("tls", &self.tls)
            .field("trusted_origins", &self.trusted_origins)
            .field("allow_registration", &self.allow_registration)
            .field("require_e2ee", &self.require_e2ee)
            .field("trust_proxy", &self.trust_proxy)
            .field("log_format", &self.log_format)
            .finish_non_exhaustive()
    }
}

/// The signing key published in this repository and in `.env.example`. It is
/// long enough to pass the length check, but anyone who can read the source can
/// mint tokens with it, so a production server must refuse to start with it.
pub const PUBLISHED_DEV_SECRET: &str = "airport-development-secret-not-for-production-use";

/// Read one variable.
///
/// A value that is not valid UTF-8 is an error, not an absent variable.
/// `env::var` reports it as `NotUnicode`, and turning that into `None` made
/// `AIRPORT_TLS_CERT` silently fall back to "no TLS": the server would then
/// listen in plaintext with no diagnostic at all.
fn var(name: &'static str) -> Result<Option<String>, ConfigError> {
    match env::var(name) {
        Ok(value) => Ok(Some(value.trim().to_string()).filter(|value| !value.is_empty())),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(ConfigError::invalid(
            name,
            "is not valid UTF-8; it cannot be used, and ignoring it would silently change the \
             server's security posture (for a TLS path that means plaintext)",
        )),
    }
}

fn parse<T>(name: &'static str, default: T) -> Result<T, ConfigError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    match var(name)? {
        Some(raw) => raw
            .parse::<T>()
            .map_err(|error| ConfigError::invalid(name, error.to_string())),
        None => Ok(default),
    }
}

fn parse_bool(name: &'static str, default: bool) -> Result<bool, ConfigError> {
    match var(name)?.as_deref() {
        None => Ok(default),
        Some("1" | "true" | "TRUE" | "yes" | "on") => Ok(true),
        Some("0" | "false" | "FALSE" | "no" | "off") => Ok(false),
        Some(other) => Err(ConfigError::invalid(
            name,
            format!("expected true or false, got `{other}`"),
        )),
    }
}

/// Validate an HTTP origin: scheme, non-empty host, and no path, query,
/// fragment, userinfo, wildcard, or whitespace. Both CORS and absolute ticket
/// URLs depend on this shape; accepting a path here would silently produce a
/// malformed WebSocket URL later.
fn validate_origin(name: &'static str, origin: &str) -> Result<(), ConfigError> {
    if !(origin.starts_with("https://") || origin.starts_with("http://")) {
        return Err(ConfigError::invalid(
            name,
            format!("origin `{origin}` must start with http:// or https://"),
        ));
    }
    if origin
        .chars()
        .any(|character| character.is_whitespace() || matches!(character, '*' | '\\'))
    {
        return Err(ConfigError::invalid(
            name,
            format!("origin `{origin}` is not a literal origin"),
        ));
    }
    // An origin is serialized as ASCII and compared byte for byte. `HeaderValue`
    // would happily accept the raw UTF-8 bytes of `https://exämple.com`, but no
    // browser ever sends that, so such an entry can only refuse every request
    // that carries the real (punycode) origin.
    if !origin.is_ascii() {
        return Err(ConfigError::invalid(
            name,
            format!(
                "origin `{origin}` is not ASCII; use its punycode form, which is what a \
                 browser sends"
            ),
        ));
    }
    let rest = origin.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    let authority = Authority::from_str(rest).ok();
    let port = if rest.starts_with('[') {
        rest.rsplit_once("]:")
    } else {
        rest.rsplit_once(':')
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest.starts_with(':')
        || rest.ends_with(':')
        || authority
            .as_ref()
            .is_none_or(|authority| authority.host().is_empty())
        || port.is_some_and(|(_, port)| port.parse::<u16>().is_err())
    {
        return Err(ConfigError::invalid(
            name,
            format!("origin `{origin}` must be a host with an optional port, not a URL with a path or credentials"),
        ));
    }
    Ok(())
}

fn parse_origins(name: &'static str, default: Vec<String>) -> Result<Vec<String>, ConfigError> {
    // `var` maps a set-but-blank value to `None`, which is the same shape as an
    // unset variable. For this control that difference matters: an empty list
    // is the sentinel that disables CORS *and* removes the WebSocket Origin
    // gate, so a variable the operator did set must never produce it silently.
    let raw = match var(name)? {
        Some(raw) => raw,
        None => {
            if env::var_os(name).is_some() {
                return Err(ConfigError::invalid(
                    name,
                    "is set but empty; unset it to disable cross-origin access, or list at \
                     least one http(s) origin",
                ));
            }
            return Ok(default);
        }
    };
    let mut origins = Vec::new();
    for entry in raw.split(',') {
        let origin = entry.trim().trim_end_matches('/');
        if origin.is_empty() {
            continue;
        }
        validate_origin(name, origin)?;
        // Schemes and hosts are case-insensitive and browsers send lowercase.
        origins.push(origin.to_ascii_lowercase());
    }
    if origins.is_empty() {
        return Err(ConfigError::invalid(
            name,
            format!(
                "`{raw}` lists no origins; an empty list disables CORS and the WebSocket \
                 Origin check, so unset it or name at least one http(s) origin"
            ),
        ));
    }
    Ok(origins)
}

impl Config {
    /// Read and validate configuration from the process environment.
    ///
    /// The environment file itself is loaded by `main` (`.env` by default, or
    /// `AIRPORT_ENV_FILE`), so this function only sees ordinary variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        // A loopback default keeps a plaintext instance off the network unless
        // the operator asks otherwise. Containers and proxies set
        // AIRPORT_BIND_ADDR=0.0.0.0:8787 explicitly.
        let bind_addr: SocketAddr = var("AIRPORT_BIND_ADDR")?
            .unwrap_or_else(|| "127.0.0.1:8787".to_string())
            .parse()
            .map_err(|error| ConfigError::invalid("AIRPORT_BIND_ADDR", format!("{error}")))?;

        let jwt_secret =
            var("AIRPORT_JWT_SECRET")?.ok_or(ConfigError::Missing("AIRPORT_JWT_SECRET"))?;
        if jwt_secret.len() < 32 {
            return Err(ConfigError::invalid(
                "AIRPORT_JWT_SECRET",
                "must be at least 32 characters; generate one with `openssl rand -base64 48`",
            ));
        }
        // Long enough to pass the check above, but published in this repository:
        // anyone with the source can forge an access token.
        if jwt_secret == PUBLISHED_DEV_SECRET {
            return Err(ConfigError::invalid(
                "AIRPORT_JWT_SECRET",
                "is the development secret published in this repository, so anyone can forge \
                 tokens with it; generate a private one with `openssl rand -base64 48`",
            ));
        }

        let database_url =
            var("AIRPORT_DATABASE_URL")?.unwrap_or_else(|| "sqlite://data/airport.db".to_string());

        let max_payload_bytes: usize = parse("AIRPORT_MAX_PAYLOAD_BYTES", 256 * 1024)?;
        if !(1024..=8 * 1024 * 1024).contains(&max_payload_bytes) {
            return Err(ConfigError::invalid(
                "AIRPORT_MAX_PAYLOAD_BYTES",
                "must be between 1024 and 8388608",
            ));
        }
        let max_frame_bytes: usize = parse("AIRPORT_MAX_FRAME_BYTES", 1024 * 1024)?;
        if max_frame_bytes < max_payload_bytes || max_frame_bytes > 8 * 1024 * 1024 {
            return Err(ConfigError::invalid(
                "AIRPORT_MAX_FRAME_BYTES",
                "must be at least AIRPORT_MAX_PAYLOAD_BYTES and at most 8388608",
            ));
        }

        let tls_cert = var("AIRPORT_TLS_CERT")?;
        let tls_key = var("AIRPORT_TLS_KEY")?;
        let tls = match (tls_cert, tls_key) {
            (Some(cert), Some(key)) => Some(TlsConfig {
                cert_path: PathBuf::from(cert),
                key_path: PathBuf::from(key),
            }),
            (None, None) => None,
            _ => {
                return Err(ConfigError::invalid(
                    "AIRPORT_TLS_CERT",
                    "set both AIRPORT_TLS_CERT and AIRPORT_TLS_KEY, or neither",
                ))
            }
        };

        let public_url =
            var("AIRPORT_PUBLIC_URL")?.map(|value| value.trim_end_matches('/').to_string());
        if let Some(url) = &public_url {
            validate_origin("AIRPORT_PUBLIC_URL", url)?;
        }

        let log_format = match var("AIRPORT_LOG_FORMAT")?.as_deref() {
            None | Some("json") => LogFormat::Json,
            Some("text" | "pretty") => LogFormat::Text,
            Some(other) => {
                return Err(ConfigError::invalid(
                    "AIRPORT_LOG_FORMAT",
                    format!("expected json or text, got `{other}`"),
                ))
            }
        };

        let heartbeat_secs: u64 = parse(
            "AIRPORT_HEARTBEAT_INTERVAL_SECS",
            DEFAULT_HEARTBEAT_MS / 1000,
        )?;
        if !(5..=120).contains(&heartbeat_secs) {
            return Err(ConfigError::invalid(
                "AIRPORT_HEARTBEAT_INTERVAL_SECS",
                "must be between 5 and 120",
            ));
        }

        let message_ttl_secs: i64 = parse("AIRPORT_MESSAGE_TTL_SECS", 24 * 60 * 60)?;
        if message_ttl_secs < 60 {
            return Err(ConfigError::invalid(
                "AIRPORT_MESSAGE_TTL_SECS",
                "must be at least 60 seconds",
            ));
        }

        let max_connections_per_user: usize = parse("AIRPORT_MAX_CONNECTIONS_PER_USER", 20)?;
        // Default to four tickets per connection slot: a reconnect storm can
        // retry each device several times inside one window without starving
        // the rest of the account.
        let ticket_default = max_connections_per_user
            .saturating_mul(4)
            .try_into()
            .unwrap_or(u32::MAX);
        let config = Self {
            bind_addr,
            public_url,
            database_url,
            jwt_secret,
            access_token_ttl_secs: parse("AIRPORT_ACCESS_TOKEN_TTL_SECS", 900)?,
            refresh_token_ttl_secs: parse("AIRPORT_REFRESH_TOKEN_TTL_SECS", 30 * 24 * 60 * 60)?,
            pairing_ttl_secs: parse("AIRPORT_PAIRING_TTL_SECS", 600)?,
            ticket_ttl_secs: parse("AIRPORT_TICKET_TTL_SECS", 90)?,
            max_payload_bytes,
            max_frame_bytes,
            max_queue_depth: parse("AIRPORT_MAX_QUEUE_DEPTH", 256)?,
            offline_queue_limit: parse("AIRPORT_OFFLINE_QUEUE_LIMIT", 500)?,
            message_ttl_secs,
            retention_secs: parse("AIRPORT_RETENTION_SECS", 7 * 24 * 60 * 60)?,
            heartbeat_interval_secs: heartbeat_secs,
            messages_per_second: parse("AIRPORT_MESSAGES_PER_SECOND", 20)?,
            message_burst: parse("AIRPORT_MESSAGE_BURST", 40)?,
            auth_attempts_per_minute: parse("AIRPORT_AUTH_ATTEMPTS_PER_MINUTE", 10)?,
            ticket_attempts_per_minute: parse(
                "AIRPORT_TICKET_ATTEMPTS_PER_MINUTE",
                ticket_default,
            )?,
            connect_attempts_per_minute: parse("AIRPORT_CONNECT_ATTEMPTS_PER_MINUTE", 600)?,
            allow_registration: parse_bool("AIRPORT_ALLOW_REGISTRATION", true)?,
            trusted_origins: parse_origins("AIRPORT_TRUSTED_ORIGINS", Vec::new())?,
            log_format,
            max_connections_per_user,
            max_devices_per_user: parse("AIRPORT_MAX_DEVICES_PER_USER", 25)?,
            replay_batch: parse("AIRPORT_REPLAY_BATCH", 100)?,
            require_e2ee: parse_bool("AIRPORT_REQUIRE_E2EE", false)?,
            service_admin_token: var("AIRPORT_SERVICE_ADMIN_TOKEN")?,
            tls,
            trust_proxy: parse_bool("AIRPORT_TRUST_PROXY", false)?,
        };
        config.validate()?;
        if config.is_plaintext_on_a_public_interface() {
            tracing::warn!(
                bind = %config.bind_addr,
                "listening without TLS on a non-loopback address: bearer credentials and message \
                 contents cross the network in cleartext. Configure AIRPORT_TLS_CERT and \
                 AIRPORT_TLS_KEY, or bind 127.0.0.1 behind a TLS-terminating proxy."
            );
        }
        Ok(config)
    }

    /// True when the process accepts connections from other hosts and has no
    /// TLS of its own, so every request and WebSocket frame is in the clear.
    pub fn is_plaintext_on_a_public_interface(&self) -> bool {
        self.tls.is_none() && !self.bind_addr.ip().is_loopback()
    }

    /// Reject values that parse but cannot work. A zero queue depth, a ticket
    /// that expires instantly, or a retention window shorter than the message
    /// TTL would all produce a running but broken instance, so startup fails
    /// instead of discovering it under load.
    fn validate(&self) -> Result<(), ConfigError> {
        if let Some(url) = &self.public_url {
            validate_origin("AIRPORT_PUBLIC_URL", url)?;
            // An https origin makes `websocket_url` emit `wss://`, so a server
            // with no TLS of its own would hand every client a URL it cannot
            // serve. A proxy that terminates TLS is the one supported exception,
            // and the operator declares it with AIRPORT_TRUST_PROXY.
            let secure = url.starts_with("https://") || url.starts_with("wss://");
            if secure && self.tls.is_none() && !self.trust_proxy {
                return Err(ConfigError::invalid(
                    "AIRPORT_PUBLIC_URL",
                    "is https:// but no in-process TLS is configured, so clients would be handed \
                     a wss:// URL this server cannot serve; set AIRPORT_TLS_CERT and \
                     AIRPORT_TLS_KEY, or set AIRPORT_TRUST_PROXY=true when a proxy in front \
                     terminates TLS",
                ));
            }
        }

        fn range(name: &'static str, value: i64, min: i64, max: i64) -> Result<(), ConfigError> {
            if (min..=max).contains(&value) {
                Ok(())
            } else {
                Err(ConfigError::invalid(
                    name,
                    format!("must be between {min} and {max}"),
                ))
            }
        }

        // `build_router` used to drop an origin that `HeaderValue` rejects, so a
        // typo started cleanly and then vanished: every cross-origin request was
        // refused with no diagnostic at all. Startup must fail instead.
        for origin in &self.trusted_origins {
            // The shape check is also applied here, not only in `parse_origins`,
            // so a config built in code cannot carry an origin that is not
            // ASCII (and therefore not one a browser will ever send).
            validate_origin("AIRPORT_TRUSTED_ORIGINS", origin)?;
            HeaderValue::from_str(origin).map_err(|_| {
                ConfigError::invalid(
                    "AIRPORT_TRUSTED_ORIGINS",
                    format!("origin `{origin}` is not a valid HTTP header value"),
                )
            })?;
        }

        range(
            "AIRPORT_ACCESS_TOKEN_TTL_SECS",
            self.access_token_ttl_secs,
            60,
            86_400,
        )?;
        range(
            "AIRPORT_REFRESH_TOKEN_TTL_SECS",
            self.refresh_token_ttl_secs,
            self.access_token_ttl_secs,
            31_536_000,
        )?;
        range("AIRPORT_PAIRING_TTL_SECS", self.pairing_ttl_secs, 60, 3600)?;
        range("AIRPORT_TICKET_TTL_SECS", self.ticket_ttl_secs, 15, 600)?;
        range(
            "AIRPORT_MAX_QUEUE_DEPTH",
            self.max_queue_depth as i64,
            16,
            4096,
        )?;
        range(
            "AIRPORT_OFFLINE_QUEUE_LIMIT",
            self.offline_queue_limit,
            1,
            100_000,
        )?;
        range(
            "AIRPORT_MESSAGE_TTL_SECS",
            self.message_ttl_secs,
            60,
            2_592_000,
        )?;
        range(
            "AIRPORT_RETENTION_SECS",
            self.retention_secs,
            self.message_ttl_secs,
            31_536_000,
        )?;
        range(
            "AIRPORT_MESSAGES_PER_SECOND",
            self.messages_per_second as i64,
            1,
            10_000,
        )?;
        range(
            "AIRPORT_MESSAGE_BURST",
            self.message_burst as i64,
            1,
            1_000_000,
        )?;
        range(
            "AIRPORT_AUTH_ATTEMPTS_PER_MINUTE",
            self.auth_attempts_per_minute as i64,
            1,
            10_000,
        )?;
        range(
            "AIRPORT_MAX_CONNECTIONS_PER_USER",
            self.max_connections_per_user as i64,
            1,
            10_000,
        )?;
        range(
            "AIRPORT_TICKET_ATTEMPTS_PER_MINUTE",
            self.ticket_attempts_per_minute as i64,
            1,
            1_000_000,
        )?;
        range(
            "AIRPORT_CONNECT_ATTEMPTS_PER_MINUTE",
            self.connect_attempts_per_minute as i64,
            1,
            1_000_000,
        )?;
        range(
            "AIRPORT_MAX_DEVICES_PER_USER",
            self.max_devices_per_user,
            1,
            10_000,
        )?;
        range("AIRPORT_REPLAY_BATCH", self.replay_batch, 1, 1_000_000)?;
        // Clients treat 90 s of silence as a dead connection. A heartbeat above
        // 120 s would make every client reconnect forever, so the documented
        // contract is enforced for every constructor, not just `from_env`.
        range(
            "AIRPORT_HEARTBEAT_INTERVAL_SECS",
            self.heartbeat_interval_secs as i64,
            5,
            120,
        )?;
        if let Some(token) = &self.service_admin_token {
            // A short capability is brute-forceable, and it is the only thing
            // standing between a service account and every owner on the
            // instance. Reject it at startup rather than run weak.
            if token.chars().count() < crate::owner::MIN_ADMIN_CAPABILITY_LEN {
                return Err(ConfigError::invalid(
                    "AIRPORT_SERVICE_ADMIN_TOKEN",
                    format!(
                        "must be at least {} characters; generate one with `openssl rand -base64 48`",
                        crate::owner::MIN_ADMIN_CAPABILITY_LEN
                    ),
                ));
            }
            if token.chars().any(char::is_control) {
                return Err(ConfigError::invalid(
                    "AIRPORT_SERVICE_ADMIN_TOKEN",
                    "must not contain control characters",
                ));
            }
        }
        Ok(())
    }

    /// Deterministic development configuration used by tests and examples.
    /// It is never read from the environment and must not be used in production
    /// because the JWT secret is public.
    pub fn dev_defaults() -> Self {
        let config = Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            public_url: None,
            database_url: "sqlite::memory:".into(),
            jwt_secret: PUBLISHED_DEV_SECRET.into(),
            access_token_ttl_secs: 900,
            refresh_token_ttl_secs: 30 * 24 * 60 * 60,
            pairing_ttl_secs: 600,
            ticket_ttl_secs: 90,
            max_payload_bytes: 256 * 1024,
            max_frame_bytes: 1024 * 1024,
            max_queue_depth: 256,
            offline_queue_limit: 100,
            message_ttl_secs: 24 * 60 * 60,
            retention_secs: 7 * 24 * 60 * 60,
            heartbeat_interval_secs: 25,
            messages_per_second: 50,
            message_burst: 100,
            auth_attempts_per_minute: 1000,
            ticket_attempts_per_minute: 80,
            connect_attempts_per_minute: 600,
            allow_registration: true,
            trusted_origins: Vec::new(),
            log_format: LogFormat::Text,
            max_connections_per_user: 20,
            max_devices_per_user: 25,
            replay_batch: 100,
            require_e2ee: false,
            service_admin_token: None,
            tls: None,
            trust_proxy: false,
        };
        debug_assert!(
            config.validate().is_ok(),
            "development defaults must satisfy the production rules"
        );
        config
    }

    pub fn heartbeat_ms(&self) -> u64 {
        self.heartbeat_interval_secs * 1000
    }

    /// Absolute `ws(s)://…/v1/connect` URL for API responses, when a public URL
    /// is configured.
    pub fn websocket_url(&self, ticket: &str) -> Option<String> {
        self.public_url.as_ref().map(|base| {
            let scheme = if base.starts_with("https://") {
                "wss://"
            } else {
                "ws://"
            };
            let host = base
                .trim_start_matches("https://")
                .trim_start_matches("http://");
            format!("{scheme}{host}/v1/connect?ticket={ticket}")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn development_defaults_are_valid() {
        assert!(Config::dev_defaults().validate().is_ok());
    }

    #[test]
    fn rejects_values_that_parse_but_cannot_work() {
        let mut config = Config::dev_defaults();
        config.max_queue_depth = 0;
        assert!(config.validate().is_err());

        let mut config = Config::dev_defaults();
        config.ticket_ttl_secs = 0;
        assert!(config.validate().is_err());

        let mut config = Config::dev_defaults();
        config.retention_secs = config.message_ttl_secs - 1;
        assert!(config.validate().is_err());

        let mut config = Config::dev_defaults();
        config.refresh_token_ttl_secs = config.access_token_ttl_secs - 1;
        assert!(config.validate().is_err());

        let mut config = Config::dev_defaults();
        config.messages_per_second = 0;
        assert!(config.validate().is_err());

        let mut config = Config::dev_defaults();
        config.connect_attempts_per_minute = 0;
        assert!(config.validate().is_err());
    }

    /// An origin that cannot be an HTTP header value used to be dropped when the
    /// router was built: the server started cleanly, the entry vanished, and if
    /// it was the only one every cross-origin request was refused with no
    /// diagnostic. Startup must fail instead.
    #[test]
    fn an_origin_that_cannot_be_a_header_value_is_rejected() {
        // `HeaderValue` accepts the raw UTF-8 bytes of `https://exämple.com`, but
        // no browser ever sends that: the punycode form is what arrives.
        let mut config = Config::dev_defaults();
        config.trusted_origins = vec!["https://exämple.com".into()];
        let error = config
            .validate()
            .expect_err("a non-ASCII origin must not start");
        assert!(error.to_string().contains("ASCII"), "{error}");

        // A control character cannot be a header value at all.
        let mut config = Config::dev_defaults();
        config.trusted_origins = vec!["https://app.example.com\u{7}".into()];
        let error = config
            .validate()
            .expect_err("a control character must not start");
        assert!(
            error.to_string().contains("AIRPORT_TRUSTED_ORIGINS"),
            "{error}"
        );

        // The ASCII form is accepted, and it is what a browser sends.
        let mut config = Config::dev_defaults();
        config.trusted_origins = vec!["https://app.example.com".into()];
        assert!(config.validate().is_ok());
    }

    #[test]
    fn a_non_ascii_trusted_origin_fails_startup() {
        let secret = "a".repeat(48);
        let _env = EnvGuard::new(&[
            ("AIRPORT_JWT_SECRET", secret.as_str()),
            ("AIRPORT_TRUSTED_ORIGINS", "https://exämple.com"),
        ]);
        let error = Config::from_env().expect_err("a non-ASCII origin must fail startup");
        assert!(
            error.to_string().contains("AIRPORT_TRUSTED_ORIGINS"),
            "{error}"
        );
    }

    #[test]
    fn rejects_a_heartbeat_interval_that_breaks_the_silence_contract() {
        // Clients reconnect after 90 s of silence, so a slower heartbeat would
        // loop forever. `validate` must catch it for every constructor, not
        // only for values read from the environment.
        let mut config = Config::dev_defaults();
        config.heartbeat_interval_secs = 0;
        assert!(config.validate().is_err());

        let mut config = Config::dev_defaults();
        config.heartbeat_interval_secs = 4;
        assert!(config.validate().is_err());

        let mut config = Config::dev_defaults();
        config.heartbeat_interval_secs = 121;
        assert!(config.validate().is_err());

        let mut config = Config::dev_defaults();
        config.heartbeat_interval_secs = 120;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn debug_output_never_contains_the_signing_key() {
        let config = Config::dev_defaults();
        let rendered = format!("{config:?}");
        assert!(!rendered.contains(&config.jwt_secret));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn public_url_must_be_an_origin_without_a_path_or_credentials() {
        let mut config = Config::dev_defaults();
        // The scheme/TLS cross-check is covered separately; this test is about
        // the shape of the origin itself.
        config.trust_proxy = true;

        config.public_url = Some("https://airport.example.com".into());
        assert!(config.validate().is_ok());

        config.public_url = Some("https://airport.example.com/base".into());
        assert!(config.validate().is_err());

        config.public_url = Some("https://user:password@airport.example.com".into());
        assert!(config.validate().is_err());

        config.public_url = Some("ftp://airport.example.com".into());
        assert!(config.validate().is_err());

        config.public_url = Some("https://:8787".into());
        assert!(config.validate().is_err());

        config.public_url = Some("https://airport.example.com:".into());
        assert!(config.validate().is_err());
    }

    #[test]
    fn an_https_public_url_requires_tls_or_a_trusted_proxy() {
        let mut config = Config::dev_defaults();
        config.public_url = Some("https://airport.example.com".into());
        // No TLS, no proxy: clients would get a wss:// URL this server cannot
        // serve, so startup must fail instead of handing one out.
        assert!(config.validate().is_err());

        config.tls = Some(TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
        });
        assert!(config.validate().is_ok());

        // The documented reverse-proxy deployment: TLS is terminated upstream.
        let mut config = Config::dev_defaults();
        config.public_url = Some("https://airport.example.com".into());
        config.trust_proxy = true;
        assert!(config.validate().is_ok());

        // A plaintext origin never claims a scheme the process cannot serve.
        let mut config = Config::dev_defaults();
        config.public_url = Some("http://airport.example.com".into());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn a_plaintext_public_bind_is_reported_and_the_default_is_loopback() {
        let mut config = Config::dev_defaults();
        assert!(
            !config.is_plaintext_on_a_public_interface(),
            "the development default binds loopback"
        );

        config.bind_addr = SocketAddr::from(([0, 0, 0, 0], 8787));
        assert!(config.is_plaintext_on_a_public_interface());

        config.tls = Some(TlsConfig {
            cert_path: "cert.pem".into(),
            key_path: "key.pem".into(),
        });
        assert!(!config.is_plaintext_on_a_public_interface());

        // The environment default is loopback too: a plaintext instance must
        // not be reachable from the network unless the operator asks for it.
        let _env = EnvGuard::new(&[("AIRPORT_JWT_SECRET", "a".repeat(48).as_str())]);
        let config = Config::from_env().expect("a generated secret is enough");
        assert_eq!(config.bind_addr, SocketAddr::from(([127, 0, 0, 1], 8787)));
        assert!(!config.is_plaintext_on_a_public_interface());
    }

    /// Serialises tests that mutate the process environment, which `from_env`
    /// reads. The guard restores every `AIRPORT_*` variable it touched. Only one
    /// guard may be alive at a time: the lock is not reentrant, so a second
    /// `EnvGuard` in the same scope would deadlock the test thread.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        saved: Vec<(String, Option<std::ffi::OsString>)>,
    }

    impl EnvGuard {
        fn new(pairs: &[(&str, &str)]) -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
            // Start from a clean slate: an ambient AIRPORT_* variable in the
            // developer's shell must not change what a test is asserting.
            let mut saved = Vec::new();
            for (name, value) in std::env::vars_os() {
                let name = name.to_string_lossy().to_string();
                if name.starts_with("AIRPORT_") {
                    std::env::remove_var(&name);
                    saved.push((name, Some(value)));
                }
            }
            for (name, value) in pairs {
                saved.push(((*name).to_string(), std::env::var_os(name)));
                std::env::set_var(name, value);
            }
            Self { _lock: lock, saved }
        }

        fn set_raw(&self, name: &str, value: std::ffi::OsString) {
            std::env::set_var(name, value);
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // Reversed so a variable saved twice ends at its original value.
            for (name, value) in self.saved.iter().rev() {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }
    }

    #[test]
    fn the_published_development_secret_is_rejected() {
        let different = format!("{PUBLISHED_DEV_SECRET}.");
        {
            let _env = EnvGuard::new(&[("AIRPORT_JWT_SECRET", PUBLISHED_DEV_SECRET)]);
            let error = Config::from_env().expect_err("the published secret must not be accepted");
            let rendered = error.to_string();
            assert!(rendered.contains("AIRPORT_JWT_SECRET"), "{rendered}");
            assert!(rendered.contains("published"), "{rendered}");
        }

        // One character different is not the published value.
        let _env = EnvGuard::new(&[("AIRPORT_JWT_SECRET", different.as_str())]);
        assert!(Config::from_env().is_ok());
    }

    #[test]
    fn a_secret_that_is_too_short_is_still_rejected() {
        let _env = EnvGuard::new(&[("AIRPORT_JWT_SECRET", "too-short")]);
        assert!(Config::from_env().is_err());
    }

    #[test]
    fn trusted_origins_set_but_empty_is_rejected() {
        let secret = "a".repeat(48);
        // `[]` is the sentinel that turns CORS *and* the WebSocket Origin gate
        // off, so a comma-only value must fail instead of failing open.
        for value in [",,", " , ", ""] {
            let _env = EnvGuard::new(&[
                ("AIRPORT_JWT_SECRET", secret.as_str()),
                ("AIRPORT_TRUSTED_ORIGINS", value),
            ]);
            let error = Config::from_env().expect_err("empty origin list must fail");
            assert!(
                error.to_string().contains("AIRPORT_TRUSTED_ORIGINS"),
                "{error}"
            );
        }

        // A real origin still parses, and an unset variable stays the default.
        {
            let _env = EnvGuard::new(&[
                ("AIRPORT_JWT_SECRET", secret.as_str()),
                ("AIRPORT_TRUSTED_ORIGINS", "https://app.example.com,,"),
            ]);
            let config = Config::from_env().expect("a listed origin is enough");
            assert_eq!(config.trusted_origins, vec!["https://app.example.com"]);
        }

        let _env = EnvGuard::new(&[("AIRPORT_JWT_SECRET", secret.as_str())]);
        let config = Config::from_env().expect("unset is not empty");
        assert!(config.trusted_origins.is_empty());
    }

    /// A non-UTF-8 TLS path used to become `None`, which starts the server in
    /// plaintext with no diagnostic. It must be an error instead.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_tls_path_is_an_error_not_plaintext() {
        use std::os::unix::ffi::OsStringExt;

        let secret = "a".repeat(48);
        let env = EnvGuard::new(&[("AIRPORT_JWT_SECRET", secret.as_str())]);
        env.set_raw(
            "AIRPORT_TLS_CERT",
            std::ffi::OsString::from_vec(b"/etc/airport/cer\xfft.pem".to_vec()),
        );
        let error = Config::from_env().expect_err("a non-UTF-8 path cannot be used");
        assert!(error.to_string().contains("AIRPORT_TLS_CERT"), "{error}");
        assert!(error.to_string().contains("UTF-8"), "{error}");
    }
}
