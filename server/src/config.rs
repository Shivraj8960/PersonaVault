use std::{
    collections::HashMap,
    env,
    net::IpAddr,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

const DEFAULT_HOST: &str = "127.0.0.1";
const DEFAULT_PORT: &str = "8001";
const DEFAULT_MAX_CONNECTIONS: &str = "5";
const DEFAULT_BUSY_TIMEOUT_MS: &str = "5000";
const DEFAULT_SESSION_TTL_SECONDS: &str = "86400";
const DEFAULT_SESSION_IDLE_TTL_SECONDS: u64 = 1800;
const DEFAULT_COOKIE_SECURE: &str = "false";
const DEFAULT_MAX_BODY_BYTES: &str = "262144";
const DEFAULT_LOG_LEVEL: &str = "info";
const DEFAULT_ENVIRONMENT: &str = "development";
const MAX_SESSION_TTL_SECONDS: u64 = 2_592_000;
const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Environment {
    Development,
    Test,
    Production,
}

impl FromStr for Environment {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "development" => Ok(Self::Development),
            "test" => Ok(Self::Test),
            "production" => Ok(Self::Production),
            _ => Err(ConfigError::new("PERSONAVAULT_ENVIRONMENT")),
        }
    }
}

#[derive(Clone)]
pub struct Config {
    host: IpAddr,
    port: u16,
    database_path: PathBuf,
    max_connections: u32,
    busy_timeout: Duration,
    session_ttl: Duration,
    session_idle_ttl: Duration,
    cookie_secure: bool,
    max_request_body_bytes: usize,
    log_level: String,
    environment: Environment,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    setting: &'static str,
}

impl ConfigError {
    fn new(setting: &'static str) -> Self {
        Self { setting }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "invalid application setting {}", self.setting)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    pub fn load() -> Result<Self, ConfigError> {
        let keys = [
            "PERSONAVAULT_HOST",
            "PERSONAVAULT_PORT",
            "PERSONAVAULT_DATABASE_PATH",
            "PERSONAVAULT_DB_MAX_CONNECTIONS",
            "PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS",
            "PERSONAVAULT_SESSION_TTL_SECONDS",
            "PERSONAVAULT_SESSION_IDLE_TTL_SECONDS",
            "PERSONAVAULT_COOKIE_SECURE",
            "PERSONAVAULT_MAX_REQUEST_BODY_BYTES",
            "PERSONAVAULT_LOG_LEVEL",
            "PERSONAVAULT_ENVIRONMENT",
        ];
        let mut values = HashMap::new();
        for key in keys {
            match env::var(key) {
                Ok(value) => {
                    values.insert(key.to_owned(), value);
                }
                Err(env::VarError::NotPresent) => {}
                Err(env::VarError::NotUnicode(_)) => {
                    return Err(ConfigError::new(key));
                }
            }
        }

        Self::from_values(&values)
    }

    pub(crate) fn from_values(values: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let get = |key: &'static str, default: &'static str| {
            values.get(key).map(String::as_str).unwrap_or(default)
        };

        let host = get("PERSONAVAULT_HOST", DEFAULT_HOST)
            .parse::<IpAddr>()
            .map_err(|_| ConfigError::new("PERSONAVAULT_HOST"))?;

        let port = get("PERSONAVAULT_PORT", DEFAULT_PORT)
            .parse::<u16>()
            .map_err(|_| ConfigError::new("PERSONAVAULT_PORT"))?;
        if port == 0 {
            return Err(ConfigError::new("PERSONAVAULT_PORT"));
        }

        let root = project_root();
        let configured_path = get("PERSONAVAULT_DATABASE_PATH", "storage/persona.db");
        if configured_path.trim().is_empty() {
            return Err(ConfigError::new("PERSONAVAULT_DATABASE_PATH"));
        }
        let database_path = resolve_path(&root, configured_path);

        let max_connections = get("PERSONAVAULT_DB_MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS)
            .parse::<u32>()
            .map_err(|_| ConfigError::new("PERSONAVAULT_DB_MAX_CONNECTIONS"))?;
        if !(1..=32).contains(&max_connections) {
            return Err(ConfigError::new("PERSONAVAULT_DB_MAX_CONNECTIONS"));
        }

        let busy_timeout_ms = get(
            "PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS",
            DEFAULT_BUSY_TIMEOUT_MS,
        )
        .parse::<u64>()
        .map_err(|_| ConfigError::new("PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS"))?;
        if !(100..=60_000).contains(&busy_timeout_ms) {
            return Err(ConfigError::new("PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS"));
        }

        let session_ttl_seconds = get(
            "PERSONAVAULT_SESSION_TTL_SECONDS",
            DEFAULT_SESSION_TTL_SECONDS,
        )
        .parse::<u64>()
        .map_err(|_| ConfigError::new("PERSONAVAULT_SESSION_TTL_SECONDS"))?;
        if !(60..=MAX_SESSION_TTL_SECONDS).contains(&session_ttl_seconds) {
            return Err(ConfigError::new("PERSONAVAULT_SESSION_TTL_SECONDS"));
        }

        let default_idle_ttl = DEFAULT_SESSION_IDLE_TTL_SECONDS.min(session_ttl_seconds);
        let session_idle_ttl_seconds = if let Some(session_idle_ttl_seconds) =
            values.get("PERSONAVAULT_SESSION_IDLE_TTL_SECONDS")
        {
            session_idle_ttl_seconds
                .parse::<u64>()
                .map_err(|_| ConfigError::new("PERSONAVAULT_SESSION_IDLE_TTL_SECONDS"))?
        } else {
            default_idle_ttl
        };
        if !(60..=session_ttl_seconds).contains(&session_idle_ttl_seconds) {
            return Err(ConfigError::new("PERSONAVAULT_SESSION_IDLE_TTL_SECONDS"));
        }

        let cookie_secure = parse_bool(
            get("PERSONAVAULT_COOKIE_SECURE", DEFAULT_COOKIE_SECURE),
            "PERSONAVAULT_COOKIE_SECURE",
        )?;

        let max_request_body_bytes = get(
            "PERSONAVAULT_MAX_REQUEST_BODY_BYTES",
            DEFAULT_MAX_BODY_BYTES,
        )
        .parse::<usize>()
        .map_err(|_| ConfigError::new("PERSONAVAULT_MAX_REQUEST_BODY_BYTES"))?;
        if !(1024..=MAX_BODY_BYTES).contains(&max_request_body_bytes) {
            return Err(ConfigError::new("PERSONAVAULT_MAX_REQUEST_BODY_BYTES"));
        }

        let log_level = get("PERSONAVAULT_LOG_LEVEL", DEFAULT_LOG_LEVEL);
        if !matches!(
            log_level,
            "off" | "error" | "warn" | "info" | "debug" | "trace"
        ) {
            return Err(ConfigError::new("PERSONAVAULT_LOG_LEVEL"));
        }

        let environment =
            get("PERSONAVAULT_ENVIRONMENT", DEFAULT_ENVIRONMENT).parse::<Environment>()?;
        if environment == Environment::Production && !cookie_secure {
            return Err(ConfigError::new("PERSONAVAULT_COOKIE_SECURE"));
        }

        Ok(Self {
            host,
            port,
            database_path,
            max_connections,
            busy_timeout: Duration::from_millis(busy_timeout_ms),
            session_ttl: Duration::from_secs(session_ttl_seconds),
            session_idle_ttl: Duration::from_secs(session_idle_ttl_seconds),
            cookie_secure,
            max_request_body_bytes,
            log_level: log_level.to_owned(),
            environment,
        })
    }

    pub fn host(&self) -> IpAddr {
        self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn database_path(&self) -> &Path {
        &self.database_path
    }

    pub fn max_connections(&self) -> u32 {
        self.max_connections
    }

    pub fn busy_timeout(&self) -> Duration {
        self.busy_timeout
    }

    pub fn session_ttl(&self) -> Duration {
        self.session_ttl
    }

    pub fn session_idle_ttl(&self) -> Duration {
        self.session_idle_ttl
    }

    pub fn cookie_secure(&self) -> bool {
        self.cookie_secure
    }

    pub fn max_request_body_bytes(&self) -> usize {
        self.max_request_body_bytes
    }

    pub fn log_level(&self) -> &str {
        &self.log_level
    }

    pub fn environment(&self) -> Environment {
        self.environment
    }
}

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn resolve_path(root: &Path, configured_path: &str) -> PathBuf {
    let path = PathBuf::from(configured_path);
    if path.is_absolute() {
        path
    } else {
        root.join(path)
    }
}

fn parse_bool(value: &str, setting: &'static str) -> Result<bool, ConfigError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::new(setting)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn defaults_keep_the_localhost_development_configuration() {
        let config = Config::from_values(&HashMap::new()).expect("defaults should be valid");

        assert_eq!(config.host().to_string(), "127.0.0.1");
        assert_eq!(config.port(), 8001);
        assert_eq!(
            config.database_path(),
            project_root().join("storage/persona.db")
        );
        assert_eq!(config.max_connections(), 5);
        assert_eq!(config.busy_timeout(), Duration::from_secs(5));
        assert_eq!(config.session_ttl(), Duration::from_secs(86_400));
        assert_eq!(config.session_idle_ttl(), Duration::from_secs(1800));
        assert!(!config.cookie_secure());
        assert_eq!(config.max_request_body_bytes(), 262_144);
        assert_eq!(config.log_level(), "info");
        assert_eq!(config.environment(), Environment::Development);
    }

    #[test]
    fn parses_explicit_valid_settings() {
        let config = Config::from_values(&values(&[
            ("PERSONAVAULT_HOST", "::1"),
            ("PERSONAVAULT_PORT", "8123"),
            ("PERSONAVAULT_DATABASE_PATH", "/tmp/persona-test.sqlite3"),
            ("PERSONAVAULT_DB_MAX_CONNECTIONS", "2"),
            ("PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS", "1000"),
            ("PERSONAVAULT_SESSION_TTL_SECONDS", "3600"),
            ("PERSONAVAULT_SESSION_IDLE_TTL_SECONDS", "900"),
            ("PERSONAVAULT_COOKIE_SECURE", "true"),
            ("PERSONAVAULT_MAX_REQUEST_BODY_BYTES", "4096"),
            ("PERSONAVAULT_LOG_LEVEL", "warn"),
            ("PERSONAVAULT_ENVIRONMENT", "production"),
        ]))
        .expect("explicit settings should be valid");

        assert_eq!(config.host().to_string(), "::1");
        assert_eq!(config.port(), 8123);
        assert_eq!(
            config.database_path(),
            Path::new("/tmp/persona-test.sqlite3")
        );
        assert!(config.cookie_secure());
        assert_eq!(config.session_idle_ttl(), Duration::from_secs(900));
        assert_eq!(config.environment(), Environment::Production);
    }

    #[test]
    fn rejects_invalid_settings_without_echoing_values() {
        for (setting, value) in [
            ("PERSONAVAULT_HOST", "not-an-ip"),
            ("PERSONAVAULT_PORT", "70000"),
            ("PERSONAVAULT_DB_MAX_CONNECTIONS", "0"),
            ("PERSONAVAULT_SQLITE_BUSY_TIMEOUT_MS", "50"),
            ("PERSONAVAULT_SESSION_TTL_SECONDS", "1"),
            ("PERSONAVAULT_SESSION_IDLE_TTL_SECONDS", "86401"),
            ("PERSONAVAULT_COOKIE_SECURE", "yes"),
            ("PERSONAVAULT_MAX_REQUEST_BODY_BYTES", "0"),
            ("PERSONAVAULT_LOG_LEVEL", "info,sqlx=trace"),
            ("PERSONAVAULT_ENVIRONMENT", "staging"),
        ] {
            let error = Config::from_values(&values(&[(setting, value)]))
                .err()
                .expect("invalid settings must fail");
            assert!(error.to_string().contains(setting));
            assert!(!error.to_string().contains(value));
        }
    }

    #[test]
    fn production_requires_secure_session_cookies() {
        let error = Config::from_values(&values(&[("PERSONAVAULT_ENVIRONMENT", "production")]))
            .err()
            .expect("production with insecure cookies must fail");

        assert!(error.to_string().contains("PERSONAVAULT_COOKIE_SECURE"));
    }

    #[test]
    fn relative_database_paths_are_resolved_from_the_project_root() {
        let config = Config::from_values(&values(&[(
            "PERSONAVAULT_DATABASE_PATH",
            "runtime/vault.sqlite3",
        )]))
        .expect("relative path should be accepted");

        assert_eq!(
            config.database_path(),
            project_root().join("runtime/vault.sqlite3")
        );
    }
}
