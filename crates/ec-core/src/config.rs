use crate::error::{EcError, EcResult};

#[derive(Clone)]
pub struct AppConfig {
    pub server: String,
    pub username: String,
    pub password: String,
    pub socks_bind: String,
    pub fallback_proxy: Option<String>,
    #[cfg(debug_assertions)]
    pub debug_enabled: bool,
}

impl AppConfig {
    pub fn new(
        server: String,
        username: String,
        password: String,
        socks_bind: String,
        fallback_proxy: Option<String>,
    ) -> EcResult<Self> {
        let server = trim_owned(server);
        let username = trim_owned(username);
        let socks_bind = trim_owned(socks_bind);
        let fallback_proxy = normalize_optional_trimmed(fallback_proxy);
        let cfg = Self {
            server,
            username,
            password,
            socks_bind,
            fallback_proxy,
            #[cfg(debug_assertions)]
            debug_enabled: false,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    #[cfg(debug_assertions)]
    pub fn new_with_debug(
        server: String,
        username: String,
        password: String,
        socks_bind: String,
        fallback_proxy: Option<String>,
        debug_enabled: bool,
    ) -> EcResult<Self> {
        let mut cfg = Self::new(server, username, password, socks_bind, fallback_proxy)?;
        cfg.debug_enabled = debug_enabled;
        Ok(cfg)
    }

    pub fn validate(&self) -> EcResult<()> {
        require_non_empty_trimmed(self.server.as_str(), "server is required")?;
        require_non_empty_trimmed(self.username.as_str(), "username is required")?;
        if self.password.is_empty() {
            return Err(EcError::InvalidConfig(
                "password is required; pass --password or set SHIEP_PIPELINE_PASSWORD",
            ));
        }
        require_non_empty_trimmed(self.socks_bind.as_str(), "bind is required")?;
        Ok(())
    }
}

fn trim_owned(value: String) -> String {
    value.trim().to_string()
}

fn normalize_optional_trimmed(value: Option<String>) -> Option<String> {
    value.map(trim_owned).filter(|v| !v.is_empty())
}

fn require_non_empty_trimmed(value: &str, error: &'static str) -> EcResult<()> {
    if value.trim().is_empty() {
        return Err(EcError::InvalidConfig(error));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::AppConfig;

    #[test]
    fn accepts_valid_config() {
        let result = AppConfig::new(
            "vpn.example.com:443".to_string(),
            "alice".to_string(),
            "secret".to_string(),
            "127.0.0.1:1080".to_string(),
            None,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn rejects_empty_server() {
        let result = AppConfig::new(
            "".to_string(),
            "alice".to_string(),
            "secret".to_string(),
            "127.0.0.1:1080".to_string(),
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn password_error_points_to_supported_inputs() {
        let err = AppConfig::new(
            "vpn.example.com:443".to_string(),
            "alice".to_string(),
            "".to_string(),
            "127.0.0.1:1080".to_string(),
            None,
        )
        .err()
        .expect("missing password should be rejected")
        .to_string();

        assert!(err.contains("--password"));
        assert!(err.contains("SHIEP_PIPELINE_PASSWORD"));
    }

    #[test]
    fn trims_empty_fallback_proxy_to_none() {
        let cfg = AppConfig::new(
            "vpn.example.com:443".to_string(),
            "alice".to_string(),
            "secret".to_string(),
            "127.0.0.1:1080".to_string(),
            Some("   ".to_string()),
        )
        .unwrap();
        assert!(cfg.fallback_proxy.is_none());
    }

    #[test]
    fn trims_server_username_and_bind() {
        let cfg = AppConfig::new(
            "  vpn.example.com:443  ".to_string(),
            "  alice  ".to_string(),
            "secret".to_string(),
            " 127.0.0.1:1080 ".to_string(),
            None,
        )
        .unwrap();
        assert_eq!(cfg.server, "vpn.example.com:443");
        assert_eq!(cfg.username, "alice");
        assert_eq!(cfg.socks_bind, "127.0.0.1:1080");
    }
}
