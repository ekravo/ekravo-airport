//! Device-local configuration. The credential and private key live here with
//! owner-only permissions; on systems with a credential store, a production
//! client should move the credential there (see docs/integration.md).

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub server: String,
    pub device_id: String,
    pub device_name: String,
    pub credential: String,
    /// Base64 X25519 static secret.
    pub private_key: String,
    pub public_key: String,
}

// Hand-written so a `{:?}` of the config - in a log line, an error, or a panic
// message - cannot leak the bearer credential or the long-term private key.
impl std::fmt::Debug for DeviceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceConfig")
            .field("server", &self.server)
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("credential", &"<redacted>")
            .field("private_key", &"<redacted>")
            .field("public_key", &self.public_key)
            .finish()
    }
}

impl DeviceConfig {
    pub fn dir() -> Result<PathBuf> {
        let base = dirs::config_dir().context("no config directory is available")?;
        Ok(base.join("ekravo-airport"))
    }

    /// `AIRPORT_DEVICE_CONFIG` overrides the path, which is useful for
    /// service managers, tests, and hosts that keep state outside the home
    /// directory. Otherwise `<config>/ekravo-airport/device.json` is used.
    pub fn path() -> Result<PathBuf> {
        if let Some(path) = std::env::var_os("AIRPORT_DEVICE_CONFIG") {
            let path = PathBuf::from(path);
            if path.as_os_str().is_empty() {
                return Err(anyhow::anyhow!(
                    "AIRPORT_DEVICE_CONFIG is empty; unset it or give a file path"
                ));
            }
            return Ok(path);
        }
        Ok(Self::dir()?.join("device.json"))
    }

    pub fn load() -> Result<Self> {
        let path = Self::path()?;
        let raw = fs::read_to_string(&path).with_context(|| {
            format!(
                "this device is not paired yet (no config at {}); run `airport-device pair`",
                path.display()
            )
        })?;
        serde_json::from_str(&raw).context("the device config is not valid JSON")
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::path()?;
        let dir = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("the device config path has no directory"))?;
        fs::create_dir_all(dir)?;
        restrict_dir(dir)?;
        let temporary = path.with_extension("tmp");
        let data = serde_json::to_vec_pretty(self)?;
        fs::write(&temporary, &data)?;
        restrict(&temporary)?;
        fs::rename(&temporary, &path)?;
        Ok(())
    }

    pub fn delete() -> Result<bool> {
        let path = Self::path()?;
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error).context("could not remove the device config"),
        }
    }
}

#[cfg(unix)]
fn restrict(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(unix)]
fn restrict_dir(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict(path: &std::path::Path) -> Result<()> {
    // Windows ACLs are inherited from the user profile; SECURITY.md documents
    // that a production client should use DPAPI or the credential manager.
    let _ = path;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_dir(path: &std::path::Path) -> Result<()> {
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> DeviceConfig {
        DeviceConfig {
            server: "https://airport.example.com".into(),
            device_id: "dev_1".into(),
            device_name: "Laptop".into(),
            credential: "airport_dev_credential_secret".into(),
            private_key: "cHJpdmF0ZS1rZXktbWF0ZXJpYWw=".into(),
            public_key: "cHVibGljLWtleQ==".into(),
        }
    }

    #[test]
    fn debug_output_never_contains_the_credential_or_private_key() {
        let config = sample();
        let rendered = format!("{config:?}");

        assert!(!rendered.contains(&config.credential));
        assert!(!rendered.contains(&config.private_key));
        assert!(rendered.contains("redacted"));
        // Non-secret fields stay readable, so the output is still useful.
        assert!(rendered.contains(&config.server));
        assert!(rendered.contains(&config.device_id));
        assert!(rendered.contains(&config.public_key));
    }

    #[test]
    fn a_config_round_trips_through_json() {
        let config = sample();
        let encoded = serde_json::to_string(&config).expect("serialize");
        let decoded: DeviceConfig = serde_json::from_str(&encoded).expect("deserialize");

        assert_eq!(decoded.server, config.server);
        assert_eq!(decoded.device_id, config.device_id);
        assert_eq!(decoded.credential, config.credential);
        assert_eq!(decoded.private_key, config.private_key);
        assert_eq!(decoded.public_key, config.public_key);
    }
}
