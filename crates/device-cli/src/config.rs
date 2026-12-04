//! Device-local configuration. The credential and private key live here with
//! owner-only permissions; on systems with a credential store, a production
//! client should move the credential there (see docs/integration.md).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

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
        self.save_to(&Self::path()?)
    }

    /// Writes the config to `path` atomically and owner-only.
    ///
    /// The temporary file is created with mode 0600 *at open time* rather than
    /// chmod-ed afterwards, so there is no window in which the private key is
    /// world-readable, and the mode survives `rename`. On non-Unix systems the
    /// file inherits the user profile ACLs; SECURITY.md documents that a
    /// production client should use DPAPI or the credential manager there.
    fn save_to(&self, path: &Path) -> Result<()> {
        let dir = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("the device config path has no directory"))?;
        fs::create_dir_all(dir)?;
        restrict_dir(dir)?;
        let temporary = path.with_extension("tmp");
        let data = serde_json::to_vec_pretty(self)?;

        // `create_new` refuses to open an existing file, so a `device.tmp` left
        // behind by a crash would wedge every later save. Clearing it first is
        // preferable to an `AlreadyExists` retry loop: it is a single call, and
        // a stale temporary is worthless by definition. If the file exists and
        // cannot be removed, `create_new` below reports the real error.
        let _ = fs::remove_file(&temporary);

        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        let mut file = options.open(&temporary).map_err(|error| {
            let _ = fs::remove_file(&temporary);
            anyhow::Error::new(error).context(format!("could not create {}", temporary.display()))
        })?;

        if let Err(error) = file.write_all(&data).and_then(|()| file.sync_all()) {
            // Close before unlinking so the removal works on every platform.
            drop(file);
            let _ = fs::remove_file(&temporary);
            return Err(anyhow::Error::new(error)
                .context(format!("could not write {}", temporary.display())));
        }
        drop(file);

        fs::rename(&temporary, path).map_err(|error| {
            let _ = fs::remove_file(&temporary);
            anyhow::Error::new(error).context(format!("could not replace {}", path.display()))
        })?;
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
fn restrict_dir(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions)?;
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

    /// A scratch directory that removes itself, so tests never touch the real
    /// user config directory or the process-wide `AIRPORT_DEVICE_CONFIG`.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "airport-config-{label}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            );
            let path = std::env::temp_dir().join(unique);
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create scratch dir");
            Self(path)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn save_writes_the_config_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("mode");
        let path = dir.join("device.json");
        sample().save_to(&path).expect("save");

        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(
            mode & 0o077,
            0,
            "config must not be group/world accessible, got {mode:o}"
        );
        assert_eq!(
            mode & 0o400,
            0o400,
            "owner must be able to read, got {mode:o}"
        );
        assert_eq!(
            fs::metadata(dir.path())
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o077,
            0,
            "the config directory must stay owner-only too"
        );
        // The content survived the atomic replace intact.
        let reloaded = fs::read_to_string(&path).expect("read back");
        assert!(reloaded.contains(&sample().device_id));
        assert!(
            !path.with_extension("tmp").exists(),
            "no temporary left behind"
        );
    }

    #[test]
    fn save_replaces_a_stale_temporary_file() {
        let dir = TempDir::new("stale");
        let path = dir.join("device.json");
        fs::write(path.with_extension("tmp"), b"garbage from a crashed run").expect("seed temp");

        sample()
            .save_to(&path)
            .expect("save over a stale temporary");

        assert!(!path.with_extension("tmp").exists());
        assert!(path.exists());
    }

    /// A failure that can be forced portably: the rename target is a directory,
    /// so `fs::rename` fails after the temporary file was already written and
    /// fsynced. The cleanup invariant under test is that no `device.tmp` (which
    /// holds the private key) is left behind on that error path.
    #[test]
    fn a_failed_save_leaves_no_temporary_file() {
        let dir = TempDir::new("failed");
        let path = dir.join("device.json");
        fs::create_dir_all(path.join("occupied")).expect("make target a directory");

        let error = sample()
            .save_to(&path)
            .expect_err("rename onto a directory must fail");

        assert!(!format!("{error}").is_empty());
        assert!(
            !path.with_extension("tmp").exists(),
            "a failed save must not leave the private key in device.tmp"
        );
    }
}
