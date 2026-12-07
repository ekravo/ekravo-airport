//! Device-local configuration. The credential and private key live here with
//! owner-only permissions; on systems with a credential store, a production
//! client should move the credential there (see docs/integration.md).

use std::collections::BTreeMap;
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
    /// Pinned peer keys, `{peerId: fingerprint}`. Written on first contact
    /// (TOFU) and never replaced: a peer whose key changes is refused until
    /// this device is paired again. See [`crate::pins`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub peer_keys: BTreeMap<String, String>,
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
            .field("peer_keys", &self.peer_keys.len())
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
        let config: Self =
            serde_json::from_str(&raw).context("the device config is not valid JSON")?;
        // The stored server is where the credential goes on every reconnect, so
        // a config written by an older version, or edited by hand, is checked on
        // the way in as well as on the way out.
        Self::validate_server(&config.server)
            .with_context(|| format!("the device config at {} is unusable", path.display()))?;
        Ok(config)
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::path()?)
    }

    /// The server URL decides where the bearer credential is sent for the whole
    /// life of this device, so the scheme is validated both when the config is
    /// written and when it is read: `https` anywhere, `http` only for a loopback
    /// host. `pair --server http://airport.example.com` would otherwise send the
    /// credential in cleartext on every reconnect, forever.
    fn validate_server(server: &str) -> Result<()> {
        let Some((scheme, rest)) = server.split_once("://") else {
            return Err(anyhow::anyhow!(
                "the server URL `{server}` has no scheme; use https://host[:port]"
            ));
        };
        match scheme {
            "https" => Ok(()),
            "http" => {
                if loopback_host(rest) {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!(
                        "the server URL `{server}` uses http:// for a host that is not loopback, \
                         so the device credential and every message would cross the network in \
                         cleartext; use https://"
                    ))
                }
            }
            other => Err(anyhow::anyhow!(
                "the server URL `{server}` uses the unsupported scheme `{other}`; use https://"
            )),
        }
    }

    /// Whether the config path is Airport's own default, which is the only
    /// directory this process is allowed to harden. A user-supplied
    /// `AIRPORT_DEVICE_CONFIG` names a parent they chose.
    fn is_default_path(path: &Path) -> bool {
        if std::env::var_os("AIRPORT_DEVICE_CONFIG").is_some() {
            return false;
        }
        Self::path().is_ok_and(|default| default == path)
    }

    /// Writes the config to `path` atomically and owner-only.
    ///
    /// The temporary file is created with mode 0600 *at open time* rather than
    /// chmod-ed afterwards, so there is no window in which the private key is
    /// world-readable, and the mode survives `rename`. On non-Unix systems the
    /// file inherits the user profile ACLs; SECURITY.md documents that a
    /// production client should use DPAPI or the credential manager there.
    fn save_to(&self, path: &Path) -> Result<()> {
        Self::validate_server(&self.server)?;
        self.write(path, Self::is_default_path(path))
    }

    fn write(&self, path: &Path, restrict: bool) -> Result<()> {
        let dir = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("the device config path has no directory"))?;
        fs::create_dir_all(dir)?;
        // Only the directory Airport created itself is hardened. `chmod` on the
        // parent of a user-supplied path would be a privilege surprise:
        // `AIRPORT_DEVICE_CONFIG=/device.json` would run `chmod("/", 0700)`.
        if restrict {
            restrict_dir(dir)?;
        }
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

/// True when `rest` (the part after `scheme://`) names a host on this machine:
/// `localhost`, or any loopback IP such as `127.0.0.1`, `127.0.0.53`, or `[::1]`.
pub(crate) fn loopback_host(rest: &str) -> bool {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host.rsplit_once(':').map_or(host, |(host, _)| host),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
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
            peer_keys: BTreeMap::new(),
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
        assert_eq!(decoded.peer_keys, config.peer_keys);
    }

    #[test]
    fn pinned_peer_keys_round_trip_and_older_configs_still_load() {
        let mut config = sample();
        config.peer_keys.insert(
            "dev_2".into(),
            "ebba d97f 4787 55d9 0c8f 34be c044 44dc 8b00 25d5 fc09 ed35 23aa 5d17 e605 9d86"
                .into(),
        );
        let encoded = serde_json::to_string(&config).expect("serialize");
        assert!(
            encoded.contains("peer_keys"),
            "pins are persisted: {encoded}"
        );
        let decoded: DeviceConfig = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded.peer_keys, config.peer_keys);

        // A config written before pins existed has no `peer_keys` field and must
        // still load, with an empty pin set rather than a hard failure.
        let legacy = serde_json::json!({
            "server": "https://airport.example.com",
            "device_id": "dev_1",
            "device_name": "Laptop",
            "credential": "airport_dev_credential_secret",
            "private_key": "cHJpdmF0ZS1rZXktbWF0ZXJpYWw=",
            "public_key": "cHVibGljLWtleQ==",
        });
        let decoded: DeviceConfig =
            serde_json::from_value(legacy).expect("a legacy config must load");
        assert!(decoded.peer_keys.is_empty());

        // An empty pin set is not written, so a config without pins stays clean.
        let encoded = serde_json::to_string(&sample()).expect("serialize");
        assert!(
            !encoded.contains("peer_keys"),
            "no empty pin map: {encoded}"
        );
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
        sample().write(&path, true).expect("save");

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

    /// `AIRPORT_DEVICE_CONFIG` names a parent the user chose. `chmod`-ing it to
    /// 0700 is a privilege surprise (`=/device.json` would chmod `/`), so only
    /// Airport's own default directory is hardened.
    #[cfg(unix)]
    #[test]
    fn a_user_supplied_parent_is_never_chmodded() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("user-supplied");
        let path = dir.join("device.json");
        let shared = 0o755;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(shared)).expect("loosen");

        // The decision `save_to` makes for a path that is not the default one.
        assert!(
            !DeviceConfig::is_default_path(&path),
            "a scratch path is not the default config path"
        );
        sample().write(&path, false).expect("save");

        let mode = fs::metadata(dir.path())
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, shared, "the parent mode must be left alone");
        // The file itself is still private.
        let file_mode = fs::metadata(&path)
            .expect("file metadata")
            .permissions()
            .mode();
        assert_eq!(file_mode & 0o077, 0);
    }

    #[cfg(unix)]
    #[test]
    fn the_default_config_path_is_the_one_that_gets_hardened() {
        // Serialised against the tests that set `AIRPORT_DEVICE_CONFIG`.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let saved = std::env::var_os("AIRPORT_DEVICE_CONFIG");
        std::env::remove_var("AIRPORT_DEVICE_CONFIG");

        let default = DeviceConfig::path().expect("a config directory");
        assert!(DeviceConfig::is_default_path(&default));
        assert!(!DeviceConfig::is_default_path(Path::new(
            "/tmp/elsewhere.json"
        )));

        // An explicit override is a user choice even when it points at the
        // default location, so the parent is never chmod-ed.
        std::env::set_var("AIRPORT_DEVICE_CONFIG", &default);
        assert!(!DeviceConfig::is_default_path(&default));

        match saved {
            Some(value) => std::env::set_var("AIRPORT_DEVICE_CONFIG", value),
            None => std::env::remove_var("AIRPORT_DEVICE_CONFIG"),
        }
    }

    #[test]
    fn a_plaintext_non_loopback_server_is_rejected_at_save_and_load() {
        let dir = TempDir::new("scheme");
        let path = dir.join("device.json");

        // Writing: `pair --server http://airport.example.com` must not persist.
        let mut config = sample();
        config.server = "http://airport.example.com".into();
        let error = config
            .save_to(&path)
            .expect_err("cleartext must be refused");
        assert!(error.to_string().contains("cleartext"), "{error}");
        assert!(
            !path.exists(),
            "nothing may be written for a refused config"
        );

        // Reading: a config that already exists with that URL is refused too,
        // because `run` reuses it for the life of the device.
        let mut persisted = sample();
        persisted.server = "https://airport.example.com".into();
        fs::write(&path, serde_json::to_vec(&persisted).expect("serialize")).expect("seed");
        let raw = fs::read_to_string(&path).expect("read");
        let mut tampered: DeviceConfig = serde_json::from_str(&raw).expect("parse");
        tampered.server = "http://airport.example.com".into();
        fs::write(&path, serde_json::to_vec(&tampered).expect("serialize")).expect("rewrite");
        let error = load_from(&path).expect_err("a cleartext server must not load");
        assert!(error.to_string().contains("cleartext"), "{error}");

        // https and loopback http both work.
        for server in [
            "https://airport.example.com",
            "http://127.0.0.1:8787",
            "http://localhost:8787",
            "http://[::1]:8787",
        ] {
            let mut config = sample();
            config.server = server.into();
            config
                .save_to(&path)
                .unwrap_or_else(|error| panic!("{server} must be accepted: {error}"));
        }

        for server in [
            "http://airport.example.com",
            "http://10.0.0.5:8787",
            "http://user@airport.example.com",
            "airport.example.com",
            "ws://airport.example.com",
            "ftp://airport.example.com",
        ] {
            let mut config = sample();
            config.server = server.into();
            assert!(config.save_to(&path).is_err(), "{server} must be rejected");
        }
    }

    /// Mirrors `DeviceConfig::load` against an explicit path, so the test never
    /// depends on the process-wide `AIRPORT_DEVICE_CONFIG`.
    fn load_from(path: &Path) -> Result<DeviceConfig> {
        let raw = fs::read_to_string(path)?;
        let config: DeviceConfig = serde_json::from_str(&raw)?;
        DeviceConfig::validate_server(&config.server)?;
        Ok(config)
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
}
