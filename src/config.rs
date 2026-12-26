use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const DEFAULT_PORT: u16 = 47700;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// UDP port for encrypted connections.
    pub port: u16,
    /// Find contacts on the local network automatically.
    pub lan_discovery: bool,
    /// Desktop notifications.
    pub notifications: bool,
    /// Include the message text in notifications.
    pub notification_text: bool,
    /// Written by versions up to 0.6.0; without a meaning now, but such a file is still valid.
    #[serde(rename = "send_key", skip_serializing)]
    _send_key: serde::de::IgnoredAny,
    /// Directory for received files; "~/" means the home directory.
    pub download_dir: Option<String>,
    /// How this user is introduced to people they add; the default is user@computer.
    pub name: Option<String>,
    /// Let strangers ask to become a contact.
    pub requests: bool,
}

/// The longest name of a contact in characters.
pub const MAX_NAME: usize = 40;

impl Config {
    pub fn my_name(&self) -> String {
        let name = self.name.clone().unwrap_or_else(|| {
            let user = std::env::var("USER").unwrap_or_else(|_| "chatum".into());
            let system = rustix::system::uname();
            match system.nodename().to_string_lossy() {
                h if h.is_empty() => user,
                h => format!("{user}@{h}"),
            }
        });
        name.chars().take(MAX_NAME).collect()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            lan_discovery: true,
            notifications: true,
            notification_text: true,
            _send_key: serde::de::IgnoredAny,
            download_dir: None,
            name: None,
            requests: true,
        }
    }
}

/// File locations. `CHATUM_HOME` moves everything into one directory (tests, more instances).
pub struct Paths {
    pub data: PathBuf,
    pub config: PathBuf,
    pub socket: PathBuf,
    /// Default directory for received files.
    pub downloads: PathBuf,
}

impl Paths {
    pub fn resolve() -> Result<Self> {
        if let Some(h) = std::env::var_os("CHATUM_HOME") {
            let h = PathBuf::from(h);
            return Ok(Self {
                config: h.join("config.json"),
                socket: h.join("chatum.sock"),
                downloads: h.join("files"),
                data: h,
            });
        }
        let home = PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?);
        let dir = |var: &str, default: &str| {
            std::env::var_os(var)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(default))
        };
        let data = dir("XDG_DATA_HOME", ".local/share").join("chatum");
        Ok(Self {
            config: dir("XDG_CONFIG_HOME", ".config").join("chatum/config.json"),
            // Not in XDG_RUNTIME_DIR: that differs between ssh, su and systemd sessions.
            socket: data.join("chatum.sock"),
            downloads: home.join("chatum-files"),
            data,
        })
    }

    pub fn downloads(&self, cfg: &Config) -> Result<PathBuf> {
        let Some(d) = &cfg.download_dir else {
            return Ok(self.downloads.clone());
        };
        let d = match d.strip_prefix("~/") {
            Some(rest) => {
                PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(rest)
            }
            None => PathBuf::from(d),
        };
        if !d.is_absolute() {
            bail!("download_dir must be an absolute path or start with ~/");
        }
        Ok(d)
    }

    pub fn prepare(&self) -> Result<()> {
        private_dir(&self.data)
    }

    pub fn load_config(&self) -> Result<Config> {
        match fs::read(&self.config) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(anyhow::Error::from)
                .and_then(|c: Config| match c.port {
                    // Others could not find a port that changes with every start.
                    0 => bail!("port must be 1 to 65535"),
                    _ => Ok(c),
                })
                .with_context(|| format!("invalid configuration {}", self.config.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e.into()),
        }
    }
}

fn private_dir(p: &Path) -> Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(p)?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_file() {
        let dir = std::env::temp_dir().join(format!("chatum-load-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let paths = Paths {
            data: dir.clone(),
            config: dir.join("config.json"),
            socket: dir.join("s"),
            downloads: dir.join("files"),
        };
        assert_eq!(paths.load_config().unwrap().port, DEFAULT_PORT);
        for bad in ["", r#"{"prot": 5}"#, r#"{"port": 70000}"#, r#"{"port": 0}"#] {
            fs::write(&paths.config, bad).unwrap();
            assert!(paths.load_config().is_err(), "{bad}");
        }
        // Saved by an older version.
        fs::write(&paths.config, r#"{"port": 5, "send_key": "ctrl+enter"}"#).unwrap();
        assert_eq!(paths.load_config().unwrap().port, 5);
        let with = |d: &str| Config {
            download_dir: Some(d.into()),
            name: Some("\u{10d}".repeat(100)),
            ..Default::default()
        };
        assert_eq!(
            paths.downloads(&Config::default()).unwrap(),
            dir.join("files")
        );
        assert_eq!(paths.downloads(&with("/x")).unwrap(), Path::new("/x"));
        assert!(paths.downloads(&with("~/x")).unwrap().is_absolute());
        assert!(paths.downloads(&with("x")).is_err());
        assert_eq!(with("/x").my_name().chars().count(), MAX_NAME);
        assert!(!Config::default().my_name().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}
