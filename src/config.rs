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
    /// The key that sends a message in the chat; the other one starts a new line.
    pub send_key: SendKey,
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

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendKey {
    #[serde(rename = "enter")]
    Enter,
    #[serde(rename = "ctrl+enter")]
    CtrlEnter,
}

/// Changes one setting in the configuration file and keeps the others.
pub fn save_send_key(file: &Path, key: SendKey) -> Result<()> {
    // Keeps a symbolic link in place.
    let file = fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    let mut all: serde_json::Map<String, serde_json::Value> = match fs::read(&file) {
        Ok(b) => serde_json::from_slice(&b).context("invalid configuration")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
        Err(e) => return Err(e.into()),
    };
    all.insert("send_key".into(), serde_json::to_value(key)?);
    if let Some(dir) = file.parent() {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let tmp = file.with_extension(format!("tmp{}", std::process::id()));
    fs::write(&tmp, serde_json::to_string_pretty(&all)? + "\n")?;
    fs::rename(&tmp, &file)?;
    Ok(())
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            lan_discovery: true,
            notifications: true,
            notification_text: true,
            send_key: SendKey::Enter,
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
    fn saving_the_send_key_keeps_other_settings() {
        let dir = std::env::temp_dir().join(format!("chatum-config-{}", std::process::id()));
        let file = dir.join("sub/config.json");
        let read = || serde_json::from_slice::<Config>(&fs::read(&file).unwrap()).unwrap();
        save_send_key(&file, SendKey::CtrlEnter).unwrap();
        assert_eq!(
            (read().send_key, read().port),
            (SendKey::CtrlEnter, DEFAULT_PORT)
        );
        fs::write(&file, r#"{"port": 5, "send_key": "ctrl+enter"}"#).unwrap();
        save_send_key(&file, SendKey::Enter).unwrap();
        assert_eq!((read().send_key, read().port), (SendKey::Enter, 5));
        // A damaged file is not replaced.
        fs::write(&file, "{").unwrap();
        assert!(save_send_key(&file, SendKey::Enter).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"{");
        fs::remove_dir_all(dir).unwrap();
    }
}
