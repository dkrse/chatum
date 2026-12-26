use anyhow::{Context, Result, anyhow, bail};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::str::FromStr;

/// DER header of an Ed25519 SubjectPublicKeyInfo; the 32 key bytes follow.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// A participant is identified by their Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    pub fn to_spki(self) -> Vec<u8> {
        [&SPKI_PREFIX[..], &self.0[..]].concat()
    }
    pub fn from_spki(der: &[u8]) -> Option<Self> {
        der.strip_prefix(&SPKI_PREFIX)?.try_into().ok().map(Self)
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}
impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl FromStr for PeerId {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            bail!("an ID must be exactly 64 characters 0-9 a-f");
        }
        let mut out = [0; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
        }
        Ok(Self(out))
    }
}

pub struct Identity {
    pub pkcs8: Vec<u8>,
    pub id: PeerId,
}

impl Identity {
    pub fn from_pkcs8(pkcs8: Vec<u8>) -> Result<Self> {
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| anyhow!("the key is damaged"))?;
        let id = PeerId(pair.public_key().as_ref().try_into()?);
        Ok(Self { pkcs8, id })
    }

    /// Loads the key or creates it on first use. Never overwrites an existing key.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        match fs::read(path) {
            Ok(pkcs8) => {
                // The file may have been copied with looser permissions.
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
                Self::from_pkcs8(pkcs8).with_context(|| format!("key file {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // A new key would silently turn the user into somebody else.
                let db = path.with_file_name("chatum.db");
                if db.exists() && !path.exists() {
                    bail!(
                        "{} is missing, but there is a history; restore a backup after moving {} away",
                        path.display(),
                        db.display()
                    );
                }
                let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                    .map_err(|_| anyhow!("cannot generate a key"))?;
                let new = Self::from_pkcs8(doc.as_ref().to_vec())?;
                match new.save(path) {
                    Ok(()) => Ok(new),
                    // Another process was faster.
                    Err(_) if path.exists() => Self::load_or_create(path),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e).context("cannot read the key"),
        }
    }

    /// Fails if the file already exists.
    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&self.pkcs8)?;
        f.sync_all()?;
        let linked = fs::hard_link(&tmp, path);
        fs::remove_file(&tmp)?;
        linked?;
        if let Some(d) = path.parent() {
            fs::File::open(d)?.sync_all()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn id_roundtrip() {
        let id = PeerId([0xab; 32]);
        assert_eq!(id.to_string().parse::<PeerId>().unwrap(), id);
        assert_eq!(PeerId::from_spki(&id.to_spki()), Some(id));
        assert!("xyz".parse::<PeerId>().is_err());
        assert!("\u{10d}".repeat(32).parse::<PeerId>().is_err());
        assert!(PeerId::from_spki(&[0; 44]).is_none());
    }

    #[test]
    fn key_file_is_private_and_never_replaced() {
        let dir = std::env::temp_dir().join(format!("chatum-key-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("identity.key");
        let id = Identity::load_or_create(&file).unwrap().id;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(Identity::load_or_create(&file).unwrap().id, id);
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let other = dir.join("other.key");
        let new = Identity::load_or_create(&other).unwrap();
        assert!(new.id != id && new.save(&file).is_err());
        assert_eq!(Identity::load_or_create(&file).unwrap().id, id);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "no leftovers");
        fs::remove_dir_all(dir).unwrap();
    }
}
