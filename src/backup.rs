//! Backup of the identity, contacts and history in one file encrypted with a password.
//!
//! Layout: magic, Argon2id parameters, salt, then 64 KiB chunks sealed with ChaCha20-Poly1305.
//! The nonce holds the chunk number and marks the last chunk, so that chunks cannot be reordered,
//! dropped or cut off. The key is new for every file because of the random salt.
use crate::config::Paths;
use crate::identity::Identity;
use crate::store::Store;
use anyhow::{Context, Result, anyhow, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Cursor, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"CHATUMB\x01";
const HEADER: usize = 8 + 4 + 4 + 16;
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
/// Argon2id: 64 MiB of memory, 3 passes.
const MEMORY: u32 = 64 * 1024;
const PASSES: u32 = 3;
pub const MIN_PASSWORD: usize = 10;

fn key(password: &str, header: &[u8; HEADER]) -> Result<LessSafeKey> {
    let int = |i: usize| u32::from_be_bytes(header[i..i + 4].try_into().unwrap());
    let (memory, passes) = (int(8), int(12));
    // A forged file must not make us use all memory or run forever.
    if memory > 1024 * 1024 || passes > 20 {
        bail!("the backup has unreasonable parameters");
    }
    let params = Params::new(memory, passes, 1, Some(32)).map_err(|e| anyhow!("{e}"))?;
    let mut k = [0; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &header[16..], &mut k)
        .map_err(|e| anyhow!("{e}"))?;
    let key = UnboundKey::new(&CHACHA20_POLY1305, &k).map_err(|_| anyhow!("invalid key"))?;
    k.fill(0);
    Ok(LessSafeKey::new(key))
}

fn nonce(chunk: u64, last: bool) -> Nonce {
    let mut n = [0; 12];
    n[0] = last.into();
    n[4..].copy_from_slice(&chunk.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

fn encrypt(password: &str, input: &mut impl Read, out: &mut impl Write) -> Result<()> {
    let mut header = [0; HEADER];
    header[..8].copy_from_slice(MAGIC);
    header[8..12].copy_from_slice(&MEMORY.to_be_bytes());
    header[12..16].copy_from_slice(&PASSES.to_be_bytes());
    SystemRandom::new()
        .fill(&mut header[16..])
        .map_err(|_| anyhow!("random generator failed"))?;
    let key = key(password, &header)?;
    out.write_all(&header)?;
    for i in 0.. {
        let mut buf = vec![0; CHUNK];
        let n = read_full(input, &mut buf)?;
        buf.truncate(n);
        let last = n < CHUNK;
        key.seal_in_place_append_tag(nonce(i, last), Aad::from(header), &mut buf)
            .map_err(|_| anyhow!("encryption failed"))?;
        out.write_all(&buf)?;
        if last {
            break;
        }
    }
    Ok(())
}

fn decrypt(password: &str, input: &mut impl Read, out: &mut impl Write) -> Result<()> {
    let mut header = [0; HEADER];
    if read_full(input, &mut header)? < HEADER || &header[..8] != MAGIC {
        bail!("this is not a chatum backup");
    }
    let key = key(password, &header)?;
    let mut buf = vec![0; CHUNK + TAG];
    for i in 0.. {
        let n = read_full(input, &mut buf)?;
        let last = n < buf.len();
        let plain = key
            .open_in_place(nonce(i, last), Aad::from(header), &mut buf[..n])
            .map_err(|_| anyhow!("wrong password or damaged backup"))?;
        out.write_all(plain)?;
        if last {
            break;
        }
    }
    Ok(())
}

/// Files removed when the work is done or fails.
struct Temp(PathBuf);

impl Temp {
    fn new(path: PathBuf) -> Result<Self> {
        let t = Self(path);
        t.clean();
        private(&t.0)?;
        Ok(t)
    }
    fn clean(&self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut p = self.0.clone().into_os_string();
            p.push(suffix);
            let _ = fs::remove_file(p);
        }
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        self.clean();
    }
}

/// Deletes unencrypted temporary files of a backup or restore that was killed.
pub fn remove_leftovers(dir: &Path) {
    for f in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = f.file_name();
        let Some(name) = name.to_str() else { continue };
        let rest = ["backup-", "restore-", "identity.tmp"]
            .iter()
            .find_map(|p| name.strip_prefix(p));
        let Some(rest) = rest else { continue };
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let (pid, suffix) = rest.split_at(digits);
        let ours = suffix.is_empty() && name.starts_with("identity.")
            || suffix.starts_with(".tmp")
            || suffix.starts_with(".db");
        if digits > 0 && ours && pid.parse().is_ok_and(|p| crate::process::name(p).is_none()) {
            let _ = fs::remove_file(f.path());
        }
    }
}

fn private(p: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .with_context(|| format!("cannot create {}", p.display()))
}

/// Works with and without a running daemon.
pub fn create(paths: &Paths, file: &Path, password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD {
        bail!("the password must have at least {MIN_PASSWORD} characters");
    }
    let store = Store::open_read_only(&paths.data.join("chatum.db"))?;
    let pkcs8 = Identity::load_or_create(&paths.data.join("identity.key"))?.pkcs8;
    let out = private(file)?;
    let write = || -> Result<()> {
        let tmp = Temp::new(
            paths
                .data
                .join(format!("backup-{}.tmp", std::process::id())),
        )?;
        store.snapshot(&tmp.0)?;
        let head = [&(pkcs8.len() as u32).to_be_bytes()[..], &pkcs8].concat();
        let mut out = BufWriter::new(out);
        let mut input = Cursor::new(head).chain(File::open(&tmp.0)?);
        encrypt(password, &mut input, &mut out)?;
        out.into_inner()?.sync_all()?;
        Ok(())
    };
    write().inspect_err(|_| {
        let _ = fs::remove_file(file);
    })
}

/// Restores into an empty data directory; never overwrites anything.
pub fn restore(paths: &Paths, file: &Path, password: &str) -> Result<Identity> {
    let (key_file, db_file) = (
        paths.data.join("identity.key"),
        paths.data.join("chatum.db"),
    );
    if key_file.exists() || db_file.exists() {
        bail!(
            "this computer already has a chatum identity; stop chatumd and move {} away first",
            paths.data.display()
        );
    }
    let mut input = BufReader::new(File::open(file).context("cannot open the backup")?);
    let id = std::process::id();
    let plain = Temp::new(paths.data.join(format!("restore-{id}.tmp")))?;
    let mut w = BufWriter::new(OpenOptions::new().write(true).open(&plain.0)?);
    decrypt(password, &mut input, &mut w)?;
    w.into_inner()?;

    // Everything is authenticated now; split it and check it before use.
    let mut r = BufReader::new(File::open(&plain.0)?);
    let mut len = [0; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > 1024 {
        bail!("the backup is damaged");
    }
    let mut pkcs8 = vec![0; len];
    r.read_exact(&mut pkcs8)?;
    let identity = Identity::from_pkcs8(pkcs8).context("the backup is damaged")?;
    let db = Temp::new(paths.data.join(format!("restore-{id}.db")))?;
    let mut w = OpenOptions::new().write(true).open(&db.0)?;
    std::io::copy(&mut r, &mut w)?;
    w.sync_all()?;
    Store::check(&db.0)?;
    // The key goes last: a database without it is refused at start.
    fs::hard_link(&db.0, &db_file)?;
    if let Err(e) = identity.save(&key_file) {
        let _ = fs::remove_file(&db_file);
        return Err(e);
    }
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse";

    fn seal(data: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        encrypt(PW, &mut &data[..], &mut out).unwrap();
        out
    }

    fn open(pw: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![];
        decrypt(pw, &mut &sealed[..], &mut out)?;
        Ok(out)
    }

    #[test]
    fn roundtrip_and_tampering() {
        for n in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK] {
            let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
            assert_eq!(open(PW, &seal(&data)).unwrap(), data, "{n}");
        }
        let good = seal(&vec![7; 2 * CHUNK + 5]);
        assert!(open("wrong horse", &good).is_err());
        let sealed = CHUNK + TAG;
        // Any changed byte: magic, parameters, salt, data, tag.
        for at in [0, 11, 15, 20, HEADER, HEADER + sealed, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert!(open(PW, &bad).is_err(), "byte {at}");
        }
        // Cut off anywhere, also exactly between chunks.
        for len in [
            5,
            HEADER,
            HEADER + sealed,
            HEADER + 2 * sealed,
            good.len() - 1,
        ] {
            assert!(open(PW, &good[..len]).is_err(), "length {len}");
        }
        let mut swapped = good.clone();
        swapped[HEADER..HEADER + 2 * sealed].rotate_left(sealed);
        assert!(open(PW, &swapped).is_err());
        let mut longer = good.clone();
        longer.push(0);
        assert!(open(PW, &longer).is_err());
        assert_ne!(good, seal(&vec![7; 2 * CHUNK + 5]), "a new salt every time");
    }

    #[test]
    fn hostile_parameters_are_refused() {
        let mut bad = seal(b"x");
        bad[8..12].fill(0xff);
        let e = open(PW, &bad).unwrap_err().to_string();
        assert!(e.contains("unreasonable"), "{e}");
    }

    #[test]
    fn only_leftovers_of_dead_processes_are_removed() {
        let dir = std::env::temp_dir().join(format!("chatum-left-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        // Process numbers are always below 4194304.
        let dead = [
            "backup-9999999.tmp",
            "backup-9999999.tmp-wal",
            "restore-9999999.db",
            "identity.tmp9999999",
        ];
        let alive = format!("backup-{}.tmp", std::process::id());
        let keep = [
            "chatum.db",
            "identity.key",
            "backup-2026.zip",
            "backup-.tmp",
            "restore-me.tmp",
            &alive,
        ];
        for f in dead.iter().chain(&keep) {
            fs::write(dir.join(f), "x").unwrap();
        }
        remove_leftovers(&dir);
        assert!(dead.iter().all(|f| !dir.join(f).exists()));
        assert!(keep.iter().all(|f| dir.join(f).exists()));
        fs::remove_dir_all(dir).unwrap();
    }

    /// The right password, but not what a backup contains.
    #[test]
    fn nonsense_is_not_restored() {
        let dir = std::env::temp_dir().join(format!("chatum-nonsense-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let paths = Paths {
            config: dir.join("config.json"),
            socket: dir.join("chatum.sock"),
            downloads: dir.join("files"),
            data: dir.clone(),
        };
        let key = ring::signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = key.as_ref();
        let head = (key.len() as u32).to_be_bytes();
        let file = dir.join("backup");
        for data in [
            Vec::<u8>::new(),
            vec![0xff; 100],
            [&[0, 0, 0, 5][..], &b"wrong"[..]].concat(),
            [&head[..], key].concat(),
            [&head[..], key, &[7; 5000][..]].concat(),
        ] {
            fs::write(&file, seal(&data)).unwrap();
            assert!(restore(&paths, &file, PW).is_err());
            let left = fs::read_dir(&dir).unwrap().count();
            assert_eq!(left, 1, "only the backup stays, {} bytes", data.len());
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
