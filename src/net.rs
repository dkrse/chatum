//! Encrypted connections between contacts: QUIC + TLS 1.3, both sides prove an Ed25519 key.
use crate::config::{DEFAULT_PORT, MAX_NAME};
use crate::identity::{Identity, PeerId, hex};
use crate::ipc::{Approval, MAX_TEXT};
use crate::log;
use crate::store::requests::request_state;
use crate::store::{FileMeta, Store, file_state};
use crate::text::{clean, is_blank};
use anyhow::{Context, Result, anyhow, bail};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, IdleTimeout, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore, broadcast};
use tokio::task::AbortHandle;
use tokio::time::{sleep, timeout};

/// Raise with every change an older version would not understand.
const ALPN: &[u8] = b"chatum/5";
/// Still spoken; it lacks requests.
const MAIL_ALPN: &[u8] = b"chatum/4";
/// Still spoken; it also lacks mailboxes.
const OLD_ALPN: &[u8] = b"chatum/3";
/// Encrypted parcels are hexadecimal; JSON escaping makes text at most six times longer.
const MAX_MAIL_FRAME: usize = 2 * crate::store::mail::MAX_BLOB + 1024;
const _: () = assert!(SMALL_WINDOW as usize > MAX_MAIL_FRAME);
const _: () = assert!(6 * MAX_TEXT + 2048 < crate::store::mail::MAX_BLOB);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ACK_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const MAX_CONNS: usize = 4;
const MAX_HINTS: usize = 4;
const MAX_HANDSHAKES: usize = 32;
const MAX_HANDSHAKES_PER_IP: usize = 4;
/// With this many handshakes open, new clients must first prove their address.
const RETRY_FROM: usize = 8;
/// Receipts in one frame.
const MAX_MIDS: usize = 200;
/// Files one contact can download from us at the same time.
const MAX_UPLOADS: usize = 2;
/// What one connection can make us buffer, except while we download a file from it.
const SMALL_WINDOW: u32 = 300 * 1024;
/// Limit speed on distant connections, but also memory a contact can make us use.
const STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const ACK: &[u8] = b"ok";
/// Reply to a request the other user does not allow.
const REFUSED: &[u8] = b"no";
/// Reply to a request the other user has not decided yet.
const WAIT: &[u8] = b"wait";
/// Strangers connected at the same time; they only stay to ask.
const MAX_STRANGERS: usize = 8;
const MAX_ASK_FRAME: usize = 1024;
/// TLS alert 120: no common protocol version.
const NO_PROTOCOL: u8 = 120;

#[derive(Serialize, Deserialize)]
pub enum Frame {
    /// Checks that the peer has really accepted us.
    Hello,
    /// Like `Hello` from someone who has us as a contact. If we do not have them, it asks to become
    /// one.
    Ask {
        name: String,
    },
    Msg {
        mid: String,
        ts: i64,
        text: String,
    },
    Read {
        mids: Vec<String>,
    },
    /// Mailed messages and cancellations have arrived.
    Delivered {
        delivered: Vec<String>,
        cancelled: Vec<String>,
    },
    /// My mailboxes and the secret for parcels to me.
    Route {
        hosts: Vec<mail::Host>,
        epoch: String,
        secret: String,
    },
    /// To a mailbox host: who may leave parcels for me. None: I do not use the mailbox any more.
    Setup {
        guests: Option<Vec<String>>,
    },
    /// From a mailbox host: hosting was allowed or stopped, send `Setup` again.
    HostingChanged,
    /// To a mailbox host: hold this parcel and forget the parcel `drop`.
    Deposit {
        to: String,
        id: String,
        drop: Option<String>,
        blob: String,
    },
    /// From a mailbox host: a parcel for you.
    Parcel {
        from: String,
        blob: String,
    },
    /// The sender cancelled a message before it was delivered.
    Cancel {
        mid: String,
        ts: i64,
    },
    /// Offers a file; the receiver asks for the data with `Get`.
    File {
        mid: String,
        ts: i64,
        file: FileMeta,
    },
    /// The result of a file transfer, sent by the receiver.
    FileResult {
        mid: String,
        state: u8,
    },
    /// Answered with a status byte and the file data from `offset` instead of an ack.
    Get {
        mid: String,
        offset: u64,
    },
}

#[path = "mail.rs"]
pub mod mail;

#[path = "files.rs"]
pub mod files;

/// Only private addresses are allowed: local networks and VPNs (some use 100.64.0.0/10).
pub fn allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(_) => false,
    }
}

/// Adds the default port if the address has none.
pub fn with_port(addr: &str) -> Result<String> {
    let (host, port) = match addr.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .with_context(|| format!("invalid port in \"{addr}\""))?,
        ),
        None => (addr, DEFAULT_PORT),
    };
    if host.is_empty() || host.contains([':', '/', ' ']) || port == 0 {
        bail!("invalid address \"{addr}\" (expected IPv4 or a host name, optionally :port)");
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && !allowed(ip)
    {
        bail!("{ip} is not a private (LAN or VPN) address");
    }
    Ok(format!("{host}:{port}"))
}

/// Where a contact may be reachable, besides the configured addresses.
#[derive(Default)]
struct Known {
    /// Address of the last authenticated connection.
    good: Option<SocketAddr>,
    /// Unauthenticated LAN announcements, the newest last. Anyone on the LAN can forge them.
    hints: Vec<SocketAddr>,
}

/// Counts unfinished incoming handshakes, so that strangers cannot use up all slots.
#[derive(Default)]
struct Handshakes(Mutex<HashMap<IpAddr, usize>>);

struct Slot(Arc<Handshakes>, IpAddr);

impl Handshakes {
    fn total(&self) -> usize {
        lock(&self.0).values().sum()
    }

    fn slot(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let mut m = lock(&self.0);
        if m.values().sum::<usize>() >= MAX_HANDSHAKES
            || m.get(&ip).is_some_and(|n| *n >= MAX_HANDSHAKES_PER_IP)
        {
            return None;
        }
        *m.entry(ip).or_default() += 1;
        Some(Slot(self.clone(), ip))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = lock(&self.0.0);
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

pub struct Peer {
    id: PeerId,
    conns: Mutex<Vec<Connection>>,
    known: Mutex<Known>,
    dial: Notify,
    flush: Notify,
    /// A new connection is up; sending over an older one should not hold the queue.
    fresh: Notify,
    /// Mailbox settings have to be sent.
    sync: AtomicBool,
    hosting: AtomicBool,
    approval: Mutex<Approval>,
    /// How often it has started or stopped hosting for us, since when.
    flips: Mutex<(Instant, u32)>,
    /// Something may have to go through a mailbox.
    mail: Notify,
    /// Since when there is no direct connection.
    offline: Mutex<Instant>,
    /// There may be a file to download.
    fetch: Notify,
    /// Interrupts a running download.
    refetch: Notify,
    uploads: Arc<Semaphore>,
    tasks: Mutex<Vec<AbortHandle>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A flag taken for processing. It is set again if that fails or is interrupted by a new connection.
struct Todo<'a>(&'a AtomicBool);

impl<'a> Todo<'a> {
    fn take(flag: &'a AtomicBool) -> Option<Self> {
        // Not `then_some`: that would create and drop the guard even for false.
        flag.swap(false, Relaxed).then(|| Self(flag))
    }

    fn done(self) {
        std::mem::forget(self);
    }
}

impl Drop for Todo<'_> {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

impl Peer {
    fn live(&self) -> Option<Connection> {
        lock(&self.conns)
            .iter()
            .rev()
            .find(|c| c.close_reason().is_none())
            .cloned()
    }
}

type Peers = Arc<Mutex<HashMap<PeerId, Arc<Peer>>>>;

/// Settings of the user.
pub struct Options {
    pub port: u16,
    pub downloads: PathBuf,
    /// How we introduce ourselves to people we add.
    pub name: String,
    /// Strangers may ask to become a contact.
    pub requests: bool,
}

pub struct Node {
    pub id: PeerId,
    pub store: Store,
    pub changed: broadcast::Sender<()>,
    /// Asks for an immediate LAN announcement.
    pub announce: Notify,
    /// A new message has arrived.
    pub received: Notify,
    peers: Peers,
    downloads: PathBuf,
    name: String,
    requests: bool,
    strangers: Arc<Semaphore>,
    /// Strangers who may use mailboxes we host.
    guests: Arc<Mutex<HashSet<PeerId>>>,
    guest_conns: Mutex<HashMap<PeerId, usize>>,
    /// Mailbox hosts of our contacts and where they were seen on the LAN.
    host_hints: Mutex<HashMap<PeerId, Vec<SocketAddr>>>,
    keys_used: Notify,
    timing: mail::Timing,
    endpoint: Endpoint,
    key: Arc<CertifiedKey>,
    provider: Arc<CryptoProvider>,
}

impl Node {
    pub fn start(identity: &Identity, store: Store, options: Options) -> Result<Arc<Self>> {
        let Options {
            port,
            downloads,
            name,
            requests,
        } = options;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.pkcs8.clone()));
        let key = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(identity.id.to_spki())],
            provider.key_provider.load_private_key(der)?,
        ));
        let peers: Peers = Default::default();
        let guests = Arc::new(Mutex::new(store.guests()?));

        let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(Arc::new(Verifier {
                provider: provider.clone(),
                accept: Accept::Contacts(peers.clone(), guests.clone(), requests),
            }))
            .with_cert_resolver(Arc::new(
                rustls::server::AlwaysResolvesServerRawPublicKeys::new(key.clone()),
            ));
        tls.alpn_protocols = protocols();
        tls.send_tls13_tickets = 0; // every connection verifies the key again
        let mut server =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        server.transport_config(transport());

        let endpoint = Endpoint::server(server, (Ipv4Addr::UNSPECIFIED, port).into())
            .with_context(|| {
                format!("cannot open UDP port {port} (is chatumd already running?)")
            })?;
        let node = Arc::new(Self {
            id: identity.id,
            store,
            changed: broadcast::channel(16).0,
            announce: Notify::new(),
            received: Notify::new(),
            peers,
            downloads,
            name,
            requests,
            strangers: Arc::new(Semaphore::new(MAX_STRANGERS)),
            guests,
            guest_conns: Default::default(),
            host_hints: Default::default(),
            keys_used: Notify::new(),
            timing: mail::Timing::new(),
            endpoint,
            key,
            provider,
        });
        for c in node.store.contacts()? {
            node.activate(c.id);
        }
        node.hosts_changed()?;
        if !node.store.empty_log()? {
            node.keys_used.notify_one();
        }
        tokio::spawn(node.clone().accept_loop());
        let n = node.clone();
        tokio::spawn(async move {
            loop {
                n.keys_used.notified().await;
                // Many keys are usually used shortly after each other.
                sleep(Duration::from_secs(10)).await;
                match n.store.empty_log() {
                    Ok(true) => {}
                    Ok(false) => n.keys_used.notify_one(),
                    Err(e) => log!("cannot empty the database log: {e:#}"),
                }
            }
        });
        let n = Arc::downgrade(&node);
        tokio::spawn(async move {
            while let Some(node) = n.upgrade() {
                if let Err(e) = node.store.prune_mail() {
                    log!("cannot remove old parcels: {e:#}");
                }
                drop(node);
                sleep(Duration::from_secs(6 * 3600)).await;
            }
        });
        Ok(node)
    }

    pub async fn shutdown(&self) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
        let _ = timeout(Duration::from_secs(1), self.endpoint.wait_idle()).await;
    }

    fn peer(&self, id: PeerId) -> Option<Arc<Peer>> {
        lock(&self.peers).get(&id).cloned()
    }

    fn notify(&self) {
        let _ = self.changed.send(());
    }

    /// Starts the tasks of a contact; if they run already, just retries the connection now.
    pub fn activate(self: &Arc<Self>, id: PeerId) {
        let mut peers = lock(&self.peers);
        if let Some(p) = peers.get(&id) {
            p.dial.notify_one();
            return;
        }
        let peer = Arc::new(Peer {
            id,
            conns: Default::default(),
            known: Default::default(),
            dial: Notify::new(),
            flush: Notify::new(),
            sync: AtomicBool::new(true),
            hosting: AtomicBool::new(false),
            approval: Default::default(),
            flips: Mutex::new((Instant::now(), 0)),
            mail: Notify::new(),
            offline: Mutex::new(Instant::now()),
            fresh: Notify::new(),
            fetch: Notify::new(),
            refetch: Notify::new(),
            uploads: Arc::new(Semaphore::new(MAX_UPLOADS)),
            tasks: Default::default(),
        });
        peers.insert(id, peer.clone());
        let a = tokio::spawn(self.clone().dial_loop(peer.clone())).abort_handle();
        let b = tokio::spawn(self.clone().flush_loop(peer.clone())).abort_handle();
        let c = tokio::spawn(self.clone().fetch_loop(peer.clone())).abort_handle();
        let d = tokio::spawn(self.clone().mail_loop(peer.clone())).abort_handle();
        *lock(&peer.tasks) = vec![a, b, c, d];
        self.announce.notify_one();
    }

    pub fn deactivate(&self, id: PeerId) {
        let Some(p) = lock(&self.peers).remove(&id) else {
            return;
        };
        lock(&p.tasks).iter().for_each(|t| t.abort());
        for c in lock(&p.conns).drain(..) {
            c.close(VarInt::from_u32(1), b"");
        }
    }

    pub fn online(&self, id: PeerId) -> bool {
        self.peer(id).is_some_and(|p| p.live().is_some())
    }

    pub fn approval(&self, id: PeerId) -> Approval {
        self.peer(id)
            .map(|p| *lock(&p.approval))
            .unwrap_or_default()
    }

    fn set_approval(&self, peer: &Peer, a: Approval) {
        if std::mem::replace(&mut *lock(&peer.approval), a) != a {
            self.notify();
        }
    }

    /// The database has something new to send.
    pub fn wake(&self, id: PeerId) {
        if let Some(p) = self.peer(id) {
            p.flush.notify_one();
            if p.live().is_none() {
                p.mail.notify_one();
                p.dial.notify_one();
            }
        }
    }

    /// A contact announced itself on the local network.
    pub fn hint(&self, id: PeerId, addr: SocketAddr) {
        let Some(p) = self.peer(id) else {
            return self.host_hint(id, addr);
        };
        {
            {
                let mut k = lock(&p.known);
                k.hints.retain(|a| *a != addr);
                k.hints.push(addr);
                if k.hints.len() > MAX_HINTS {
                    k.hints.remove(0);
                }
            }
            if p.live().is_none() {
                p.dial.notify_one();
            }
        }
    }

    async fn accept_loop(self: Arc<Self>) {
        let handshakes = Arc::new(Handshakes::default());
        while let Some(incoming) = self.endpoint.accept().await {
            let ip = incoming.remote_address().ip();
            if !allowed(ip) {
                incoming.refuse();
                continue;
            }
            if handshakes.total() >= RETRY_FROM && incoming.may_retry() {
                let _ = incoming.retry();
                continue;
            }
            let Some(slot) = handshakes.slot(ip) else {
                incoming.refuse();
                continue;
            };
            let node = self.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let Ok(connecting) = incoming.accept() else {
                    return;
                };
                if let Ok(Ok(conn)) = timeout(CONNECT_TIMEOUT, connecting).await {
                    let Some(id) = remote_id(&conn) else { return };
                    if let Some(p) = node.peer(id) {
                        node.register(p, conn);
                    } else if lock(&node.guests).contains(&id) && mail::knows_mail(&conn) {
                        drop(_slot);
                        node.serve_guest(id, conn).await;
                    } else if node.requests && asks(&conn) {
                        node.serve_stranger(id, conn).await;
                    } else {
                        conn.close(VarInt::from_u32(1), b"");
                    }
                }
            });
        }
    }

    /// A stranger can do nothing but ask to become a contact.
    async fn serve_stranger(&self, id: PeerId, conn: Connection) {
        let talk = async {
            let _permit = self.strangers.try_acquire().ok()?;
            let (mut tx, mut rx) = conn.accept_bi().await.ok()?;
            let data = rx.read_to_end(MAX_ASK_FRAME).await.ok()?;
            let Ok(Frame::Ask { name }) = serde_json::from_slice(&data) else {
                return None;
            };
            let reply = self.receive_ask(id, &name, conn.remote_address())?;
            tx.write_all(reply).await.ok()?;
            tx.finish().ok()?;
            // Let the reply out before closing.
            tx.stopped().await.ok()
        };
        let _ = timeout(CONNECT_TIMEOUT, talk).await;
        conn.close(VarInt::from_u32(1), b"");
    }

    /// None: too many requests, or a removed contact, who is not told.
    fn receive_ask(&self, id: PeerId, name: &str, addr: SocketAddr) -> Option<&'static [u8]> {
        let name = clean(name).replace('\n', " ");
        let name: String = name.trim().chars().take(MAX_NAME).collect();
        let name = match name.trim() {
            n if is_blank(n) => &id.to_string()[..8],
            n => n,
        };
        match self.store.ask_contact(id, name, addr) {
            Ok(Some((request_state::WAITING, new))) => {
                if new {
                    log!("{id} ({addr}) asks to become a contact");
                    self.received.notify_one();
                    self.notify();
                }
                Some(WAIT)
            }
            Ok(Some((request_state::DECLINED, _))) => Some(REFUSED),
            Ok(_) => None,
            Err(e) => {
                log!("cannot save a request: {e:#}");
                None
            }
        }
    }

    fn register(self: &Arc<Self>, peer: Arc<Peer>, conn: Connection) {
        {
            let mut conns = lock(&peer.conns);
            conns.push(conn.clone());
            if conns.len() > MAX_CONNS {
                conns.remove(0).close(VarInt::from_u32(0), b"");
            }
        }
        // The contact may have been removed meanwhile.
        if !self.peer(peer.id).is_some_and(|p| Arc::ptr_eq(&p, &peer)) {
            conn.close(VarInt::from_u32(1), b"");
            return;
        }
        log!("connected to {} ({})", peer.id, conn.remote_address());
        if allowed(conn.remote_address().ip()) {
            lock(&peer.known).good = Some(conn.remote_address());
        }
        *lock(&peer.approval) = Approval::Unknown;
        peer.fresh.notify_one();
        peer.sync.store(true, Relaxed);
        peer.mail.notify_one();
        peer.fetch.notify_one();
        peer.refetch.notify_one();
        peer.flush.notify_one();
        self.notify();
        let node = self.clone();
        tokio::spawn(async move {
            let why = node.serve(&peer, &conn).await;
            conn.close(VarInt::from_u32(0), b"");
            lock(&peer.conns).retain(|c| c.stable_id() != conn.stable_id());
            if peer.live().is_none() {
                *lock(&peer.offline) = Instant::now();
                peer.mail.notify_one();
            }
            log!("disconnected from {}: {why}", peer.id);
            node.notify();
        });
    }

    async fn serve(self: &Arc<Self>, peer: &Arc<Peer>, conn: &Connection) -> anyhow::Error {
        loop {
            let (mut tx, mut rx) = match conn.accept_bi().await {
                Ok(s) => s,
                Err(e) => return e.into(),
            };
            let data = match timeout(ACK_TIMEOUT, rx.read_to_end(MAX_MAIL_FRAME)).await {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => return e.into(),
                Err(_) => return anyhow!("peer does not respond"),
            };
            // Without an acknowledgement the peer keeps the message queued and resends it.
            let done = match serde_json::from_slice(&data).context("invalid data") {
                Ok(Frame::Get { mid, offset }) => {
                    tokio::spawn(self.clone().send_file(peer.clone(), mid, offset, tx));
                    continue;
                }
                Ok(frame) => self.handle(peer, frame),
                Err(e) => Err(e),
            };
            let reply = match done {
                Ok(r) => r,
                Err(e) => return e,
            };
            let _ = tx.write_all(reply).await;
            let _ = tx.finish();
        }
    }

    fn handle(&self, peer: &Peer, frame: Frame) -> Result<&'static [u8]> {
        match frame {
            Frame::Route {
                hosts,
                epoch,
                secret,
            } => self.receive_route(peer, hosts, &epoch, &secret)?,
            Frame::Setup { guests } => return self.receive_setup(peer.id, guests),
            Frame::HostingChanged => {
                peer.sync.store(true, Relaxed);
                peer.flush.notify_one();
            }
            Frame::Deposit { to, id, drop, blob } => {
                return self.receive_deposit(peer.id, &to, &id, drop.as_deref(), &blob);
            }
            Frame::Parcel { from, blob } => return self.receive_parcel(&from, &blob),
            Frame::Delivered {
                delivered,
                cancelled,
            } => {
                if delivered.len() + cancelled.len() > MAX_MIDS {
                    bail!("invalid confirmation");
                }
                if self
                    .store
                    .confirmed_by_peer(peer.id, &delivered, &cancelled)?
                    > 0
                {
                    self.notify();
                }
            }
            Frame::Hello | Frame::Ask { .. } => {}
            Frame::Get { .. } => bail!("unexpected request"),
            Frame::File { mid, ts, file } => self.receive_offer(peer, &mid, ts, file)?,
            Frame::FileResult { mid, state } => {
                use file_state::*;
                if !valid_mid(&mid) || !matches!(state, DONE | REJECTED | FAILED) {
                    bail!("invalid file result");
                }
                if self.store.result_from_peer(peer.id, &mid, state)? {
                    self.notify();
                }
            }
            Frame::Msg { mid, ts, text } => {
                if !valid_mid(&mid) || text.len() > MAX_TEXT {
                    bail!("invalid message");
                }
                if self.store.receive(peer.id, &mid, ts, &text)? {
                    self.received.notify_one();
                    self.notify();
                }
            }
            Frame::Cancel { mid, ts } => {
                if !valid_mid(&mid) {
                    bail!("invalid message");
                }
                if self.store.receive_cancel(peer.id, &mid, ts)? {
                    self.received.notify_one();
                    self.notify();
                }
            }
            Frame::Read { mids } => {
                if mids.len() > MAX_MIDS || !mids.iter().all(|m| valid_mid(m)) {
                    bail!("invalid receipt");
                }
                if self.store.read_by_peer(peer.id, &mids)? > 0 {
                    self.notify();
                }
            }
        }
        Ok(ACK)
    }

    /// Keeps the connection up, retrying with a growing delay.
    async fn dial_loop(self: Arc<Self>, peer: Arc<Peer>) {
        let mut backoff = Duration::from_secs(1);
        let mut last_error = String::new();
        loop {
            if let Some(c) = peer.live() {
                c.closed().await;
                backoff = Duration::from_secs(1);
                // A short pause so that the two sides do not reconnect in a tight loop.
                sleep(backoff).await;
                continue;
            }
            match self.dial(&peer).await {
                Ok(conn) => {
                    last_error.clear();
                    self.register(peer.clone(), conn);
                    continue;
                }
                // Log only a new reason, not every attempt.
                Err(e) if e != last_error => {
                    log!("cannot connect to {}: {e}", peer.id);
                    last_error = e;
                }
                Err(_) => {}
            }
            // The fixed part limits how often forged announcements can make us dial.
            sleep(Duration::from_secs(1)).await;
            let _ = timeout(backoff, peer.dial.notified()).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// Tries trustworthy addresses first, forgeable LAN announcements last.
    async fn dial(&self, peer: &Peer) -> Result<Connection, String> {
        let mut errors = vec![];
        let mut tried = vec![];
        let good = lock(&peer.known).good;
        let configured = self.store.addrs(peer.id).unwrap_or_default();
        let sources = good
            .map(|a| a.to_string())
            .into_iter()
            .chain(configured)
            .map(Some)
            .chain([None]);
        for source in sources {
            let found: Vec<SocketAddr> = match &source {
                None => lock(&peer.known).hints.iter().rev().copied().collect(),
                Some(addr) => {
                    let found: Vec<_> =
                        match timeout(CONNECT_TIMEOUT, tokio::net::lookup_host(addr)).await {
                            Ok(Ok(f)) => f.filter(|a| allowed(a.ip())).take(4).collect(),
                            _ => vec![],
                        };
                    if found.is_empty() {
                        errors.push(format!("{addr}: no usable address found"));
                    }
                    found
                }
            };
            for a in found {
                if tried.contains(&a) {
                    continue;
                }
                tried.push(a);
                match self.connect_contact(peer, a).await {
                    Ok(Some(c)) => return Ok(c),
                    Ok(None) if self.approval(peer.id) == Approval::Declined => {
                        return Err("the other side has declined our request".into());
                    }
                    Ok(None) => return Err("the other side has to accept our request".into()),
                    Err(e) => errors.push(format!("{a}: {e:#}")),
                }
            }
        }
        if errors.is_empty() {
            errors.push("not seen on the local network and no address is set".into());
        }
        Err(errors.join("; "))
    }

    /// None if the other user has not accepted us.
    async fn connect_contact(&self, peer: &Peer, addr: SocketAddr) -> Result<Option<Connection>> {
        let conn = self.handshake(peer.id, addr).await?;
        // In TLS 1.3 a client learns of its rejection only after connecting, so wait for a reply.
        if !asks(&conn) {
            timeout(CONNECT_TIMEOUT, request(&conn, &Frame::Hello)).await??;
            return Ok(Some(conn));
        }
        let f = Frame::Ask {
            name: self.name.clone(),
        };
        let reply = timeout(CONNECT_TIMEOUT, ask(&conn, &f)).await??;
        let approval = match reply.as_slice() {
            ACK => return Ok(Some(conn)),
            WAIT => Approval::Waiting,
            REFUSED => Approval::Declined,
            _ => bail!("unexpected reply"),
        };
        conn.close(VarInt::from_u32(0), b"");
        self.set_approval(peer, approval);
        Ok(None)
    }

    /// For visits to mailbox hosts, who need not know us as a contact.
    async fn connect(&self, id: PeerId, addr: SocketAddr) -> Result<Connection> {
        let conn = self.handshake(id, addr).await?;
        timeout(CONNECT_TIMEOUT, request(&conn, &Frame::Hello)).await??;
        Ok(conn)
    }

    async fn handshake(&self, id: PeerId, addr: SocketAddr) -> Result<Connection> {
        let mut tls = rustls::ClientConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Verifier {
                provider: self.provider.clone(),
                accept: Accept::Only(id),
            }))
            .with_client_cert_resolver(Arc::new(
                rustls::client::AlwaysResolvesClientRawPublicKeys::new(self.key.clone()),
            ));
        tls.alpn_protocols = protocols();
        tls.resumption = rustls::client::Resumption::disabled();
        let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        cfg.transport_config(transport());
        timeout(
            CONNECT_TIMEOUT,
            self.endpoint.connect_with(cfg, addr, "chatum")?,
        )
        .await?
        .map_err(|e| match &e {
            quinn::ConnectionError::ConnectionClosed(c)
                if c.error_code == quinn::TransportErrorCode::crypto(NO_PROTOCOL) =>
            {
                anyhow!("the other side runs an incompatible version of chatum, update it")
            }
            _ => e.into(),
        })
    }

    async fn flush_loop(self: Arc<Self>, peer: Arc<Peer>) {
        loop {
            peer.flush.notified().await;
            while let Some(conn) = peer.live() {
                let sent = tokio::select! {
                    r = self.flush_one(&peer, &conn) => r,
                    // Start again over the newest connection; the peer ignores duplicates.
                    _ = peer.fresh.notified() => continue,
                };
                match sent {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        log!("sending to {} failed: {e:#}", peer.id);
                        conn.close(VarInt::from_u32(0), b"");
                        sleep(Duration::from_secs(2)).await;
                    }
                }
            }
        }
    }

    /// Sends one queued item; false = the queue is empty.
    async fn flush_one(&self, peer: &Peer, conn: &Connection) -> Result<bool> {
        let id = peer.id;
        let mail = mail::knows_mail(conn);
        if mail && let Some(todo) = Todo::take(&peer.hosting) {
            timeout(ACK_TIMEOUT, request(conn, &Frame::HostingChanged)).await??;
            todo.done();
            return Ok(true);
        }
        if mail && let Some(todo) = Todo::take(&peer.sync) {
            self.sync(peer, conn).await?;
            todo.done();
            return Ok(true);
        }
        if let Some(m) = self.store.next_outgoing(id)? {
            let mid = m.mid.clone();
            if m.cancelled {
                let f = Frame::Cancel {
                    mid: m.mid,
                    ts: m.ts,
                };
                timeout(ACK_TIMEOUT, request(conn, &f)).await??;
                self.store.cancel_sent(id, &mid)?;
                self.notify();
                return Ok(true);
            }
            let (ts, text) = (m.ts, m.text);
            let f = match m.file {
                Some(file) => Frame::File {
                    mid: m.mid,
                    ts,
                    file,
                },
                None => Frame::Msg {
                    mid: m.mid,
                    ts,
                    text,
                },
            };
            timeout(ACK_TIMEOUT, request(conn, &f)).await??;
            self.store.delivered(id, &mid)?;
        } else if let Some((mid, state)) = self.store.next_result(id)? {
            let f = Frame::FileResult {
                mid: mid.clone(),
                state,
            };
            timeout(ACK_TIMEOUT, request(conn, &f)).await??;
            self.store.result_told(id, &mid, state)?;
        } else {
            let (delivered, cancelled) = match mail {
                true => self.store.owed_confirmations(id)?,
                false => Default::default(),
            };
            if !delivered.is_empty() || !cancelled.is_empty() {
                let f = Frame::Delivered {
                    delivered: delivered.clone(),
                    cancelled: cancelled.clone(),
                };
                timeout(ACK_TIMEOUT, request(conn, &f)).await??;
                let all: Vec<_> = delivered.iter().chain(&cancelled).collect();
                self.store.confirmations_sent(id, &all)?;
                return Ok(true);
            }
            let mids = self.store.pending_receipts(id)?;
            if mids.is_empty() {
                return if mail {
                    self.hand_over(id, conn).await
                } else {
                    Ok(false)
                };
            }
            let f = Frame::Read { mids: mids.clone() };
            timeout(ACK_TIMEOUT, request(conn, &f)).await??;
            self.store.receipts_sent(id, &mids)?;
        }
        self.notify();
        Ok(true)
    }
}

fn protocols() -> Vec<Vec<u8>> {
    [ALPN, MAIL_ALPN, OLD_ALPN].map(|a| a.to_vec()).into()
}

fn protocol(conn: &Connection) -> Option<Vec<u8>> {
    let d = conn.handshake_data()?;
    let d = d.downcast::<quinn::crypto::rustls::HandshakeData>().ok()?;
    d.protocol
}

/// Requests exist since protocol 5.
fn asks(conn: &Connection) -> bool {
    protocol(conn).as_deref() == Some(ALPN)
}

async fn request(conn: &Connection, frame: &Frame) -> Result<()> {
    if ask(conn, frame).await? != ACK {
        bail!("peer did not acknowledge");
    }
    Ok(())
}

/// Sends a frame and returns the short reply.
async fn ask(conn: &Connection, frame: &Frame) -> Result<Vec<u8>> {
    let (mut tx, mut rx) = conn.open_bi().await?;
    tx.write_all(&serde_json::to_vec(frame)?).await?;
    tx.finish()?;
    Ok(rx.read_to_end(16).await?)
}

fn valid_mid(mid: &str) -> bool {
    mid.len() == 32 && mid.bytes().all(|b| b.is_ascii_hexdigit())
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(VarInt::from_u32(4))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .datagram_receive_buffer_size(None)
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(SMALL_WINDOW))
        .send_window(2 * u64::from(STREAM_WINDOW))
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(30_000))));
    Arc::new(t)
}

fn remote_id(conn: &Connection) -> Option<PeerId> {
    let certs = conn
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    PeerId::from_spki(certs.first()?)
}

enum Accept {
    Only(PeerId),
    /// Contacts and guests of hosted mailboxes; with true also strangers, who may only ask.
    Contacts(Peers, Arc<Mutex<HashSet<PeerId>>>, bool),
}

/// Compares the public key directly instead of using certificate authorities.
struct Verifier {
    provider: Arc<CryptoProvider>,
    accept: Accept,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Verifier")
    }
}

impl Verifier {
    fn check(&self, spki: &[u8]) -> Result<(), rustls::Error> {
        let ok = PeerId::from_spki(spki).is_some_and(|id| match &self.accept {
            Accept::Only(want) => *want == id,
            Accept::Contacts(p, g, all) => {
                *all || lock(p).contains_key(&id) || lock(g).contains(&id)
            }
        });
        if ok {
            Ok(())
        } else {
            Err(rustls::Error::General("unknown key".into()))
        }
    }

    fn signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(
            msg,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
}

fn no_tls12() -> Result<HandshakeSignatureValid, rustls::Error> {
    Err(rustls::Error::General("TLS 1.2 is not allowed".into()))
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(cert).map(|_| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Verifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(cert).map(|_| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_private_addresses() {
        for ok in [
            "192.168.1.5",
            "10.0.0.1",
            "172.16.0.1",
            "100.64.0.1",
            "100.127.255.1",
        ] {
            assert!(allowed(ok.parse().unwrap()), "{ok}");
        }
        for bad in ["8.8.8.8", "100.128.0.1", "100.63.0.1", "2001:db8::1"] {
            assert!(!allowed(bad.parse().unwrap()), "{bad}");
        }
    }
    #[test]
    fn addresses() {
        assert_eq!(with_port("100.100.1.2").unwrap(), "100.100.1.2:47700");
        assert_eq!(with_port("pc-peter:5000").unwrap(), "pc-peter:5000");
        assert!(with_port("8.8.8.8").is_err());
        for bad in [
            "pc:abc",
            "pc:0",
            "pc:65536",
            "",
            ":5",
            "::1",
            "a b",
            "http://pc",
            "pc/x",
        ] {
            assert!(with_port(bad).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
#[path = "net_attacks.rs"]
mod attacks;
