//! Talking to mailbox hosts: computers that hold encrypted parcels for contacts who are offline.
use super::*;
use crate::store::mail::{MAX_BLOB, MIN_BLOB, mailbox_state};

pub const MAX_HOSTS: usize = 3;
const MAX_ADDRS: usize = 4;
const MAX_GUESTS: usize = 250;
const MAX_GUEST_CONNS: usize = 2;
/// Together with the small receive window this limits the memory strangers can use.
const MAX_ALL_GUEST_CONNS: usize = 16;
const GUEST_TIME: Duration = Duration::from_secs(300);
/// One slow or hostile host must not keep us from the others.
const VISIT_TIME: Duration = Duration::from_secs(120);
const FLIP_TIME: Duration = Duration::from_secs(3600);
const MAX_FLIPS: u32 = 30;
const PICKUP_TIME: Duration = Duration::from_secs(60);

/// Delays, shortened in tests.
#[derive(Clone, Copy)]
pub(super) struct Timing {
    /// A contact must be offline this long before the mailbox is used.
    grace: Duration,
    /// Between visits when only receipts are expected.
    visit: Duration,
    retry: Duration,
    /// Tests run everything on one computer.
    loopback: bool,
}

impl Timing {
    pub fn new() -> Self {
        let s = Duration::from_secs;
        if std::env::var_os("CHATUM_TEST_FAST").is_some() {
            return Self {
                grace: s(1),
                visit: s(2),
                retry: s(1),
                loopback: true,
            };
        }
        Self {
            grace: s(15),
            visit: s(300),
            retry: s(60),
            loopback: false,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Host {
    pub id: String,
    pub addrs: Vec<String>,
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    unhex_vec(s)?.try_into().ok()
}

fn unhex_vec(s: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let (pairs, []) = s.as_bytes().as_chunks::<2>() else {
        return None;
    };
    pairs
        .iter()
        .map(|[a, b]| Some(digit(*a)? << 4 | digit(*b)?))
        .collect()
}

async fn resolve(addr: &str) -> Vec<SocketAddr> {
    match timeout(CONNECT_TIMEOUT, tokio::net::lookup_host(addr)).await {
        Ok(Ok(f)) => f.filter(|a| allowed(a.ip())).take(4).collect(),
        _ => vec![],
    }
}

/// Every change is sent to all contacts, so a hostile host must not make many of them.
fn may_flip(peer: &Peer) -> bool {
    let mut f = lock(&peer.flips);
    if f.0.elapsed() > FLIP_TIME {
        *f = (Instant::now(), 0);
    }
    f.1 += 1;
    f.1 <= MAX_FLIPS
}

/// Mailbox frames exist since protocol 4.
pub(super) fn knows_mail(conn: &Connection) -> bool {
    protocol(conn).is_some_and(|p| p == ALPN || p == MAIL_ALPN)
}

impl Node {
    /// Contacts or mailboxes have changed: tell everybody who is connected.
    pub fn sync_all(&self) {
        self.sync_all_but(None);
    }

    fn sync_all_but(&self, except: Option<PeerId>) {
        for p in lock(&self.peers).values() {
            if Some(p.id) == except {
                continue;
            }
            p.sync.store(true, Relaxed);
            p.flush.notify_one();
            p.mail.notify_one();
        }
    }

    /// We started or stopped hosting a mailbox of this contact.
    pub fn hosting_changed(&self, owner: PeerId) -> Result<()> {
        *lock(&self.guests) = self.store.guests()?;
        if let Some(p) = self.peer(owner) {
            p.hosting.store(true, Relaxed);
            p.flush.notify_one();
        }
        Ok(())
    }

    /// Exchanges mailbox settings with a connected contact.
    pub(super) async fn sync(&self, peer: &Peer, conn: &Connection) -> Result<()> {
        // The second time only if the first answer has allowed the mailbox.
        for _ in 0..2 {
            let mine = self.store.mailboxes()?;
            let Some((_, state)) = mine.iter().find(|(h, _)| *h == peer.id) else {
                break;
            };
            let leaving = *state == mailbox_state::LEAVING;
            // The host learns our contacts only after its user has agreed.
            let allowed = *state == mailbox_state::READY;
            let guests = (!leaving).then_some(self.store.contacts()?).map(|c| {
                let ids = c.iter().map(|c| c.id);
                let ids = ids.filter(|id| allowed && *id != peer.id);
                ids.take(MAX_GUESTS).map(|id| id.to_string()).collect()
            });
            let reply = timeout(ACK_TIMEOUT, ask(conn, &Frame::Setup { guests })).await??;
            if leaving {
                self.store.forget_mailbox(peer.id)?;
                self.notify();
                break;
            } else {
                let state = match reply.as_slice() {
                    ACK => mailbox_state::READY,
                    WAIT => mailbox_state::ASKED,
                    _ => mailbox_state::REFUSED,
                };
                let ready = state == mailbox_state::READY;
                if allowed != ready && !may_flip(peer) {
                    break;
                }
                if self.store.mailbox_answer(peer.id, state)? {
                    self.notify();
                    // The host itself gets everything below.
                    if allowed != ready {
                        self.sync_all_but(Some(peer.id));
                    }
                }
                if allowed || state != mailbox_state::READY {
                    break;
                }
            }
        }
        let mut hosts = vec![];
        for (h, state) in self.store.mailboxes()? {
            if state != mailbox_state::READY {
                continue;
            }
            // Only IP addresses: others do not look up names that we choose.
            let mut addrs = vec![];
            if let Some(good) = self.peer(h).and_then(|p| lock(&p.known).good) {
                addrs.push(good.to_string());
            }
            for a in self.store.addrs(h)? {
                addrs.extend(resolve(&a).await.iter().map(|a| a.to_string()));
            }
            let mut seen = HashSet::new();
            addrs.retain(|a| seen.insert(a.clone()));
            addrs.truncate(MAX_ADDRS);
            hosts.push(Host {
                id: h.to_string(),
                addrs,
            });
        }
        let (epoch, secret) = self.store.issue_chain(peer.id)?;
        let f = Frame::Route {
            hosts,
            epoch: hex(&epoch),
            secret: hex(&secret),
        };
        timeout(ACK_TIMEOUT, request(conn, &f)).await??;
        self.store.chain_known(peer.id, &epoch)
    }

    pub(super) fn receive_route(
        &self,
        peer: &Peer,
        hosts: Vec<Host>,
        epoch: &str,
        secret: &str,
    ) -> Result<()> {
        let (Some(epoch), Some(secret)) = (unhex(epoch), unhex(secret)) else {
            bail!("invalid route");
        };
        let mut route = vec![];
        for h in hosts.into_iter().take(MAX_HOSTS) {
            let addrs = h.addrs.iter().filter_map(|a| a.parse::<SocketAddr>().ok());
            let ok = |a: &SocketAddr| {
                allowed(a.ip()) && a.port() != 0 && (self.timing.loopback || !a.ip().is_loopback())
            };
            let addrs = addrs
                .filter(ok)
                .take(MAX_ADDRS)
                .map(|a| a.to_string())
                .collect();
            route.push((h.id.parse()?, addrs));
        }
        self.store.set_route(peer.id, &route, &epoch, &secret)?;
        self.hosts_changed()?;
        peer.mail.notify_one();
        Ok(())
    }

    /// A mailbox owner tells us who may leave parcels.
    pub(super) fn receive_setup(
        &self,
        owner: PeerId,
        guests: Option<Vec<String>>,
    ) -> Result<&'static [u8]> {
        let guests: Option<Vec<PeerId>> = match guests {
            None => None,
            Some(g) if g.len() > MAX_GUESTS => bail!("too many guests"),
            Some(g) => Some(g.iter().map(|g| g.parse()).collect::<Result<_>>()?),
        };
        let hosted = self.store.set_guests(owner, guests.as_deref())?;
        *lock(&self.guests) = self.store.guests()?;
        self.notify();
        if hosted {
            return Ok(ACK);
        }
        if guests.is_none() {
            self.store.withdraw_mailbox_request(owner)?;
            return Ok(REFUSED);
        }
        let (state, new) = self.store.ask_mailbox(owner)?;
        if new {
            log!("{owner} asks to use a mailbox on this computer");
            self.received.notify_one();
        }
        Ok(if state == request_state::WAITING {
            WAIT
        } else {
            REFUSED
        })
    }

    pub(super) fn receive_deposit(
        &self,
        from: PeerId,
        to: &str,
        id: &str,
        drop: Option<&str>,
        blob: &str,
    ) -> Result<&'static [u8]> {
        let to: PeerId = to.parse()?;
        let blob = unhex_vec(blob).filter(|b| (MIN_BLOB..=MAX_BLOB).contains(&b.len()));
        let (Some(blob), true) = (blob, valid_mid(id) && drop.is_none_or(valid_mid)) else {
            bail!("invalid parcel");
        };
        if !self.store.deposit(from, to, id, drop, &blob)? {
            return Ok(REFUSED);
        }
        if let Some(p) = self.peer(to) {
            p.flush.notify_one();
        }
        self.notify();
        Ok(ACK)
    }

    /// A host hands over a parcel. The host is not trusted: only the encryption counts.
    pub(super) fn receive_parcel(&self, from: &str, blob: &str) -> Result<&'static [u8]> {
        let from: PeerId = from.parse()?;
        let Some(blob) = unhex_vec(blob) else {
            bail!("invalid parcel");
        };
        let Some(peer) = self.peer(from) else {
            return Ok(ACK); // no longer a contact
        };
        let Some((plain, opened)) = self.store.open_parcel(self.id, from, &blob)? else {
            return Ok(ACK); // the sender still has the message
        };
        let result = match serde_json::from_slice(&plain) {
            Ok(f @ (Frame::Msg { .. } | Frame::Cancel { .. })) => {
                let (Frame::Msg { mid, .. } | Frame::Cancel { mid, .. }) = &f else {
                    unreachable!()
                };
                let mid = mid.clone();
                let r = self.handle(&peer, f);
                r.and_then(|_| self.store.owe_confirmation(from, &mid))
            }
            Ok(f @ (Frame::Read { .. } | Frame::Delivered { .. })) => {
                self.handle(&peer, f).map(|_| ())
            }
            _ => Ok(()),
        };
        if let Err(e) = result {
            log!("cannot accept a parcel from {from} now: {e:#}");
            return Ok(REFUSED);
        }
        self.store.parcel_done(opened)?;
        self.keys_used.notify_one();
        peer.mail.notify_one();
        peer.flush.notify_one();
        Ok(ACK)
    }

    /// Gives held parcels to their receiver; true if there may be more. After a refusal the other
    /// parcels of the same sender wait for the next time, so that they cannot block the rest.
    pub(super) async fn hand_over(&self, to: PeerId, conn: &Connection) -> Result<bool> {
        let mut refused = vec![];
        for _ in 0..200 {
            let Some(h) = self.store.next_held(to, &refused)? else {
                return Ok(false);
            };
            let f = Frame::Parcel {
                from: h.from.to_string(),
                blob: hex(&h.blob),
            };
            if timeout(ACK_TIMEOUT, ask(conn, &f)).await?? == ACK {
                self.store.held_done(h.seq)?;
            } else {
                refused.push(h.from);
            }
        }
        Ok(refused.len() < 200)
    }

    /// Serves someone who is not our contact but may use a mailbox we host.
    pub(super) async fn serve_guest(self: Arc<Self>, id: PeerId, conn: Connection) {
        {
            let mut conns = lock(&self.guest_conns);
            let all: usize = conns.values().sum();
            let n = conns.entry(id).or_default();
            if *n >= MAX_GUEST_CONNS || all >= MAX_ALL_GUEST_CONNS {
                if *n == 0 {
                    conns.remove(&id);
                }
                conn.close(VarInt::from_u32(1), b"");
                return;
            }
            *n += 1;
        }
        let give = async {
            while let Ok(true) = self.hand_over(id, &conn).await {}
            std::future::pending::<()>().await
        };
        let take = async {
            while let Ok(Ok((mut tx, mut rx))) = timeout(2 * ACK_TIMEOUT, conn.accept_bi()).await {
                let Ok(Ok(data)) = timeout(ACK_TIMEOUT, rx.read_to_end(MAX_MAIL_FRAME)).await
                else {
                    break;
                };
                let reply = match serde_json::from_slice(&data) {
                    Ok(Frame::Hello) => Ok(ACK),
                    // A guest may also want to be a contact.
                    Ok(Frame::Ask { name }) if self.requests => {
                        match self.receive_ask(id, &name, conn.remote_address()) {
                            Some(r) => Ok(r),
                            None => break,
                        }
                    }
                    Ok(Frame::Deposit {
                        to,
                        id: parcel,
                        drop,
                        blob,
                    }) => self.receive_deposit(id, &to, &parcel, drop.as_deref(), &blob),
                    _ => break,
                };
                let Ok(reply) = reply else { break };
                if !matches!(timeout(ACK_TIMEOUT, tx.write_all(reply)).await, Ok(Ok(()))) {
                    break;
                }
                let _ = tx.finish();
            }
        };
        tokio::select! { _ = give => {}, _ = take => {}, _ = sleep(GUEST_TIME) => {} }
        conn.close(VarInt::from_u32(0), b"");
        let mut conns = lock(&self.guest_conns);
        if let Some(n) = conns.get_mut(&id) {
            *n -= 1;
            if *n == 0 {
                conns.remove(&id);
            }
        }
    }

    /// Uses the mailboxes of a contact while there is no direct connection.
    pub(super) async fn mail_loop(self: Arc<Self>, peer: Arc<Peer>) {
        let mut visits = HashMap::new();
        let mut last_error = String::new();
        loop {
            let wait = match self.mail_round(&peer, &mut visits).await {
                Ok(w) => {
                    last_error.clear();
                    w
                }
                Err(e) => {
                    let e = format!("{e:#}");
                    if e != last_error {
                        log!("mailbox of {}: {e}", peer.id);
                        last_error = e;
                    }
                    Some(self.timing.retry)
                }
            };
            match wait {
                Some(d) => drop(timeout(d, peer.mail.notified()).await),
                None => peer.mail.notified().await,
            }
        }
    }

    /// Returns when to look again, or None to wait for a change.
    async fn mail_round(
        &self,
        peer: &Peer,
        visits: &mut HashMap<PeerId, Instant>,
    ) -> Result<Option<Duration>> {
        if peer.live().is_some() {
            self.store.clear_parcels(peer.id)?;
            return Ok(None);
        }
        let offline = lock(&peer.offline).elapsed();
        if offline < self.timing.grace {
            return Ok(Some(self.timing.grace - offline));
        }
        let route = self.store.route(peer.id)?;
        // Receipts can also go through our own mailboxes; the peer looks there for them.
        let mut hosts: Vec<_> = route.into_iter().map(|(h, a)| (h, a, false)).collect();
        for (h, state) in self.store.mailboxes()? {
            if state == mailbox_state::READY && !hosts.iter().any(|(x, ..)| *x == h) {
                hosts.push((h, vec![], true));
            }
        }
        hosts.retain(|(h, ..)| *h != self.id && *h != peer.id);
        if hosts.is_empty() {
            return Ok(None);
        }
        self.store.seal_pending(self.id, peer.id)?;
        self.keys_used.notify_one();
        let waiting = self.store.awaits_receipts(peer.id)?;
        let mut failed = None;
        for (host, addrs, receipts_only) in hosts {
            let due = waiting
                && !receipts_only
                && visits
                    .get(&host)
                    .is_none_or(|t| t.elapsed() >= self.timing.visit);
            let work = !self.store.parcels(peer.id, host, receipts_only)?.is_empty();
            if !work && !due {
                continue;
            }
            let visit = self.visit(peer.id, host, &addrs, receipts_only);
            let done = match timeout(VISIT_TIME, visit).await {
                Ok(r) => r,
                Err(_) => Err(anyhow!("is too slow")),
            };
            match done {
                Ok(()) => drop(visits.insert(host, Instant::now())),
                Err(e) => failed = Some(e.context(format!("host {host}"))),
            }
        }
        match failed {
            Some(e) => Err(e),
            None if self.store.awaits_receipts(peer.id)? => Ok(Some(self.timing.visit)),
            None => Ok(None),
        }
    }

    pub(super) async fn visit(
        &self,
        to: PeerId,
        host: PeerId,
        addrs: &[String],
        receipts_only: bool,
    ) -> Result<()> {
        // A host that is our contact also brings parcels for us by itself.
        if let Some(conn) = self.peer(host).and_then(|p| p.live()) {
            if !knows_mail(&conn) {
                bail!("runs an old version");
            }
            return self.deposit_all(to, host, &conn, receipts_only).await;
        }
        let conn = self.dial_host(host, addrs).await?;
        let done = self.deposit_all(to, host, &conn, receipts_only).await;
        // Take what the host has for us.
        let start = Instant::now();
        while start.elapsed() < PICKUP_TIME
            && let Ok(Ok((mut tx, mut rx))) =
                timeout(Duration::from_secs(2), conn.accept_bi()).await
        {
            let Ok(Ok(data)) = timeout(ACK_TIMEOUT, rx.read_to_end(MAX_MAIL_FRAME)).await else {
                break;
            };
            let Ok(Frame::Parcel { from, blob }) = serde_json::from_slice(&data) else {
                break;
            };
            let Ok(reply) = self.receive_parcel(&from, &blob) else {
                break;
            };
            let _ = timeout(ACK_TIMEOUT, tx.write_all(reply)).await;
            let _ = tx.finish();
            // Let the reply out before the connection may be closed.
            let _ = timeout(ACK_TIMEOUT, tx.stopped()).await;
        }
        conn.close(VarInt::from_u32(0), b"");
        done
    }

    async fn deposit_all(
        &self,
        to: PeerId,
        host: PeerId,
        conn: &Connection,
        receipts_only: bool,
    ) -> Result<()> {
        loop {
            let parcels = self.store.parcels(to, host, receipts_only)?;
            if parcels.is_empty() {
                return Ok(());
            }
            for p in parcels {
                let f = Frame::Deposit {
                    to: to.to_string(),
                    id: p.id.clone(),
                    drop: p.drop.clone(),
                    blob: hex(&p.blob),
                };
                if timeout(ACK_TIMEOUT, ask(conn, &f)).await?? != ACK {
                    bail!("refuses parcels (full or not hosting any more)");
                }
                self.store.parcel_sent(to, host, &p)?;
                self.notify();
            }
        }
    }

    async fn dial_host(&self, host: PeerId, addrs: &[String]) -> Result<Connection> {
        let mut all = self.store.addrs(host)?;
        all.extend(addrs.iter().cloned());
        if let Some(hints) = lock(&self.host_hints).get(&host) {
            all.extend(hints.iter().rev().map(|a| a.to_string()));
        }
        let mut last = anyhow!("no address is known");
        let mut tried = vec![];
        for addr in all {
            for a in resolve(&addr).await {
                if tried.contains(&a) {
                    continue;
                }
                tried.push(a);
                match self.connect(host, a).await {
                    Ok(c) if knows_mail(&c) => return Ok(c),
                    Ok(_) => last = anyhow!("runs an old version"),
                    Err(e) => last = e,
                }
            }
        }
        Err(last)
    }

    /// Remembers LAN addresses of hosts that are not our contacts. Anyone on the LAN can forge
    /// announcements, so this must be cheap and keep more than the last one.
    pub(super) fn host_hint(&self, id: PeerId, addr: SocketAddr) {
        if let Some(hints) = lock(&self.host_hints).get_mut(&id) {
            hints.retain(|a| *a != addr);
            hints.push(addr);
            if hints.len() > MAX_HINTS {
                hints.remove(0);
            }
        }
    }

    /// The routes of contacts have changed.
    pub fn hosts_changed(&self) -> Result<()> {
        let hosts = self.store.route_hosts()?;
        let mut hints = lock(&self.host_hints);
        hints.retain(|h, _| hosts.contains(h));
        for h in hosts {
            hints.entry(h).or_default();
        }
        Ok(())
    }
}
