//! Tests that play a hostile stranger or a hostile contact against a real node.
use super::*;
use crate::text::printable;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::net::UdpSocket;
use std::time::Instant;

const MID: &str = "0123456789abcdef0123456789abcdef";

fn node() -> Arc<Node> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let identity = Identity {
        id: PeerId(pair.public_key().as_ref().try_into().unwrap()),
        pkcs8: pkcs8.as_ref().to_vec(),
    };
    let dir = std::env::temp_dir().join(format!("chatum-attack-{}", identity.id));
    let options = Options {
        port: 0,
        downloads: dir,
        name: "tester".into(),
        requests: true,
    };
    Node::start(&identity, Store::memory(), options).unwrap()
}

fn addr(n: &Node) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, n.endpoint.local_addr().unwrap().port()).into()
}

fn befriend(n: &Arc<Node>, id: PeerId) {
    n.store.put_contact(id, &id.to_string()[..8], &[]).unwrap();
    n.activate(id);
}

/// A victim and a contact that can send it anything.
fn victim_and_evil() -> (Arc<Node>, Arc<Node>) {
    let (v, e) = (node(), node());
    befriend(&v, e.id);
    (v, e)
}

/// True if the victim acknowledged the raw data.
async fn raw(conn: &Connection, data: &[u8]) -> bool {
    let Ok((mut tx, mut rx)) = conn.open_bi().await else {
        return false;
    };
    let _ = tx.write_all(data).await;
    let _ = tx.finish();
    matches!(rx.read_to_end(16).await, Ok(a) if a == ACK)
}

fn random() -> u32 {
    use ring::rand::SecureRandom;
    let mut b = [0; 4];
    SystemRandom::new().fill(&mut b).unwrap();
    u32::from_le_bytes(b)
}

#[tokio::test]
async fn malformed_frames_are_refused() {
    let (v, e) = victim_and_evil();
    let many: Vec<String> = vec![MID.into(); MAX_MIDS + 1];
    let long = "x".repeat(MAX_TEXT + 1);
    let bad = [
        String::new(),
        "{".into(),
        "null".into(),
        "[".repeat(100_000),
        r#"{"Unknown":1}"#.into(),
        r#"{"Msg":{"mid":"short","ts":0,"text":"x"}}"#.into(),
        format!(
            r#"{{"Msg":{{"mid":"{}","ts":0,"text":"x"}}}}"#,
            "\u{e9}".repeat(16)
        ),
        format!(r#"{{"Msg":{{"mid":"{MID}","ts":99999999999999999999,"text":"x"}}}}"#),
        format!(r#"{{"Msg":{{"mid":"{MID}","ts":0,"text":"{long}"}}}}"#),
        format!(r#"{{"Cancel":{{"mid":"{}","ts":0}}}}"#, "z".repeat(32)),
        serde_json::to_string(&Frame::Read { mids: many }).unwrap(),
        " ".repeat(MAX_MAIL_FRAME + 1),
        r#"{"Setup":{"guests":["x"]}}"#.into(),
        r#"{"Parcel":{"from":"x","blob":""}}"#.into(),
        format!(
            r#"{{"Parcel":{{"from":"{}","blob":"\u00e9\u00e9"}}}}"#,
            e.id
        ),
        format!(
            r#"{{"Deposit":{{"to":"{}","id":"../x","drop":null,"blob":""}}}}"#,
            e.id
        ),
        r#"{"Route":{"hosts":[],"epoch":"00","secret":"00"}}"#.into(),
    ];
    for b in &bad {
        let c = e.connect(v.id, addr(&v)).await.unwrap();
        assert!(!raw(&c, b.as_bytes()).await, "{:.80}", b);
    }
    assert!(v.store.history(e.id, 10).unwrap().is_empty());
    // Extreme but valid time stamps must not break anything.
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    for (i, ts) in [i64::MIN, i64::MAX, -1].into_iter().enumerate() {
        let mid = format!("{i:032x}");
        assert!(
            request(
                &c,
                &Frame::Msg {
                    mid,
                    ts,
                    text: "x".into()
                }
            )
            .await
            .is_ok()
        );
    }
    assert_eq!(v.store.history(e.id, 10).unwrap().len(), 3);
    v.store.export(v.id, &mut Vec::new()).unwrap();
}

#[tokio::test]
async fn random_frames_do_not_panic() {
    let (v, e) = victim_and_evil();
    let peer = v.peer(e.id).unwrap();
    let seeds = [
        format!(r#"{{"Msg":{{"mid":"{MID}","ts":1,"text":"a\u00e9"}}}}"#),
        format!(r#"{{"Read":{{"mids":["{MID}"]}}}}"#),
        format!(r#"{{"Cancel":{{"mid":"{MID}","ts":1}}}}"#),
        format!(r#"{{"FileResult":{{"mid":"{MID}","state":2}}}}"#),
        format!(r#"{{"Delivered":{{"delivered":["{MID}"],"cancelled":["{MID}"]}}}}"#),
        format!(r#"{{"Setup":{{"guests":["{}"]}}}}"#, e.id),
        format!(
            r#"{{"Deposit":{{"to":"{}","id":"{MID}","drop":null,"blob":"00ff"}}}}"#,
            e.id
        ),
        format!(
            r#"{{"Parcel":{{"from":"{}","blob":"{}"}}}}"#,
            e.id,
            "0".repeat(120)
        ),
        format!(
            r#"{{"Route":{{"hosts":[{{"id":"{}","addrs":["10.0.0.1:1"]}}],"epoch":"{MID}","secret":"{MID}{MID}"}}}}"#,
            e.id
        ),
        serde_json::to_string(&Frame::File {
            mid: MID.into(),
            ts: 1,
            file: meta("a", b""),
        })
        .unwrap(),
    ];
    for i in 0..30_000 {
        let mut d = seeds[i % seeds.len()].clone().into_bytes();
        for _ in 0..1 + random() % 4 {
            let at = random() as usize % d.len();
            match random() % 3 {
                0 => d[at] = random() as u8,
                1 => d.truncate(at.max(1)),
                _ => d.insert(at, b"\"{}[]\\,:0"[random() as usize % 9]),
            }
        }
        if let Ok(f) = serde_json::from_slice(&d) {
            let _ = v.handle(&peer, f);
        }
    }
}

#[tokio::test]
async fn contact_cannot_touch_messages_of_others() {
    let (v, e) = victim_and_evil();
    let friend = PeerId([7; 32]);
    befriend(&v, friend);
    v.store.queue(friend, "to a friend").unwrap();
    v.store.receive(friend, MID, 0, "from a friend").unwrap();
    let mid = v.store.next_outgoing(friend).unwrap().unwrap().mid;
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    request(&c, &Frame::Read { mids: vec![mid] }).await.unwrap();
    request(
        &c,
        &Frame::Cancel {
            mid: MID.into(),
            ts: 0,
        },
    )
    .await
    .unwrap();
    let h = v.store.history(friend, 10).unwrap();
    assert_eq!(
        (h[0].state, h[1].text.as_str(), h[1].cancelled),
        (0, "from a friend", 0)
    );
}

#[tokio::test]
async fn client_must_prove_a_known_key() {
    let (v, e) = victim_and_evil();
    let stranger = node();
    assert!(stranger.connect(v.id, addr(&v)).await.is_err());
    // The victim's address, but the key of someone else.
    assert!(e.connect(stranger.id, addr(&v)).await.is_err());

    let tls = |alpn: &[&[u8]], auth: bool, forged: bool| {
        let b = rustls::ClientConfig::builder_with_provider(e.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Verifier {
                provider: e.provider.clone(),
                accept: Accept::Only(v.id),
            }));
        // Forged: claims the ID of a contact but signs with the stranger's key.
        let key = if forged {
            Arc::new(CertifiedKey::new(
                vec![CertificateDer::from(e.id.to_spki())],
                stranger.key.key.clone(),
            ))
        } else {
            e.key.clone()
        };
        let mut c = if auth {
            b.with_client_cert_resolver(Arc::new(
                rustls::client::AlwaysResolvesClientRawPublicKeys::new(key),
            ))
        } else {
            b.with_no_client_auth()
        };
        c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(c).unwrap()))
    };
    let attempt = async |cfg| {
        let conn = e
            .endpoint
            .connect_with(cfg, addr(&v), "chatum")
            .unwrap()
            .await?;
        request(&conn, &Frame::Hello).await
    };
    assert!(attempt(tls(&[ALPN], true, false)).await.is_ok(), "control");
    assert!(attempt(tls(&[ALPN], false, false)).await.is_err(), "no key");
    assert!(
        attempt(tls(&[ALPN], true, true)).await.is_err(),
        "forged key"
    );
    assert!(
        attempt(tls(&[b"h3"], true, false)).await.is_err(),
        "wrong protocol"
    );
    assert!(attempt(tls(&[], true, false)).await.is_err(), "no protocol");
    for old in [MAIL_ALPN, OLD_ALPN] {
        let r = attempt(tls(&[old], true, false)).await;
        assert!(r.is_ok(), "previous version");
    }
    assert!(
        attempt(tls(&[b"chatum/2"], true, false)).await.is_err(),
        "old version"
    );
}

#[tokio::test]
async fn removed_contact_is_cut_off() {
    let (v, e) = victim_and_evil();
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    v.store.remove_contact(e.id).unwrap();
    v.deactivate(e.id);
    let msg = Frame::Msg {
        mid: MID.into(),
        ts: 0,
        text: "x".into(),
    };
    assert!(request(&c, &msg).await.is_err());
    assert!(e.connect(v.id, addr(&v)).await.is_err());
    assert!(v.store.history(e.id, 1).unwrap().is_empty());
}

#[tokio::test]
async fn disconnect_reason_cannot_control_the_terminal() {
    let (v, e) = victim_and_evil();
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    until(|| v.online(e.id)).await;
    // Sent from the node side because there nothing else reads the reason first.
    let other = v.peer(e.id).unwrap().live().unwrap();
    other.close(
        VarInt::from_u32(0),
        b"\x1b]0;owned\x07\nconnected to friend",
    );
    let why = c.closed().await.to_string();
    assert!(
        why.contains('\x1b'),
        "the reason does carry raw bytes: {why:?}"
    );
    assert!(!printable(&why).contains(char::is_control));
}

async fn until(f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(10), "timed out");
        sleep(Duration::from_millis(10)).await;
    }
}

/// First packets of `n` connections that will never continue.
async fn half_open(n: usize) -> Vec<Vec<Vec<u8>>> {
    let e = node();
    let mut all = vec![];
    for _ in 0..n {
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = sink.local_addr().unwrap();
        let e = e.clone();
        let t = tokio::spawn(async move { e.connect(PeerId([1; 32]), to).await.map(drop) });
        let mut packets = vec![];
        let mut buf = [0; 2048];
        // The first packet may take a while on a busy computer.
        let mut wait = Duration::from_secs(5);
        while let Ok(Ok(n)) = timeout(wait, sink.recv(&mut buf)).await {
            packets.push(buf[..n].to_vec());
            wait = Duration::from_millis(50);
        }
        t.abort();
        assert!(!packets.is_empty());
        all.push(packets);
    }
    all
}

#[tokio::test]
#[cfg_attr(
    target_os = "freebsd",
    ignore = "needs more loopback addresses than 127.0.0.1"
)]
async fn half_open_handshakes_do_not_lock_out_contacts() {
    let (v, e) = victim_and_evil();
    let flood = half_open(2 * MAX_HANDSHAKES).await;
    let sent = Instant::now();
    for (i, packets) in flood.iter().enumerate() {
        // Half from one address, half from many (possibly forged) addresses.
        let from = if i % 2 == 0 {
            "127.0.0.2:0".into()
        } else {
            format!("127.0.1.{}:0", i + 1)
        };
        let s = UdpSocket::bind(from).unwrap();
        for p in packets {
            s.send_to(p, addr(&v)).unwrap();
        }
        tokio::task::yield_now().await;
    }
    sleep(Duration::from_millis(200)).await;
    e.connect(v.id, addr(&v)).await.unwrap();
    assert!(
        sent.elapsed() < CONNECT_TIMEOUT,
        "the flood must still be active"
    );
}

#[tokio::test]
async fn forged_announcements_do_not_hide_a_contact() {
    let (v, friend) = (node(), node());
    befriend(&v, friend.id);
    befriend(&friend, v.id);
    v.hint(friend.id, addr(&friend));
    until(|| v.online(friend.id)).await;
    let holes: Vec<UdpSocket> = (0..20)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    for h in &holes {
        v.hint(friend.id, h.local_addr().unwrap());
    }
    let peer = v.peer(friend.id).unwrap();
    assert!(lock(&peer.known).hints.len() <= MAX_HINTS);
    let t = Instant::now();
    v.dial(&peer).await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn forged_announcements_do_not_cause_a_dial_storm() {
    let v = node();
    let id = PeerId([9; 32]);
    befriend(&v, id);
    // Refuses at once, so nothing but the limit slows the attempts down.
    let target = node();
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(3) {
        v.hint(id, addr(&target));
        sleep(Duration::from_millis(5)).await;
    }
    let dials = v.endpoint.stats().outgoing_handshakes;
    assert!((1..=4).contains(&dials), "{dials}");
}

fn meta(name: &str, content: &[u8]) -> FileMeta {
    let hash = ring::digest::digest(&ring::digest::SHA256, content);
    FileMeta {
        name: name.into(),
        size: content.len() as u64,
        sha256: crate::identity::hex(hash.as_ref()),
    }
}

/// Asks for file data like a receiver: the status byte and the data.
async fn get(conn: &Connection, mid: &str, offset: u64) -> Option<Vec<u8>> {
    let (mut tx, mut rx) = conn.open_bi().await.unwrap();
    let f = Frame::Get {
        mid: mid.into(),
        offset,
    };
    tx.write_all(&serde_json::to_vec(&f).unwrap())
        .await
        .unwrap();
    tx.finish().unwrap();
    rx.read_to_end(1 << 20).await.ok()
}

const REFUSED: Option<&[u8]> = Some(&[1]);

#[tokio::test]
async fn only_offered_files_can_be_read() {
    let (v, e) = victim_and_evil();
    std::fs::create_dir_all(&v.downloads).unwrap();
    let path = v.downloads.join("secret.txt");
    std::fs::write(&path, "0123456789").unwrap();
    let path = path.to_str().unwrap();
    let friend = PeerId([7; 32]);
    befriend(&v, friend);
    v.store
        .queue_file(friend, path, &meta("secret.txt", b"0123456789"))
        .unwrap();
    let for_friend = v.store.next_outgoing(friend).unwrap().unwrap().mid;
    v.store
        .queue_file(e.id, path, &meta("secret.txt", b"0123456789"))
        .unwrap();
    let mid = v.store.next_outgoing(e.id).unwrap().unwrap().mid;

    let c = e.connect(v.id, addr(&v)).await.unwrap();
    assert_eq!(
        get(&c, &for_friend, 0).await.as_deref(),
        REFUSED,
        "offered to someone else"
    );
    assert_eq!(get(&c, MID, 0).await.as_deref(), REFUSED, "never offered");
    assert_eq!(get(&c, "../../etc/passwd", 0).await.as_deref(), REFUSED);
    assert_eq!(
        get(&c, &mid, 0).await.unwrap(),
        b"\x000123456789",
        "control"
    );
    assert_eq!(get(&c, &mid, 7).await.unwrap(), b"\x00789");
    assert_eq!(get(&c, &mid, 10).await.unwrap(), b"\x00");
    for beyond in [11, i64::MAX as u64, u64::MAX] {
        assert_eq!(get(&c, &mid, beyond).await.as_deref(), REFUSED);
    }
    // The size no longer matches, or something that would block or leak took its place.
    std::fs::write(path, "changed").unwrap();
    assert_eq!(get(&c, &mid, 0).await.as_deref(), REFUSED);
    std::fs::remove_file(path).unwrap();
    std::fs::create_dir(path).unwrap();
    assert_eq!(get(&c, &mid, 0).await.as_deref(), REFUSED);
    std::fs::remove_dir_all(&v.downloads).unwrap();
}

#[tokio::test]
async fn cancelled_or_finished_offers_cannot_be_read() {
    let (v, e) = victim_and_evil();
    std::fs::create_dir_all(&v.downloads).unwrap();
    let path = v.downloads.join("f");
    std::fs::write(&path, "x").unwrap();
    v.store
        .queue_file(e.id, path.to_str().unwrap(), &meta("f", b"x"))
        .unwrap();
    let mid = v.store.next_outgoing(e.id).unwrap().unwrap().mid;
    v.store.cancel(e.id, false).unwrap();
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    assert_eq!(get(&c, &mid, 0).await.as_deref(), REFUSED);

    v.store
        .queue_file(e.id, path.to_str().unwrap(), &meta("f", b"x"))
        .unwrap();
    let mid = v
        .store
        .history(e.id, 1)
        .unwrap()
        .remove(0)
        .file
        .unwrap()
        .mid;
    let done = Frame::FileResult {
        mid: mid.clone(),
        state: file_state::DONE,
    };
    request(&c, &done).await.unwrap();
    assert_eq!(get(&c, &mid, 0).await.as_deref(), REFUSED);
    std::fs::remove_dir_all(&v.downloads).unwrap();
}

/// Offers `offer` to a victim that accepts it, answers every request with `reply`, and returns
/// the resulting state, detail and the names in the download directory. An empty reply is what a
/// sender does that cannot read its file.
async fn hostile_sender(offer: FileMeta, reply: Vec<u8>) -> (u8, String, Vec<String>) {
    let (v, e) = victim_and_evil();
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    let f = Frame::File {
        mid: MID.into(),
        ts: 0,
        file: offer,
    };
    request(&c, &f).await.unwrap();
    let c2 = c.clone();
    tokio::spawn(async move {
        while let Ok((mut tx, mut rx)) = c2.accept_bi().await {
            let data = rx.read_to_end(MAX_MAIL_FRAME).await.unwrap();
            let answer = match serde_json::from_slice(&data) {
                Ok(Frame::Get { .. }) if reply.is_empty() => {
                    let _ = tx.reset(VarInt::from_u32(2));
                    continue;
                }
                Ok(Frame::Get { offset, .. }) => {
                    let rest = reply.get(1 + offset as usize..).unwrap_or_default();
                    [&reply[..1], rest].concat()
                }
                _ => ACK.to_vec(),
            };
            let _ = tx.write_all(&answer).await;
            let _ = tx.finish();
        }
    });
    let m = v.store.history(e.id, 1).unwrap().remove(0);
    assert!(
        !v.downloads.exists(),
        "nothing is written before the user accepts"
    );
    v.store.decide_file(m.seq, true).unwrap();
    v.files_changed(e.id);
    let file = || v.store.history(e.id, 1).unwrap().remove(0).file.unwrap();
    until(|| file().state != file_state::ACCEPTED).await;
    let names = std::fs::read_dir(&v.downloads)
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(!v.downloads.join("../evil").exists());
    std::fs::remove_dir_all(&v.downloads).unwrap();
    (file().state, file().detail, names)
}

#[tokio::test]
async fn hostile_file_content() {
    use file_state::*;
    let ok = || meta("a", b"good");
    let (state, why, names) = hostile_sender(meta("../evil", b"good"), b"\0good".to_vec()).await;
    assert_eq!((state, names), (DONE, vec!["evil".to_string()]), "{why}");
    let (state, why, names) = hostile_sender(ok(), b"\0evil".to_vec()).await;
    assert_eq!((state, names.len()), (FAILED, 0), "{why}");
    let (state, why, _) =
        hostile_sender(ok(), [b"\0good".to_vec(), vec![0; 1 << 20]].concat()).await;
    assert!(state == FAILED && why.contains("more than"), "{why}");
    let (state, why, _) = hostile_sender(ok(), vec![1]).await;
    assert!(
        state == FAILED && why.contains("no longer available"),
        "{why}"
    );
    // Asking again and again would also hold up all other files.
    let (state, why, _) = hostile_sender(ok(), vec![]).await;
    assert!(state == FAILED && why.contains("cannot read"), "{why}");
}

#[tokio::test]
async fn hostile_offers_are_refused() {
    let (v, e) = victim_and_evil();
    let good = meta("a", b"x");
    for bad in [
        FileMeta {
            size: u64::MAX,
            ..good.clone()
        },
        FileMeta {
            sha256: "../../../x".into(),
            ..good.clone()
        },
        FileMeta {
            sha256: "A".repeat(64),
            ..good.clone()
        },
        FileMeta {
            name: "x".repeat(2000),
            ..good.clone()
        },
    ] {
        let c = e.connect(v.id, addr(&v)).await.unwrap();
        assert!(
            request(
                &c,
                &Frame::File {
                    mid: MID.into(),
                    ts: 0,
                    file: bad
                }
            )
            .await
            .is_err()
        );
    }
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    assert!(
        request(
            &c,
            &Frame::FileResult {
                mid: MID.into(),
                state: 1
            }
        )
        .await
        .is_err()
    );
    assert!(v.store.history(e.id, 9).unwrap().is_empty());
}

#[tokio::test]
async fn contact_cannot_start_many_uploads() {
    let (v, e) = victim_and_evil();
    std::fs::create_dir_all(&v.downloads).unwrap();
    let path = v.downloads.join("big");
    std::fs::File::create(&path)
        .unwrap()
        .set_len(64 << 20)
        .unwrap();
    let offer = FileMeta {
        size: 64 << 20,
        ..meta("big", b"")
    };
    v.store
        .queue_file(e.id, path.to_str().unwrap(), &offer)
        .unwrap();
    let mid = v.store.next_outgoing(e.id).unwrap().unwrap().mid;
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    // As during a download.
    c.set_receive_window(VarInt::from_u32((MAX_UPLOADS as u32 + 1) * STREAM_WINDOW));
    let mut open = vec![];
    for _ in 0..MAX_UPLOADS {
        let (mut tx, mut rx) = c.open_bi().await.unwrap();
        let f = Frame::Get {
            mid: mid.clone(),
            offset: 0,
        };
        tx.write_all(&serde_json::to_vec(&f).unwrap())
            .await
            .unwrap();
        tx.finish().unwrap();
        let mut b = [9];
        rx.read_exact(&mut b).await.unwrap();
        assert_eq!(b, [0]);
        open.push((tx, rx));
    }
    assert!(get(&c, &mid, 0).await.is_none(), "one too many");
    // Uploads nobody reads must not block messages.
    let msg = Frame::Msg {
        mid: MID.into(),
        ts: 0,
        text: "x".into(),
    };
    timeout(Duration::from_secs(5), request(&c, &msg))
        .await
        .unwrap()
        .unwrap();
    std::fs::remove_dir_all(&v.downloads).unwrap();
}

fn deposit(to: PeerId, id: u32) -> Frame {
    let (to, id) = (to.to_string(), format!("{id:032x}"));
    Frame::Deposit {
        to,
        id,
        drop: None,
        blob: "00".repeat(300),
    }
}

/// Everything a stranger sees after the handshake is a closed connection, except for guests, who
/// may only leave parcels.
#[tokio::test]
async fn guests_can_only_leave_parcels() {
    let (host, owner) = victim_and_evil();
    let guest = node();
    host.store.host_for(owner.id).unwrap();
    assert!(guest.connect(host.id, addr(&host)).await.is_err());
    let c = owner.connect(host.id, addr(&host)).await.unwrap();
    let guests = Some(vec![guest.id.to_string()]);
    request(&c, &Frame::Setup { guests }).await.unwrap();
    for f in [
        Frame::Msg {
            mid: MID.into(),
            ts: 0,
            text: "x".into(),
        },
        Frame::Read { mids: vec![] },
        Frame::Setup {
            guests: Some(vec![]),
        },
        Frame::Route {
            hosts: vec![],
            epoch: MID.into(),
            secret: MID.repeat(2),
        },
        Frame::Parcel {
            from: owner.id.to_string(),
            blob: String::new(),
        },
        Frame::Get {
            mid: MID.into(),
            offset: 0,
        },
    ] {
        let g = guest.connect(host.id, addr(&host)).await.unwrap();
        assert!(request(&g, &f).await.is_err());
    }
    assert!(host.store.history(guest.id, 10).unwrap().is_empty());
    let g = guest.connect(host.id, addr(&host)).await.unwrap();
    assert_eq!(ask(&g, &deposit(owner.id, 1)).await.unwrap(), ACK);
    assert_eq!(
        ask(&g, &deposit(PeerId([7; 32]), 2)).await.unwrap(),
        super::REFUSED
    );
    // Nobody but the owner says who is a guest, and a removed one is refused at once.
    request(
        &c,
        &Frame::Setup {
            guests: Some(vec![]),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        ask(&g, &deposit(owner.id, 3)).await.unwrap(),
        super::REFUSED
    );
    assert!(guest.connect(host.id, addr(&host)).await.is_err());
}

#[tokio::test]
async fn contact_cannot_make_us_a_host() {
    let (v, e) = victim_and_evil();
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    let guests = Some(vec![PeerId([7; 32]).to_string()]);
    assert_eq!(ask(&c, &Frame::Setup { guests }).await.unwrap(), WAIT);
    assert_eq!(
        ask(&c, &deposit(PeerId([7; 32]), 1)).await.unwrap(),
        super::REFUSED
    );
    assert!(lock(&v.guests).is_empty());
}

/// A refused parcel (here: too many unread messages) must not stop those of others.
#[tokio::test]
async fn refused_parcel_does_not_block_others() {
    let (v, host) = victim_and_evil();
    let (bad, good) = (node(), node());
    for (n, name) in [(&bad, "bad"), (&good, "good")] {
        v.store.put_contact(n.id, name, &[]).unwrap();
        v.activate(n.id);
        n.store.put_contact(v.id, "v", &[]).unwrap();
        let (epoch, secret) = v.store.issue_chain(n.id).unwrap();
        n.store
            .set_route(v.id, &[(host.id, vec![])], &epoch, &secret)
            .unwrap();
        n.store.queue(v.id, name).unwrap();
        n.store.seal_pending(n.id, v.id).unwrap();
    }
    for i in 0.. {
        if v.store
            .receive(bad.id, &format!("{i:032x}"), 0, "x")
            .is_err()
        {
            break;
        }
    }
    host.store.host_for(v.id).unwrap();
    host.store
        .set_guests(v.id, Some(&[bad.id, good.id]))
        .unwrap();
    for n in [&bad, &good] {
        let p = n.store.parcels(v.id, host.id, false).unwrap().remove(0);
        assert!(
            host.store
                .deposit(n.id, v.id, &p.id, None, &p.blob)
                .unwrap()
        );
    }
    let c = host.connect(v.id, addr(&v)).await.unwrap();
    assert!(!host.hand_over(v.id, &c).await.unwrap());
    assert_eq!(v.store.history(good.id, 10).unwrap()[0].text, "good");
    assert_eq!(
        host.store.next_held(v.id, &[]).unwrap().unwrap().from,
        bad.id
    );
    // Once there is space again, it is delivered.
    v.store.mark_read(bad.id, i64::MAX).unwrap();
    host.hand_over(v.id, &c).await.unwrap();
    assert_eq!(v.store.history(bad.id, 1).unwrap()[0].text, "bad");
}

/// The host is not trusted: it cannot change, repeat or make up messages.
#[tokio::test]
async fn hostile_host_cannot_forge_messages() {
    let (v, host) = victim_and_evil();
    let friend = node();
    befriend(&v, friend.id);
    friend.store.put_contact(v.id, "v", &[]).unwrap();
    let (epoch, secret) = v.store.issue_chain(friend.id).unwrap();
    friend
        .store
        .set_route(v.id, &[(host.id, vec![])], &epoch, &secret)
        .unwrap();
    friend.store.queue(v.id, "genuine").unwrap();
    friend.store.seal_pending(friend.id, v.id).unwrap();
    let blob = friend
        .store
        .parcels(v.id, host.id, false)
        .unwrap()
        .remove(0)
        .blob;
    let c = host.connect(v.id, addr(&v)).await.unwrap();
    let give = async |from: PeerId, blob: &[u8]| {
        let f = Frame::Parcel {
            from: from.to_string(),
            blob: hex(blob),
        };
        ask(&c, &f).await.unwrap()
    };
    for i in (0..blob.len()).step_by(7) {
        let mut b = blob.clone();
        b[i] ^= 0x10;
        give(friend.id, &b).await;
    }
    give(host.id, &blob).await;
    assert!(v.store.history(friend.id, 10).unwrap().is_empty());
    for _ in 0..3 {
        give(friend.id, &blob).await;
    }
    let h = v.store.history(friend.id, 10).unwrap();
    assert_eq!((h.len(), h[0].text.as_str()), (1, "genuine"));
    assert!(v.store.history(host.id, 10).unwrap().is_empty());
}

/// A newer connection interrupts sending; the mailbox settings must not get lost.
#[tokio::test]
async fn interrupted_settings_are_sent_again() {
    let (v, h) = victim_and_evil();
    let c = v.connect(h.id, addr(&h)).await;
    assert!(c.is_err(), "h does not know v yet");
    h.store.put_contact(v.id, "v", &[]).unwrap();
    h.activate(v.id);
    let c = v.connect(h.id, addr(&h)).await.unwrap();
    let p = v.peer(h.id).unwrap();
    for flag in [&p.sync, &p.hosting] {
        p.sync.store(false, Relaxed);
        p.hosting.store(false, Relaxed);
        flag.store(true, Relaxed);
        // One step, then the future is dropped as in `flush_loop`.
        let step = tokio::select! {
            biased;
            r = v.flush_one(&p, &c) => Ok(r),
            _ = std::future::ready(()) => Err(()),
        };
        assert!(step.is_err(), "{step:?}");
        assert!(flag.load(Relaxed));
        assert!(v.flush_one(&p, &c).await.unwrap() && !flag.load(Relaxed));
        assert!(!v.flush_one(&p, &c).await.unwrap(), "nothing left to do");
        assert!(!flag.load(Relaxed));
    }
}

/// More refused parcels than one round holds.
#[tokio::test]
async fn one_round_asks_each_refusing_sender_once() {
    let (host, owner) = victim_and_evil();
    host.store.host_for(owner.id).unwrap();
    let bad = PeerId([7; 32]);
    host.store.set_guests(owner.id, Some(&[bad])).unwrap();
    for i in 0..300 {
        host.store
            .deposit(bad, owner.id, &format!("{i:032x}"), None, b"x")
            .unwrap();
    }
    let c = owner.connect(host.id, addr(&host)).await.unwrap();
    // The host brings parcels by itself; the owner refuses them all.
    let mut asked = 0;
    while let Ok(Ok((mut tx, mut rx))) = timeout(Duration::from_secs(1), c.accept_bi()).await {
        let data = rx.read_to_end(MAX_MAIL_FRAME).await.unwrap();
        let parcel = matches!(serde_json::from_slice(&data), Ok(Frame::Parcel { .. }));
        asked += usize::from(parcel);
        let _ = tx
            .write_all(if parcel { super::REFUSED } else { ACK })
            .await;
        let _ = tx.finish();
    }
    assert!((1..10).contains(&asked), "{asked}");
}

/// Guests are strangers: the owner may name any keys.
#[tokio::test]
async fn guests_cannot_use_much_memory_or_all_slots() {
    let (host, owner) = victim_and_evil();
    host.store.host_for(owner.id).unwrap();
    let guests: Vec<_> = (0..12).map(|_| node()).collect();
    let ids: Vec<_> = guests.iter().map(|g| g.id).collect();
    host.store.set_guests(owner.id, Some(&ids)).unwrap();
    host.hosting_changed(owner.id).unwrap();
    let mut conns = vec![];
    for g in guests.iter().chain(&guests) {
        if let Ok(c) = g.connect(host.id, addr(&host)).await {
            conns.push(c);
        }
    }
    assert!(conns.len() <= 16 && lock(&host.guest_conns).values().sum::<usize>() <= 16);
    // Data that nobody reads: the first stream is never finished, the others wait.
    let c = &conns[0];
    let mut sent = 0;
    let mut open = vec![];
    for _ in 0..4 {
        let Ok(Ok((mut tx, rx))) = timeout(Duration::from_millis(300), c.open_bi()).await else {
            break;
        };
        while let Ok(Ok(n)) =
            timeout(Duration::from_millis(300), tx.write(&[b' '; 16 * 1024])).await
        {
            sent += n;
            if sent > 20_000_000 {
                break;
            }
        }
        open.push((tx, rx));
    }
    // What was sent includes the sender's own buffer.
    let buffered = 2 * STREAM_WINDOW as usize + SMALL_WINDOW as usize + MAX_MAIL_FRAME;
    assert!(sent <= buffered, "{sent}");
    // Contacts still get through.
    assert!(owner.connect(host.id, addr(&host)).await.is_ok());
}

#[tokio::test]
async fn contact_cannot_choose_what_we_contact() {
    let (v, e) = victim_and_evil();
    let peer = v.peer(e.id).unwrap();
    let addrs = [
        "evil.example:53",
        "8.8.8.8:53",
        "127.0.0.1:22",
        "10.0.0.1:0",
        "10.0.0.9:47700",
        "[::1]:5",
    ];
    let host = mail::Host {
        id: PeerId([7; 32]).to_string(),
        addrs: addrs.map(String::from).to_vec(),
    };
    v.receive_route(&peer, vec![host], MID, &MID.repeat(2))
        .unwrap();
    assert_eq!(v.store.route(e.id).unwrap()[0].1, ["10.0.0.9:47700"]);
}

#[tokio::test]
async fn forged_announcements_of_hosts_are_cheap() {
    let (v, e) = victim_and_evil();
    let host = PeerId([7; 32]);
    v.store
        .set_route(e.id, &[(host, vec![])], &[1; 16], &[2; 32])
        .unwrap();
    v.hosts_changed().unwrap();
    let at = |i: u8| SocketAddr::from(([10, 0, 0, i], 1));
    for i in 0..100 {
        v.hint(PeerId([100 + i; 32]), at(i));
        v.hint(host, at(i % 3));
    }
    let hints = lock(&v.host_hints);
    assert_eq!((hints.len(), hints[&host].len()), (1, 3));
}

#[tokio::test]
async fn old_version_is_explained() {
    let (v, e) = victim_and_evil();
    let mut tls = rustls::ServerConfig::builder_with_provider(e.provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(e.key.clone()),
        ));
    tls.alpn_protocols = vec![b"chatum/2".to_vec()];
    let crypto = Arc::new(QuicServerConfig::try_from(tls).unwrap());
    let old = Endpoint::server(
        quinn::ServerConfig::with_crypto(crypto),
        (Ipv4Addr::LOCALHOST, 0).into(),
    )
    .unwrap();
    let to = old.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = old.accept().await.unwrap().await;
        sleep(Duration::from_secs(5)).await;
    });
    let why = v.connect(e.id, to).await.unwrap_err().to_string();
    assert!(why.contains("incompatible version"), "{why}");
}

#[tokio::test]
async fn stranger_can_only_ask() {
    let v = node();
    let msg = Frame::Msg {
        mid: MID.into(),
        ts: 0,
        text: "x".into(),
    };
    let long = Frame::Ask {
        name: "x".repeat(MAX_ASK_FRAME),
    };
    for f in [&msg, &Frame::Hello, &long] {
        let s = node();
        let conn = s.handshake(v.id, addr(&v)).await.unwrap();
        assert!(ask(&conn, f).await.is_err());
    }
    assert!(v.store.requests().unwrap().is_empty());
    let s = node();
    let conn = s.handshake(v.id, addr(&v)).await.unwrap();
    let name = format!("\x1b[2J\n\u{202e}{}", "y".repeat(500));
    assert_eq!(ask(&conn, &Frame::Ask { name }).await.unwrap(), WAIT);
    // Only one frame, even after a valid request.
    assert!(ask(&conn, &msg).await.is_err());
    let r = v.store.requests().unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].peer, r[0].name.chars().count()), (s.id, MAX_NAME));
    assert!(!r[0].name.contains(['\x1b', '\n', '\u{202e}']));
    assert!(v.store.history(s.id, 10).unwrap().is_empty());
    assert!(v.peer(s.id).is_none());
}

/// Strangers that connect and say nothing must not keep out contacts or others who ask.
#[tokio::test]
async fn silent_strangers_do_not_block() {
    let (v, e) = victim_and_evil();
    let mut silent = vec![];
    for _ in 0..2 * MAX_STRANGERS {
        let s = node();
        if let Ok(c) = s.handshake(v.id, addr(&v)).await {
            silent.push((s, c));
        }
    }
    sleep(CONNECT_TIMEOUT + Duration::from_secs(1)).await;
    assert!(silent.iter().all(|(_, c)| c.close_reason().is_some()));
    e.connect(v.id, addr(&v)).await.unwrap();
    let s = node();
    let conn = s.handshake(v.id, addr(&v)).await.unwrap();
    let f = Frame::Ask { name: "x".into() };
    assert_eq!(ask(&conn, &f).await.unwrap(), WAIT);
}

/// A host that keeps changing its mind must not make us bother all contacts, and it learns our
/// contacts only after allowing the mailbox.
#[tokio::test]
async fn host_cannot_cause_endless_updates() {
    let (v, host) = victim_and_evil();
    let friend = node();
    befriend(&v, friend.id);
    let (to_host, to_friend) = (
        host.connect(v.id, addr(&v)).await.unwrap(),
        friend.connect(v.id, addr(&v)).await.unwrap(),
    );
    let setups: Arc<Mutex<Vec<usize>>> = Default::default();
    let (s, c) = (setups.clone(), to_host.clone());
    tokio::spawn(async move {
        while let Ok((mut tx, mut rx)) = c.accept_bi().await {
            let data = rx.read_to_end(MAX_MAIL_FRAME).await.unwrap();
            let mut reply = ACK;
            if let Ok(Frame::Setup { guests: Some(g) }) = serde_json::from_slice(&data) {
                let mut s = lock(&s);
                s.push(g.len());
                if s.len() % 4 < 2 {
                    reply = WAIT;
                }
            }
            let _ = tx.write_all(reply).await;
            let _ = tx.finish();
        }
    });
    let routes: Arc<Mutex<u32>> = Default::default();
    let r = routes.clone();
    tokio::spawn(async move {
        while let Ok((mut tx, mut rx)) = to_friend.accept_bi().await {
            let data = rx.read_to_end(MAX_MAIL_FRAME).await.unwrap();
            if let Ok(Frame::Route { .. }) = serde_json::from_slice(&data) {
                *lock(&r) += 1;
            }
            let _ = tx.write_all(ACK).await;
            let _ = tx.finish();
        }
    });
    v.store.use_mailbox(host.id).unwrap();
    v.sync_all();
    until(|| lock(&setups).len() == 1).await;
    request(&to_host, &Frame::HostingChanged).await.unwrap();
    until(|| lock(&setups).len() >= 3).await;
    assert_eq!(lock(&setups)[0], 0, "nothing before it agrees");
    assert!(lock(&setups).contains(&1), "the friend after it agreed");
    for _ in 0..300 {
        request(&to_host, &Frame::HostingChanged).await.unwrap();
        sleep(Duration::from_millis(5)).await;
    }
    let (asked, told) = (lock(&setups).len(), *lock(&routes));
    assert!(asked > 60, "{asked}");
    assert!(told < 40, "{told} updates for a contact");
}

#[tokio::test]
async fn invisible_names_are_replaced() {
    let v = node();
    for name in ["\u{200b}", " \u{2060}\u{200d} ", "\u{3164}\u{2800}"] {
        let s = node();
        let conn = s.handshake(v.id, addr(&v)).await.unwrap();
        let f = Frame::Ask { name: name.into() };
        assert_eq!(ask(&conn, &f).await.unwrap(), WAIT);
        let all = v.store.requests().unwrap();
        let r = all.iter().find(|r| r.peer == s.id).unwrap();
        assert_eq!(r.name, s.id.to_string()[..8], "{name:?}");
    }
}

/// For example when the disk with the database is full and the one with the files is not.
#[tokio::test]
async fn finished_file_is_not_downloaded_again_if_the_result_cannot_be_stored() {
    let (v, e) = victim_and_evil();
    befriend(&e, v.id);
    let source = std::env::temp_dir().join(format!("chatum-source-{}", e.id));
    std::fs::write(&source, "good").unwrap();
    let path = source.to_str().unwrap();
    e.store.queue_file(v.id, path, &meta("a", b"good")).unwrap();
    e.hint(v.id, addr(&v));
    let file = || v.store.history(e.id, 1).unwrap().pop()?.file;
    until(|| file().is_some()).await;
    let seq = v.store.history(e.id, 1).unwrap()[0].seq;
    v.store.decide_file(seq, true).unwrap();
    v.store.run_sql(
        "CREATE TRIGGER broken BEFORE UPDATE ON files WHEN NEW.state=2
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    );
    v.files_changed(e.id);
    until(|| v.downloads.join("a").exists()).await;
    sleep(Duration::from_secs(6)).await;
    v.store.run_sql("DROP TRIGGER broken");
    until(|| file().unwrap().state == file_state::DONE).await;
    assert_eq!(std::fs::read_dir(&v.downloads).unwrap().count(), 1);
    std::fs::remove_dir_all(&v.downloads).unwrap();
    std::fs::remove_file(source).unwrap();
}

/// Two contacts, and a file from the second one that the first one has not accepted yet.
async fn offered(content: &str) -> (Arc<Node>, Arc<Node>, std::path::PathBuf, i64) {
    let (v, e) = victim_and_evil();
    befriend(&e, v.id);
    let source = std::env::temp_dir().join(format!("chatum-source-{}", e.id));
    std::fs::write(&source, content).unwrap();
    let path = source.to_str().unwrap();
    let mid = e
        .store
        .queue_file(v.id, path, &meta("a", content.as_bytes()));
    mid.unwrap();
    e.hint(v.id, addr(&v));
    until(|| !v.store.history(e.id, 1).unwrap().is_empty()).await;
    let seq = v.store.history(e.id, 1).unwrap()[0].seq;
    (v, e, source, seq)
}

/// After a power failure the end of an unfinished download may be damaged.
#[tokio::test]
async fn damaged_unfinished_download_is_repaired() {
    for old in ["bad", "much longer than the file"] {
        let (v, e, source, seq) = offered("good content").await;
        let file = || v.store.history(e.id, 1).unwrap().remove(0).file.unwrap();
        std::fs::create_dir(&v.downloads).unwrap();
        std::fs::write(v.part(e.id, &file().mid), old).unwrap();
        v.store.decide_file(seq, true).unwrap();
        v.files_changed(e.id);
        until(|| file().state != file_state::ACCEPTED).await;
        assert_eq!(file().state, file_state::DONE, "{old}: {}", file().detail);
        let got = std::fs::read_to_string(v.downloads.join("a")).unwrap();
        assert_eq!(got, "good content");
        assert_eq!(std::fs::read_dir(&v.downloads).unwrap().count(), 1);
        std::fs::remove_dir_all(&v.downloads).unwrap();
        std::fs::remove_file(source).unwrap();
    }
}

/// A contact that allows no more streams must not hold a download the user has stopped.
#[tokio::test]
async fn waiting_download_can_be_stopped() {
    let (v, e) = victim_and_evil();
    let c = e.connect(v.id, addr(&v)).await.unwrap();
    let f = Frame::File {
        mid: MID.into(),
        ts: 0,
        file: meta("a", b"good"),
    };
    request(&c, &f).await.unwrap();
    c.set_max_concurrent_bi_streams(VarInt::from_u32(0));
    let gets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (c2, seen) = (c.clone(), gets.clone());
    tokio::spawn(async move {
        while let Ok((mut tx, mut rx)) = c2.accept_bi().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let data = rx.read_to_end(MAX_MAIL_FRAME).await.unwrap_or_default();
                if let Ok(Frame::Get { .. }) = serde_json::from_slice(&data) {
                    seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let _ = tx.write_all(ACK).await;
                let _ = tx.finish();
            });
        }
    });
    let conn = v.peer(e.id).unwrap().live().unwrap();
    let mut held = vec![];
    while let Ok(s) = timeout(Duration::from_millis(300), conn.open_bi()).await {
        held.push(s.unwrap());
    }
    let seq = v.store.history(e.id, 1).unwrap()[0].seq;
    for accept in [true, false] {
        v.store.decide_file(seq, accept).unwrap();
        v.files_changed(e.id);
        sleep(Duration::from_millis(300)).await;
    }
    c.set_max_concurrent_bi_streams(VarInt::from_u32(100));
    sleep(Duration::from_millis(500)).await;
    assert_eq!(gets.load(std::sync::atomic::Ordering::Relaxed), 0);
    let _ = std::fs::remove_dir_all(&v.downloads);
}

/// A message that cannot be stored must not be confirmed, or it would be lost.
#[tokio::test]
async fn message_is_not_lost_when_the_disk_is_full() {
    let (v, e) = victim_and_evil();
    befriend(&e, v.id);
    v.store.run_sql(
        "CREATE TRIGGER broken BEFORE INSERT ON messages
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    );
    e.store.queue(v.id, "important").unwrap();
    e.hint(v.id, addr(&v));
    until(|| e.online(v.id)).await;
    sleep(Duration::from_secs(1)).await;
    assert_eq!(e.store.history(v.id, 1).unwrap()[0].state, 0);
    v.store.run_sql("DROP TRIGGER broken");
    let t = Instant::now();
    while e.store.history(v.id, 1).unwrap()[0].state == 0 {
        assert!(t.elapsed() < Duration::from_secs(60));
        sleep(Duration::from_millis(50)).await;
    }
    let got = v.store.history(e.id, 10).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].text, "important");
}
