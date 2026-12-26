//! LAN discovery: a multicast "I am here". Only an address hint, TLS always verifies identity.
use crate::identity::PeerId;
use crate::log;
use crate::net::{Node, allowed};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 71, 7);
const PORT: u16 = 47701;
const MAGIC: &[u8; 8] = b"CHATUM\x00\x01";
const LEN: usize = 8 + 32 + 2;
/// Systems limit how many groups one socket can join, on Linux 20.
const MAX_NETWORKS: usize = 16;

/// Our address in every network. The system alone would use only one of them, with a VPN often the
/// wrong one.
fn networks() -> Vec<Ipv4Addr> {
    // First the one the system prefers: with many networks, as Docker makes, the limit must not
    // leave out the important one. Nothing is sent here.
    let main = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).and_then(|s| {
        s.connect((GROUP, PORT))?;
        s.local_addr()
    });
    let all = if_addrs::get_if_addrs().unwrap_or_default();
    let all = all.into_iter().filter(|i| !i.is_loopback());
    let all = all.map(|i| i.ip());
    let all = main.map(|a| a.ip()).into_iter().chain(all);
    select(all.filter_map(|ip| match ip {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }))
}

fn select(all: impl Iterator<Item = Ipv4Addr>) -> Vec<Ipv4Addr> {
    // Others ignore announcements from other addresses.
    let mut found = vec![];
    for ip in all {
        let good = allowed(ip.into()) && !ip.is_loopback();
        if good && found.len() < MAX_NETWORKS && !found.contains(&ip) {
            found.push(ip);
        }
    }
    if found.is_empty() {
        // Let the system choose.
        found.push(Ipv4Addr::UNSPECIFIED);
    }
    found
}

fn socket() -> std::io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    // There the above is not enough for more daemons on one computer.
    #[cfg(target_os = "freebsd")]
    s.set_reuse_port(true)?;
    s.set_nonblocking(true)?;
    s.set_multicast_ttl_v4(1)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT)).into())?;
    UdpSocket::from_std(s.into())
}

pub async fn run(node: Arc<Node>, port: u16) {
    let mut beacon = Vec::with_capacity(LEN);
    beacon.extend_from_slice(MAGIC);
    beacon.extend_from_slice(&node.id.0);
    beacon.extend_from_slice(&port.to_be_bytes());

    let sock = match socket() {
        Ok(s) => s,
        Err(e) => return log!("LAN discovery is disabled: {e}"),
    };
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut buf = [0u8; LEN + 1];
    loop {
        tokio::select! {
            _ = async { tokio::select! { _ = tick.tick() => {}, _ = node.announce.notified() => {} } } => {
                // Join repeatedly: a network may have been missing at start or changed.
                for ip in networks() {
                    let _ = sock.join_multicast_v4(GROUP, ip);
                    if SockRef::from(&sock).set_multicast_if_v4(&ip).is_ok() {
                        let _ = sock.send_to(&beacon, SocketAddrV4::new(GROUP, PORT)).await;
                    }
                }
            }
            r = sock.recv_from(&mut buf) => match r {
                Ok((n, from)) => if let Some((id, port)) = parse(&buf[..n])
                    && allowed(from.ip()) {
                    node.hint(id, SocketAddr::new(from.ip(), port));
                },
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        }
    }
}

fn parse(b: &[u8]) -> Option<(PeerId, u16)> {
    if b.len() != LEN {
        return None;
    }
    let rest = b.strip_prefix(MAGIC)?;
    let id = PeerId(rest[..32].try_into().ok()?);
    let port = u16::from_be_bytes([rest[32], rest[33]]);
    (port != 0).then_some((id, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announced_networks() {
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let all = [
            "192.168.1.5",
            "8.8.8.8",
            "10.0.0.1",
            "192.168.1.5",
            "100.64.0.1",
        ];
        let found = select(all.map(ip).into_iter());
        assert_eq!(found, ["192.168.1.5", "10.0.0.1", "100.64.0.1"].map(ip));
        assert_eq!(select([].into_iter()), [Ipv4Addr::UNSPECIFIED]);
        let many = (0..100).map(|i| Ipv4Addr::new(10, 0, i, 1));
        let found = select(std::iter::once(ip("192.168.1.5")).chain(many));
        assert_eq!((found.len(), found[0]), (MAX_NETWORKS, ip("192.168.1.5")));
        assert_eq!(
            select([Ipv4Addr::LOCALHOST].into_iter()),
            [Ipv4Addr::UNSPECIFIED]
        );
        assert!(!networks().is_empty());
    }

    #[test]
    fn only_exact_announcements() {
        let good = [&MAGIC[..], &[7; 32], &47700u16.to_be_bytes()].concat();
        assert_eq!(parse(&good), Some((PeerId([7; 32]), 47700)));
        for n in 0..good.len() {
            assert_eq!(parse(&good[..n]), None, "length {n}");
        }
        assert_eq!(parse(&[&good[..], &[0]].concat()), None);
        let mut other = good.clone();
        other[7] = 2;
        assert_eq!(parse(&other), None, "another version");
        let mut no_port = good;
        no_port[40..].fill(0);
        assert_eq!(parse(&no_port), None);
    }
}
