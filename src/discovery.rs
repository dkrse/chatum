//! LAN discovery: a multicast "I am here". Only an address hint, TLS always verifies identity.
use crate::identity::PeerId;
use crate::log;
use crate::net::{Node, allowed};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 71, 7);
const PORT: u16 = 47701;
const MAGIC: &[u8; 8] = b"CHATUM\x00\x01";
const LEN: usize = 8 + 32 + 2;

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
                // Join repeatedly: the network may have been missing at start or changed.
                let _ = sock.join_multicast_v4(GROUP, Ipv4Addr::UNSPECIFIED);
                let _ = sock.send_to(&beacon, SocketAddrV4::new(GROUP, PORT)).await;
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
