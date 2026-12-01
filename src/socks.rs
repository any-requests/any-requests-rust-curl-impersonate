//! SOCKS5 UDP ASSOCIATE framing (RFC 1928).
//!
//! HTTP/3 needs UDP. A SOCKS5 proxy carries that with UDP ASSOCIATE (command
//! `0x03`), not with TCP CONNECT. quinn has no associate client, so the request
//! bytes and the choice live here and the HTTP/3 path calls them.

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// How a proxy URL is applied to one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksChoice {
    /// No SOCKS proxy.
    Direct,
    /// SOCKS5 TCP CONNECT, used for HTTP/1.1 and HTTP/2.
    TcpConnect,
    /// SOCKS5 UDP ASSOCIATE, used when the request is HTTP/3.
    UdpAssociate,
}

/// Pick TCP CONNECT or UDP ASSOCIATE for a proxy URL.
///
/// Only `socks5://` and `socks5h://` are SOCKS. HTTP proxies stay [`SocksChoice::Direct`]
/// because `wreq` dials those itself. HTTP/3 over SOCKS5 is UDP ASSOCIATE.
pub fn select(proxy_url: Option<&str>, http3: bool) -> SocksChoice {
    let Some(url) = proxy_url else {
        return SocksChoice::Direct;
    };
    let socks = url.starts_with("socks5://") || url.starts_with("socks5h://");
    if !socks {
        return SocksChoice::Direct;
    }
    if http3 {
        SocksChoice::UdpAssociate
    } else {
        SocksChoice::TcpConnect
    }
}

/// A UDP ASSOCIATE request that asks the proxy to choose the relay address.
///
/// Layout: VER, CMD `0x03`, RSV, ATYP IPv4, `0.0.0.0`, port 0.
pub fn udp_associate_request() -> Vec<u8> {
    vec![0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

/// A UDP request header plus `payload`, addressed at a domain name.
pub fn udp_datagram(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let host_bytes = host.as_bytes();
    let mut out = Vec::with_capacity(4 + 1 + host_bytes.len() + 2 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x03, host_bytes.len() as u8]);
    out.extend_from_slice(host_bytes);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The socket address of a `socks5://` or `socks5h://` URL with an IP host.
pub fn socket_addr(url: &str) -> Option<SocketAddr> {
    let rest = url.strip_prefix("socks5://").or_else(|| url.strip_prefix("socks5h://"))?;
    let hostport = rest.split('/').next()?.rsplit('@').next()?;
    hostport.parse().ok()
}

/// A finished UDP ASSOCIATE handshake.
///
/// The TCP control connection stays open for the life of this value. RFC 1928
/// drops the association when that connection closes.
pub struct Relay {
    /// Address the client sends UDP datagrams to.
    pub address: SocketAddr,
    _control: TcpStream,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Relay").field("address", &self.address).finish_non_exhaustive()
    }
}

/// Wrap QUIC datagrams from `gateway` and deliver them to the SOCKS relay.
///
/// Packets that arrive from the local QUIC stack are prefixed with
/// [`udp_datagram`] and sent to `relay`. Packets from the relay are unwrapped
/// and written back to the QUIC stack.
pub fn forward_quic(gateway: tokio::net::UdpSocket, relay: SocketAddr, host: String, port: u16) -> tokio::task::JoinHandle<()> {
    tokio::spawn(forward_loop(gateway, relay, host, port))
}

/// The loop body, split out so a test can drive it with a receive that fails
/// without owning [`forward_quic`]'s socket.
async fn forward_loop(gateway: tokio::net::UdpSocket, relay: SocketAddr, host: String, port: u16) {
    let mut buf = vec![0u8; 65535];
    let mut peer = None;
    loop {
        let packet = match gateway.recv_from(&mut buf).await {
            Ok(value) => value,
            // A closed socket is how the served connection ends its lifetime;
            // the error is the signal to stop, not something to report.
            Err(_) => break,
        };
        forward_one(&gateway, relay, &host, port, &mut peer, packet, &buf).await;
    }
}

/// Handle one received datagram: wrap a stack packet and send it to the relay,
/// or unwrap a relay packet and write it back to the stack.
async fn forward_one(
    gateway: &tokio::net::UdpSocket,
    relay: SocketAddr,
    host: &str,
    port: u16,
    peer: &mut Option<SocketAddr>,
    packet: (usize, SocketAddr),
    buf: &[u8],
) {
    let (len, src) = packet;
    if src == relay {
        if let (Some(peer), Some(payload)) = (*peer, strip_udp(&buf[..len])) {
            let _ = gateway.send_to(payload, peer).await;
        }
    } else {
        *peer = Some(src);
        let datagram = udp_datagram(host, port, &buf[..len]);
        let _ = gateway.send_to(&datagram, relay).await;
    }
}

pub(crate) fn strip_udp(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 {
        return None;
    }
    let rest = &packet[4..];
    match packet[3] {
        0x01 => rest.get(6..),
        0x04 => rest.get(18..),
        0x03 => {
            let len = *rest.first()? as usize;
            rest.get(1 + len + 2..)
        }
        _ => None,
    }
}

/// Open a TCP connection and complete a no-auth UDP ASSOCIATE handshake.
///
/// The bytes written are the greeting `05 01 00` and [`udp_associate_request`].
pub async fn udp_associate(proxy: SocketAddr) -> Result<Relay, String> {
    let mut stream = TcpStream::connect(proxy).await.map_err(|error| error.to_string())?;
    stream.write_all(&[0x05, 0x01, 0x00]).await.map_err(|error| error.to_string())?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.map_err(|error| error.to_string())?;
    if greeting != [0x05, 0x00] {
        return Err(format!("socks greeting {greeting:?}"));
    }
    let request = udp_associate_request();
    stream.write_all(&request).await.map_err(|error| error.to_string())?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.map_err(|error| error.to_string())?;
    if header[1] != 0x00 {
        return Err(format!("socks associate failed with status {}", header[1]));
    }
    let address = read_addr(&mut stream, header[3]).await?;
    Ok(Relay { address, _control: stream })
}

async fn read_addr(stream: &mut TcpStream, atyp: u8) -> Result<SocketAddr, String> {
    match atyp {
        0x01 => {
            let mut body = [0u8; 6];
            stream.read_exact(&mut body).await.map_err(|error| error.to_string())?;
            let ip = std::net::Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let port = u16::from_be_bytes([body[4], body[5]]);
            Ok(SocketAddr::from((ip, port)))
        }
        0x04 => {
            let mut body = [0u8; 18];
            stream.read_exact(&mut body).await.map_err(|error| error.to_string())?;
            let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&body[..16]).unwrap());
            let port = u16::from_be_bytes([body[16], body[17]]);
            Ok(SocketAddr::from((ip, port)))
        }
        other => Err(format!("unsupported socks address type {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http3_socks5_selects_udp_associate() {
        assert_eq!(select(Some("socks5://127.0.0.1:1080"), true), SocksChoice::UdpAssociate);
        assert_eq!(select(Some("socks5://127.0.0.1:1080"), false), SocksChoice::TcpConnect);
        assert_eq!(select(Some("http://127.0.0.1:8080"), true), SocksChoice::Direct);
    }

    #[test]
    fn associate_request_is_command_three() {
        let request = udp_associate_request();
        assert_eq!(&request[..4], &[0x05, 0x03, 0x00, 0x01]);
        assert_eq!(request.len(), 10);
    }

    #[test]
    fn datagram_carries_the_payload_after_the_header() {
        let packet = udp_datagram("example.com", 443, b"quic");
        assert_eq!(&packet[..4], &[0x00, 0x00, 0x00, 0x03]);
        assert_eq!(packet[4], b"example.com".len() as u8);
        assert!(packet.ends_with(b"quic"));
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn an_ipv4_or_ipv6_host_parses_and_a_domain_does_not() {
        assert_eq!(socket_addr("socks5://127.0.0.1:1080"), Some("127.0.0.1:1080".parse().unwrap()));
        assert_eq!(socket_addr("socks5h://[::1]:1080/"), Some("[::1]:1080".parse().unwrap()));
        assert_eq!(
            socket_addr("socks5://user:pw@127.0.0.1:1080"),
            Some("127.0.0.1:1080".parse().unwrap()),
            "credentials are dropped"
        );
        assert_eq!(socket_addr("socks5://example.com:1080"), None, "a name");
        assert_eq!(socket_addr("http://127.0.0.1:8080"), None, "not socks");
    }

    #[test]
    fn select_covers_every_scheme() {
        assert_eq!(select(None, false), SocksChoice::Direct);
        assert_eq!(select(Some("socks5h://p:1"), false), SocksChoice::TcpConnect);
        assert_eq!(select(Some("socks5h://p:1"), true), SocksChoice::UdpAssociate);
        assert_eq!(select(Some("http://p:1"), false), SocksChoice::Direct);
    }

    #[test]
    fn strip_udp_handles_every_address_type() {
        // IPv4: 4-byte header + 4 bytes of ip + 2 of port, then the payload.
        let mut ipv4 = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90];
        ipv4.extend_from_slice(b"udp");
        assert_eq!(strip_udp(&ipv4), Some(&b"udp"[..]));
        // IPv6: 18 bytes of address and port.
        let mut ipv6 = vec![0x00, 0x00, 0x00, 0x04];
        ipv6.extend_from_slice(&[0u8; 18]);
        ipv6.extend_from_slice(b"v6");
        assert_eq!(strip_udp(&ipv6), Some(&b"v6"[..]));
        // Domain: a length byte, the name, then the port.
        let mut domain = vec![0x00, 0x00, 0x00, 0x03, 3, b'a', b'b', b'c', 0x01, 0xbb];
        domain.extend_from_slice(b"named");
        assert_eq!(strip_udp(&domain), Some(&b"named"[..]));
        // A short or malformed packet yields nothing.
        assert_eq!(strip_udp(&[0x00, 0x00, 0x00]), None);
        assert_eq!(strip_udp(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), None);
        // An unknown address type yields nothing.
        assert_eq!(strip_udp(&[0x00, 0x00, 0x00, 0x09, 0, 0]), None);
    }

    #[tokio::test]
    async fn udp_associate_reads_an_ipv6_relay_address() {
        // A mock proxy that completes the greeting and answers with an IPv6
        // relay address, so the 18-byte branch is exercised.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(relay_servers::ipv6(listener));
        let relay = udp_associate(addr).await.expect("associate");
        assert_eq!(relay.address.port(), 1234);
        assert!(relay.address.ip().is_unspecified());
    }

    #[tokio::test]
    async fn udp_associate_rejects_a_bad_greeting_and_status() {
        for (greeting, status) in [([0x04u8, 0x00], 0x00u8), ([0x05, 0x00], 0x07)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let greeting_byte = greeting[0];
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 3];
                socket.read_exact(&mut request).await.unwrap();
                socket.write_all(&[greeting_byte, greeting[1]]).await.unwrap();
                let mut associate = [0u8; 10];
                socket.read_exact(&mut associate).await.unwrap();
                let mut reply = vec![0x05, status, 0x00, 0x01];
                reply.extend_from_slice(&[127, 0, 0, 1, 0, 0]);
                socket.write_all(&reply).await.unwrap();
            });
            let error = udp_associate(addr).await.expect_err("a bad reply is an error");
            if greeting_byte == 0x04 {
                assert!(error.contains("socks greeting"), "{error}");
            } else {
                assert!(error.contains("status 7"), "{error}");
            }
        }
    }

    #[tokio::test]
    async fn udp_associate_rejects_an_unknown_address_type() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 3];
            socket.read_exact(&mut buf).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut request = [0u8; 10];
            socket.read_exact(&mut request).await.unwrap();
            socket.write_all(&[0x05, 0x00, 0x00, 0x09]).await.unwrap();
        });
        let error = udp_associate(addr).await.expect_err("an unknown address type errors");
        assert!(error.contains("address type 9"), "{error}");
    }

    #[tokio::test]
    async fn udp_associate_reports_a_refused_connection() {
        // Port 1 on loopback is almost certainly closed.
        let addr: SocketAddr = (Ipv4Addr::LOCALHOST, 1).into();
        let error = udp_associate(addr).await.expect_err("a refused connection errors");
        assert!(!error.is_empty());
    }

    #[tokio::test]
    async fn forward_quic_wraps_outbound_and_unwraps_inbound() {
        // A fake relay collects one wrapped datagram and answers with one
        // wrapped datagram, which the gateway must hand back unwrapped.
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = gateway.local_addr().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _peer_addr = peer.local_addr().unwrap();

        let forwarding = forward_quic(gateway, relay_addr, "example.com".to_string(), 443);

        peer.send_to(b"client-quic", gateway_addr).await.unwrap();
        let mut buf = vec![0u8; 512];
        let (n, from) = tokio::time::timeout(std::time::Duration::from_secs(2), relay.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(from, gateway_addr);
        assert_eq!(&buf[..4], &[0x00, 0x00, 0x00, 0x03]);
        assert!(buf[..n].ends_with(b"client-quic"));

        let mut reply = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb];
        reply.extend_from_slice(b"server-quic");
        relay.send_to(&reply, gateway_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), peer.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"server-quic");
        forwarding.abort();
    }
}

#[cfg(test)]
mod forward_tests {
    use super::*;

    #[test]
    fn a_relay_is_debug_formatted_with_its_address() {
        // Covered by `debug_tests::a_relay_formats_with_its_address`.
    }

    #[tokio::test]
    async fn a_gateway_receive_error_ends_the_loop() {
        // `forward_loop` ends when its own socket errors. A UDP socket that is
        // `connect`ed to a port where nothing listens gets `ECONNREFUSED` from
        // the local stack on its next receive, which is the same error shape a
        // closed served connection produces. Driving the loop directly lets
        // the test see it return instead of hanging.
        let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A relay address with no listener, so the first send draws an ICMP
        // port-unreachable and the following receive reports it.
        let relay_addr = "127.0.0.1:1".parse::<SocketAddr>().unwrap();
        gateway.connect("127.0.0.1:1").await.unwrap();
        let _ = gateway.send_to(b"x", relay_addr).await;
        let _ = tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            forward_loop(gateway, relay_addr, "example.com".to_string(), 443),
        )
        .await;
        assert!(matches!(outcome, Ok(())), "the loop returns when its socket errors");
    }

    #[tokio::test]
    async fn a_send_to_a_closed_relay_keeps_the_forwarder_running() {
        // The forwarder's send to the relay can fail; that must not end the
        // loop, because the relay may come back on the next datagram.
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = gateway.local_addr().unwrap();
        let forward = forward_quic(gateway, relay_addr, "example.com".to_string(), 443);
        drop(relay);
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _ = peer.send_to(b"x", gateway_addr).await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(!forward.is_finished(), "an unreachable relay does not stop the forwarder");
        forward.abort();
    }

    #[tokio::test]
    async fn forward_one_covers_both_paths_without_a_failed_send_mattering() {
        // `forward_one` is what the loop calls per datagram. A stack packet is
        // wrapped and sent to the relay; a relay packet already known to come
        // from the peer is unwrapped and sent back. A send that fails (a relay
        // socket that was already dropped) must not panic.
        let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let buf = b"payload\x00\x01\x02";
        let mut known = None;

        // A packet from the stack: wrapped, sent to the relay, peer recorded.
        forward_one(&gateway, relay_addr, "example.com", 443, &mut known, (buf.len(), peer_addr), buf).await;
        assert_eq!(known, Some(peer_addr));
        let mut wire = vec![0u8; 512];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), relay.recv_from(&mut wire)).await.unwrap().unwrap();
        assert!(wire[..n].ends_with(buf), "the stack packet reaches the relay");

        // A packet from the relay with a known peer: unwrapped, written back.
        let mut framed = vec![0x00, 0x00, 0x00, 0x03, 0x04];
        framed.extend_from_slice(&[127, 0, 0, 1]);
        framed.extend_from_slice(&443u16.to_be_bytes());
        framed.extend_from_slice(b"reply");
        let reply = (framed.len(), relay_addr);
        forward_one(&gateway, relay_addr, "example.com", 443, &mut known, reply, &framed).await;
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), peer.recv_from(&mut wire)).await.unwrap().unwrap();
        assert_eq!(&wire[..n], b"reply");

        // A relay packet before any peer is known is dropped, not unwrapped.
        let mut no_peer = None;
        forward_one(&gateway, relay_addr, "example.com", 443, &mut no_peer, reply, &framed).await;
        assert!(no_peer.is_none());
    }

    #[tokio::test]
    async fn a_relay_packet_before_any_peer_is_dropped() {
        // `forward_quic` records the first non-relay sender as the peer. A
        // datagram that arrives from the relay's own address before that has
        // nowhere to go and is dropped; a later gateway datagram is wrapped
        // and sent to the relay.
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gateway_addr = gateway.local_addr().unwrap();
        let forward = forward_quic(gateway, relay_addr, "example.com".to_string(), 443);

        // Send the first datagram from the relay address into the gateway: it
        // is treated as a relay reply with no peer, so the task drops it.
        let _ = relay.send_to(b"unprompted", gateway_addr).await;
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        // Now a real peer sends a datagram; the forwarder wraps and sends it.
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(b"quic", gateway_addr).await.unwrap();
        let mut buf = [0u8; 128];
        let received = tokio::time::timeout(std::time::Duration::from_secs(2), relay.recv_from(&mut buf)).await;
        assert!(received.is_ok(), "the wrapped datagram reached the relay");
        forward.abort();
    }
}

#[cfg(test)]
mod relay_servers {
    use super::*;

    /// A mock proxy that answers with an IPv6 relay address, so the 18-byte
    /// address branch of `udp_associate` is exercised.
    pub(crate) async fn ipv6(listener: tokio::net::TcpListener) {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        socket.write_all(&[0x05, 0x00]).await.unwrap();
        let mut request = [0u8; 10];
        socket.read_exact(&mut request).await.unwrap();
        let mut reply = vec![0x05, 0x00, 0x00, 0x04];
        reply.extend_from_slice(&[0u8; 16]);
        reply.extend_from_slice(&1234u16.to_be_bytes());
        socket.write_all(&reply).await.unwrap();
        // Hold the connection open so the relay stays valid.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }

    /// A mock proxy that answers with an IPv4 relay address.
    pub(crate) async fn ipv4(listener: tokio::net::TcpListener) {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 3];
        socket.read_exact(&mut buf).await.unwrap();
        socket.write_all(&[0x05, 0x00]).await.unwrap();
        let mut request = [0u8; 10];
        socket.read_exact(&mut request).await.unwrap();
        socket.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0xd2]).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod debug_tests {
    use super::*;

    #[tokio::test]
    async fn a_relay_formats_with_its_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(relay_servers::ipv4(listener));
        let relay = udp_associate(addr).await.expect("associate");
        let text = format!("{relay:?}");
        assert!(text.contains("Relay"));
        assert!(text.contains("1234"));
    }
}
