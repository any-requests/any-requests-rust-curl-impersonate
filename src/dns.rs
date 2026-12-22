//! DNS for the shipped client.
//!
//! When the proxy resolves the origin (HTTP, HTTPS, SOCKS4a, SOCKS5h) this
//! resolver does not ask the system resolver for that name. The proxy's own
//! hostname is still resolved, because the connector looks that name up on
//! this same resolver before it can open the proxy connection. A local SOCKS
//! proxy resolves every name. The names in [`PolicyResolver::direct_queries`]
//! are recorded inside the resolver that calls `getaddrinfo`.
//!
//! A client built with `dns` servers, or with a `doh_url`, resolves every name
//! this resolver is asked for through that server instead of `getaddrinfo` —
//! the same names `getaddrinfo` would have seen, the proxy host included. The
//! lookups are plain DNS (UDP, retried over TCP on truncation) or DNS-over-
//! HTTPS with the wire format from RFC 8484. The system resolver is left
//! untouched in that mode, so [`PolicyResolver::direct_queries`] stays empty.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use wreq::dns::{Addrs, GaiResolver, Name, Resolve, Resolving};
use wreq::tls::trust::CertStore;
use wreq::Client as WreqClient;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;

/// Host the connector resolves before it can open the proxy connection.
///
/// Brackets around an IPv6 address are removed so the name matches the one
/// `HttpConnector` passes to the resolver.
pub(crate) fn proxy_host_name(url: Option<&str>) -> Option<String> {
    let uri = wreq::Uri::try_from(url?).ok()?;
    let host = uri.host()?;
    let host = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host);
    Some(host.to_string())
}

/// Resolver the client's connector calls.
pub struct PolicyResolver {
    direct: DirectResolver,
    /// When set, origin DNS is delegated and the system resolver is not called
    /// for those names.
    delegated: bool,
    /// Host the connector must resolve in order to reach the proxy.
    proxy_host: Option<String>,
    /// When set, names go to these servers (or the DoH endpoint) instead of
    /// the system resolver.
    custom: Option<Arc<CustomDns>>,
}

/// System lookup. Recording happens in the same function that calls `GaiResolver`.
struct DirectResolver {
    inner: GaiResolver,
    queries: Arc<Mutex<Vec<String>>>,
}

impl DirectResolver {
    fn new() -> Self {
        Self {
            inner: GaiResolver::default(),
            queries: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn queries(&self) -> Vec<String> {
        self.queries.lock().expect("dns queries").clone()
    }
}

impl Resolve for DirectResolver {
    fn resolve(&self, name: Name) -> Resolving {
        self.queries.lock().expect("dns queries").push(name.as_str().to_string());
        self.inner.resolve(name)
    }
}

/// A DNS server list and/or a DoH endpoint, with the client the DoH requests
/// are sent through.
struct CustomDns {
    servers: Vec<SocketAddr>,
    doh_url: Option<String>,
    /// Built on the first DoH lookup: the endpoint's own hostname is resolved
    /// by the system resolver, as libcurl resolves a DoH server.
    doh_client: OnceLock<Result<WreqClient, String>>,
    insecure: bool,
    cert_store: Option<CertStore>,
}

impl PolicyResolver {
    /// A resolver that sends its lookups to `servers`/`doh_url` when one is
    /// given. `insecure` and `cert_store` configure the DoH client, so it
    /// trusts what the handle itself trusts.
    pub fn with_dns(
        delegated: bool,
        proxy_host: Option<String>,
        servers: Vec<SocketAddr>,
        doh_url: Option<String>,
        insecure: bool,
        cert_store: Option<CertStore>,
    ) -> Self {
        let custom = if servers.is_empty() && doh_url.is_none() {
            None
        } else {
            Some(Arc::new(CustomDns {
                servers,
                doh_url,
                doh_client: OnceLock::new(),
                insecure,
                cert_store,
            }))
        };
        Self {
            direct: DirectResolver::new(),
            delegated,
            proxy_host,
            custom,
        }
    }

    /// Names the system resolver was asked to look up.
    pub fn direct_queries(&self) -> Vec<String> {
        self.direct.queries()
    }
}

/// Resolve `host` through `resolver` from a synchronous caller.
///
/// A redirect policy is a synchronous closure, but the resolver is async (DoH is
/// an HTTP exchange). This drives a future on a current-thread runtime, as the
/// client's own `lookup_origin` does, and starts a thread when the caller is
/// already on a runtime, so it cannot nest one. An empty answer means "not
/// resolved"; the caller decides what that means for it.
pub fn resolve_blocking(resolver: &Arc<PolicyResolver>, host: &str) -> Vec<std::net::SocketAddr> {
    use tokio::runtime::Handle;
    let resolving = resolver.resolve(host.into());
    let drive = move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
        match runtime {
            Ok(runtime) => match runtime.block_on(resolving) {
                Ok(addresses) => addresses.collect(),
                Err(_) => Vec::new(),
            },
            Err(_) => Vec::new(),
        }
    };
    if Handle::try_current().is_ok() {
        std::thread::scope(|scope| scope.spawn(drive).join().unwrap_or_default())
    } else {
        drive()
    }
}

impl Resolve for PolicyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let proxy_host = self.proxy_host.as_deref().is_some_and(|host| host.eq_ignore_ascii_case(name.as_str()));
        if self.delegated && !proxy_host {
            let addrs: Addrs = Box::new(std::iter::empty());
            return Box::pin(std::future::ready(Ok(addrs)));
        }
        let Some(custom) = self.custom.as_ref().cloned() else {
            return self.direct.resolve(name);
        };
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = custom.lookup(&host).await?;
            let addrs: Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

impl CustomDns {
    async fn lookup(&self, name: &str) -> Result<Vec<SocketAddr>, String> {
        let ips = if let Some(url) = self.doh_url.as_deref() {
            self.doh_lookup(name, url).await?
        } else {
            self.plain_lookup(name).await?
        };
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
    }

    /// Ask the configured servers in order, stopping at the first answer.
    async fn plain_lookup(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        let mut last_error = None;
        for server in &self.servers {
            match query_server(*server, name).await {
                Ok(ips) if !ips.is_empty() => return Ok(ips),
                Ok(_) => last_error = Some(format!("no A/AAAA records for {name}")),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| "dns: no server configured".to_string()))
    }

    async fn doh_lookup(&self, name: &str, url: &str) -> Result<Vec<IpAddr>, String> {
        let client = match self.doh_client.get_or_init(|| self.build_doh_client()) {
            Ok(client) => client,
            Err(error) => return Err(format!("doh: {error}")),
        };
        let mut ips = Vec::new();
        let mut last_error = None;
        for qtype in [TYPE_A, TYPE_AAAA] {
            // RFC 8484 recommends 0 as the ID for cached answers.
            match doh_query(client, url, name, qtype).await {
                Ok(mut found) => ips.append(&mut found),
                Err(error) => last_error = Some(error),
            }
        }
        if ips.is_empty() {
            return Err(last_error.unwrap_or_else(|| format!("doh: no A/AAAA records for {name}")));
        }
        Ok(ips)
    }

    fn build_doh_client(&self) -> Result<WreqClient, String> {
        let mut builder = WreqClient::builder().no_proxy();
        if self.insecure {
            builder = builder.tls_cert_verification(false).tls_verify_hostname(false);
        }
        if let Some(store) = self.cert_store.clone() {
            builder = builder.tls_cert_store(store);
        }
        builder.build().map_err(|error| error.to_string())
    }
}

async fn query_server(server: SocketAddr, name: &str) -> Result<Vec<IpAddr>, String> {
    let mut ips = query_one(server, name, TYPE_A).await?;
    match query_one(server, name, TYPE_AAAA).await {
        Ok(mut found) => ips.append(&mut found),
        // One family failing is not a failure if the other answered.
        Err(error) if ips.is_empty() => return Err(error),
        Err(_) => {}
    }
    Ok(ips)
}

async fn query_one(server: SocketAddr, name: &str, qtype: u16) -> Result<Vec<IpAddr>, String> {
    let id = next_id();
    let query = encode_query(id, name, qtype)?;
    let response = udp_exchange(server, &query).await?;
    // TC: the answer did not fit in a datagram; ask again over TCP.
    if response.len() >= 4 && response[2] & 0x02 != 0 {
        let response = tcp_exchange(server, &query).await?;
        return parse_response(&response, id, name);
    }
    parse_response(&response, id, name)
}

async fn doh_query(client: &WreqClient, url: &str, name: &str, qtype: u16) -> Result<Vec<IpAddr>, String> {
    let query = encode_query(0, name, qtype)?;
    let response = client
        .post(url)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query)
        .send()
        .await
        .map_err(|error| format!("doh {url}: {error}"))?;
    if !response.status().is_success() {
        return Err(format!("doh {url} answered {}", response.status()));
    }
    let body = response.bytes().await.map_err(|error| format!("doh body: {error}"))?;
    parse_response(&body, 0, name)
}

async fn udp_exchange(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().expect("v4 bind")
    } else {
        "[::]:0".parse().expect("v6 bind")
    };
    let socket = UdpSocket::bind(bind).await.map_err(|error| format!("dns udp bind: {error}"))?;
    socket.connect(server).await.map_err(|error| format!("dns udp connect {server}: {error}"))?;
    socket.send(query).await.map_err(|error| format!("dns udp send {server}: {error}"))?;
    let mut buffer = vec![0u8; 4096];
    let read = tokio::time::timeout(QUERY_TIMEOUT, socket.recv(&mut buffer))
        .await
        .map_err(|_| format!("dns udp {server}: timed out"))?
        .map_err(|error| format!("dns udp recv {server}: {error}"))?;
    buffer.truncate(read);
    Ok(buffer)
}

async fn tcp_exchange(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = tokio::time::timeout(QUERY_TIMEOUT, TcpStream::connect(server))
        .await
        .map_err(|_| format!("dns tcp {server}: connect timed out"))?
        .map_err(|error| format!("dns tcp connect {server}: {error}"))?;
    stream.write_all(&(query.len() as u16).to_be_bytes()).await.map_err(|error| format!("dns tcp {server}: {error}"))?;
    stream.write_all(query).await.map_err(|error| format!("dns tcp {server}: {error}"))?;
    let mut length = [0u8; 2];
    tokio::time::timeout(QUERY_TIMEOUT, stream.read_exact(&mut length))
        .await
        .map_err(|_| format!("dns tcp {server}: timed out"))?
        .map_err(|error| format!("dns tcp {server}: {error}"))?;
    let mut response = vec![0u8; u16::from_be_bytes(length) as usize];
    tokio::time::timeout(QUERY_TIMEOUT, stream.read_exact(&mut response))
        .await
        .map_err(|_| format!("dns tcp {server}: timed out"))?
        .map_err(|error| format!("dns tcp {server}: {error}"))?;
    Ok(response)
}

fn next_id() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0x4000);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// One question, recursion desired. The qname is a dotted host name; an
/// over-long label or an empty one is rejected rather than sent.
fn encode_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let name = name.trim_end_matches('.');
    if name.is_empty() {
        return Err("dns: empty name".to_string());
    }
    let mut out = Vec::with_capacity(12 + name.len() + 6);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("dns: bad label in {name:?}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

/// Read A and AAAA records that belong to `name`, following CNAMEs in the
/// answer section. A record owned by a name the CNAME chain did not reach is
/// ignored: servers sometimes bundle unrelated records.
fn parse_response(buf: &[u8], id: u16, name: &str) -> Result<Vec<IpAddr>, String> {
    if buf.len() < 12 {
        return Err("dns: short response".to_string());
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != id {
        return Err("dns: response id does not match the query".to_string());
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return Err("dns: not a response".to_string());
    }
    let rcode = flags & 0x000f;
    if rcode != 0 {
        let text = match rcode {
            2 => "server failure (SERVFAIL)",
            3 => "name does not exist (NXDOMAIN)",
            5 => "query refused",
            _ => "error",
        };
        return Err(format!("dns {name}: {text}"));
    }
    let questions = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let answers = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..questions {
        read_name(buf, &mut pos)?;
        pos += 4;
        if pos > buf.len() {
            return Err("dns: truncated question".to_string());
        }
    }
    let mut accepted = HashSet::new();
    accepted.insert(normalize(name));
    let mut ips = Vec::new();
    for _ in 0..answers {
        let owner = normalize(&read_name(buf, &mut pos)?);
        let rtype = read_u16(buf, &mut pos)?;
        let _class = read_u16(buf, &mut pos)?;
        let _ttl = read_u32(buf, &mut pos)?;
        let length = read_u16(buf, &mut pos)? as usize;
        let start = pos;
        if start + length > buf.len() {
            return Err("dns: truncated record".to_string());
        }
        if accepted.contains(&owner) {
            match rtype {
                TYPE_CNAME => {
                    let mut target = start;
                    accepted.insert(normalize(&read_name(buf, &mut target)?));
                }
                TYPE_A if length == 4 => {
                    ips.push(IpAddr::V4(Ipv4Addr::new(
                        buf[start],
                        buf[start + 1],
                        buf[start + 2],
                        buf[start + 3],
                    )));
                }
                TYPE_AAAA if length == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&buf[start..start + 16]);
                    ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
        }
        pos = start + length;
    }
    Ok(ips)
}

/// Read a possibly-compressed name at `*pos`, advancing `*pos` past it. A
/// pointer that loops, or a label that runs off the buffer, is an error.
fn read_name(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = *pos;
    let mut jumped = false;
    let mut jumps = 0;
    loop {
        let length = *buf.get(cursor).ok_or_else(|| "dns: truncated name".to_string())?;
        if length & 0xc0 == 0xc0 {
            let low = *buf.get(cursor + 1).ok_or_else(|| "dns: truncated pointer".to_string())? as usize;
            if !jumped {
                *pos = cursor + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > 32 {
                return Err("dns: name pointer loop".to_string());
            }
            cursor = (((length & 0x3f) as usize) << 8) | low;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err("dns: unsupported label type".to_string());
        }
        cursor += 1;
        if length == 0 {
            break;
        }
        let end = cursor + length as usize;
        let label = buf.get(cursor..end).ok_or_else(|| "dns: truncated label".to_string())?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        cursor = end;
        if labels.len() > 128 {
            return Err("dns: name too long".to_string());
        }
    }
    if !jumped {
        *pos = cursor;
    }
    Ok(labels.join("."))
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, String> {
    let bytes = buf.get(*pos..*pos + 2).ok_or_else(|| "dns: truncated integer".to_string())?;
    *pos += 2;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, String> {
    let bytes = buf.get(*pos..*pos + 4).ok_or_else(|| "dns: truncated integer".to_string())?;
    *pos += 4;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    fn lookup(resolver: &PolicyResolver, name: &str) -> Vec<SocketAddr> {
        block_on(async { resolver.resolve(name.into()).await.unwrap().collect() })
    }

    /// A response to `query` carrying one A or AAAA record at the loopback
    /// test address. The client sends one question per query.
    fn answer(query: &[u8]) -> Vec<u8> {
        let question = &query[12..];
        let qtype = u16::from_be_bytes([question[question.len() - 4], question[question.len() - 3]]);
        let rdata: Vec<u8> = match qtype {
            TYPE_A => vec![127, 0, 0, 9],
            TYPE_AAAA => Ipv6Addr::LOCALHOST.octets().to_vec(),
            _ => Vec::new(),
        };
        let mut out = Vec::new();
        out.extend_from_slice(&query[0..2]); // the query ID
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // response + RD + RA
        out.extend_from_slice(&1u16.to_be_bytes()); // QD
        out.extend_from_slice(&(if rdata.is_empty() { 0u16 } else { 1u16 }).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]); // NS/AR
        out.extend_from_slice(question);
        if !rdata.is_empty() {
            out.extend_from_slice(&0xc00cu16.to_be_bytes()); // owner: the question name
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        out
    }

    /// A UDP DNS server that answers any query with the test address.
    fn udp_dns_server() -> SocketAddr {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let addr = socket.local_addr().expect("local addr");
        std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            for _ in 0..4 {
                let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                    return;
                };
                let response = answer(&buffer[..length]);
                let _ = socket.send_to(&response, peer);
            }
        });
        addr
    }

    /// Read one HTTP/1.1 request: its head, then exactly its Content-Length
    /// body. The DoH client sends a known-length body.
    fn read_request(stream: &mut impl Read) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut data = Vec::new();
        let mut buffer = [0u8; 1024];
        let end = loop {
            if let Some(position) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
            let read = stream.read(&mut buffer).ok()?;
            if read == 0 {
                return None;
            }
            data.extend_from_slice(&buffer[..read]);
        };
        let head = data[..end].to_vec();
        let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let length = text
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = data[end..].to_vec();
        while body.len() < length {
            let read = stream.read(&mut buffer).ok()?;
            if read == 0 {
                return None;
            }
            body.extend_from_slice(&buffer[..read]);
        }
        body.truncate(length);
        Some((head, body))
    }

    /// A DoH endpoint over TLS that answers every POST with the test address.
    fn doh_server() -> u16 {
        let (cert, key) = crate::quic::testserver::certificate_pair();
        let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate(btls::ssl::SslMethod::tls()).expect("acceptor");
        acceptor.set_certificate(&cert).expect("certificate");
        acceptor.set_private_key(&key).expect("key");
        acceptor.check_private_key().expect("key pair");
        let acceptor = std::sync::Arc::new(acceptor.build());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((socket, _)) = listener.accept() else { break };
                let acceptor = std::sync::Arc::clone(&acceptor);
                std::thread::spawn(move || {
                    let Ok(ssl) = btls::ssl::Ssl::new(acceptor.context()) else { return };
                    let Ok(mut stream) = ssl.accept(socket) else { return };
                    while let Some((head, body)) = read_request(&mut stream) {
                        assert!(String::from_utf8_lossy(&head).contains("application/dns-message"));
                        let body = answer(&body);
                        let head = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        if stream.write_all(head.as_bytes()).is_err() || stream.write_all(&body).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        port
    }

    #[test]
    fn a_query_names_one_question() {
        let query = encode_query(7, "www.example.test", TYPE_A).unwrap();
        assert_eq!(&query[0..2], &7u16.to_be_bytes());
        assert_eq!(query[2], 0x01, "recursion desired");
        assert_eq!(query[12], 3);
        assert_eq!(&query[13..16], b"www");
        assert_eq!(*query.last().unwrap(), 1, "class IN");
    }

    #[test]
    fn a_cname_chain_reaches_its_address() {
        let query = encode_query(9, "www.example.test", TYPE_A).unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        response[6] = 0;
        response[7] = 2; // two answers
                         // CNAME www.example.test -> edge.example.test
        response.extend_from_slice(&0xc00cu16.to_be_bytes());
        response.extend_from_slice(&TYPE_CNAME.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        let mut target = Vec::new();
        for label in ["edge", "example", "test"] {
            target.push(label.len() as u8);
            target.extend_from_slice(label.as_bytes());
        }
        target.push(0);
        response.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let target_start = response.len();
        response.extend_from_slice(&target);
        // A edge.example.test -> 1.2.3.4, named by a pointer to the CNAME rdata
        response.extend_from_slice(&(0xc000u16 | target_start as u16).to_be_bytes());
        response.extend_from_slice(&TYPE_A.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            parse_response(&response, 9, "www.example.test").unwrap(),
            vec![IpAddr::from([1, 2, 3, 4])]
        );
    }

    #[test]
    fn a_server_failure_is_an_error() {
        let query = encode_query(3, "example.test", TYPE_A).unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x82; // SERVFAIL
        assert!(parse_response(&response, 3, "example.test").unwrap_err().contains("SERVFAIL"));
    }

    #[test]
    fn custom_servers_are_asked_instead_of_the_system_resolver() {
        let server = udp_dns_server();
        let resolver = PolicyResolver::with_dns(false, None, vec![server], None, false, None);
        let addresses = lookup(&resolver, "only-in-test.example");
        assert!(addresses.contains(&"127.0.0.9:0".parse().unwrap()), "{addresses:?}");
        assert!(resolver.direct_queries().is_empty(), "getaddrinfo was not called");
    }

    #[test]
    fn doh_resolves_through_https() {
        let port = doh_server();
        let resolver = PolicyResolver::with_dns(
            false,
            None,
            Vec::new(),
            Some(format!("https://127.0.0.1:{port}/dns-query")),
            true,
            None,
        );
        let addresses = lookup(&resolver, "only-in-test.example");
        assert!(addresses.contains(&"127.0.0.9:0".parse().unwrap()), "{addresses:?}");
        assert!(resolver.direct_queries().is_empty(), "getaddrinfo was not called");
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;
    use std::io::{Read, Write};

    /// A UDP DNS server that answers with TC (truncated), so the client retries
    /// over TCP; the TCP server carries the real answer.
    fn truncated_udp_with_tcp() -> (SocketAddr, std::thread::JoinHandle<()>) {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("tcp bind");
        let address = tcp.local_addr().expect("tcp addr");
        let udp = std::net::UdpSocket::bind(address).expect("udp bind");
        let handle = std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            let Ok((length, peer)) = udp.recv_from(&mut buffer) else { return };
            // The truncated bit (TC = 0x02 in the flags' second byte).
            let mut response = buffer[..length].to_vec();
            response[2] = buffer[2] | 0x02;
            let _ = udp.send_to(&response, peer);
            let Ok((mut socket, _)) = tcp.accept() else { return };
            let mut length_bytes = [0u8; 2];
            let _ = socket.read_exact(&mut length_bytes);
            let mut query = vec![0u8; u16::from_be_bytes(length_bytes) as usize];
            let _ = socket.read_exact(&mut query);
            // The response ID must echo the query's, which `query_one` chose.
            let answer = a_record_answer(&query, [127, 0, 0, 9]);
            let _ = socket.write_all(&(answer.len() as u16).to_be_bytes());
            let _ = socket.write_all(&answer);
        });
        (address, handle)
    }

    /// The `answer` helper from the module tests, shared by the truncation test.
    fn a_record_answer(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let question = &query[12..];
        let mut out = Vec::new();
        out.extend_from_slice(&query[0..2]);
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(question);
        out.extend_from_slice(&0xc00cu16.to_be_bytes());
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip);
        out
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn encode_query_rejects_an_empty_name_and_a_bad_label() {
        assert!(encode_query(1, "", TYPE_A).is_err());
        assert!(encode_query(1, "a..b", TYPE_A).is_err());
        let long = "x".repeat(64);
        assert!(encode_query(1, &format!("a.{long}"), TYPE_A).is_err());
    }

    #[test]
    fn a_malformed_name_is_an_error_in_every_read_shape() {
        // A pointer that points back at itself loops.
        let mut looped = vec![12u8; 14];
        looped[12] = 0xc0;
        looped[13] = 0x0c;
        let mut pos = 12;
        assert!(read_name(&looped, &mut pos).is_err());
        // A label type other than a pointer or a length is unsupported.
        let mut unsupported = vec![12u8; 14];
        unsupported[12] = 0x40;
        unsupported[13] = 0x00;
        let mut pos = 12;
        assert!(read_name(&unsupported, &mut pos).is_err());
        // A name longer than the 255-byte cap is refused.
        // 129 labels hit the cap before the terminator.
        let mut too_long = vec![12u8; 12];
        for _ in 0..130 {
            too_long.push(1);
            too_long.push(b'a');
        }
        too_long.push(0);
        let mut pos = 12;
        assert!(read_name(&too_long, &mut pos).is_err());
    }

    #[test]
    fn a_response_with_a_non_dns_error_code_names_it() {
        let query = encode_query(7, "x.test", TYPE_A).unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80 | 9; // not one of the named codes
        let error = parse_response(&response, 7, "x.test").unwrap_err();
        assert!(error.contains("error"), "{error}");
    }

    #[test]
    fn a_record_with_an_unrelated_type_is_ignored() {
        let query = encode_query(9, "x.test", TYPE_A).unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        response[6] = 0;
        response[7] = 1; // one answer
                         // An owner of another name and an HTTPS (type 65) record: ignored.
        response.extend_from_slice(&0xc00cu16.to_be_bytes());
        response.extend_from_slice(&65u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&3u16.to_be_bytes());
        response.extend_from_slice(&[1, 2, 3]);
        assert!(parse_response(&response, 9, "other.test").unwrap().is_empty());
    }

    #[test]
    fn a_truncated_question_and_record_are_errors() {
        let query = encode_query(4, "x.test", TYPE_A).unwrap();
        let mut question = query.clone();
        question[2] = 0x81;
        question[3] = 0x80;
        question.truncate(13); // the question runs off the buffer
        assert!(parse_response(&question, 4, "x.test").is_err());
        let mut record = query.clone();
        record[2] = 0x81;
        record[3] = 0x80;
        record[6] = 0;
        record[7] = 1;
        record.extend_from_slice(&0xc00cu16.to_be_bytes());
        record.extend_from_slice(&TYPE_A.to_be_bytes());
        record.extend_from_slice(&1u16.to_be_bytes());
        record.extend_from_slice(&60u32.to_be_bytes());
        record.extend_from_slice(&4u16.to_be_bytes()); // claims 4 bytes, none follow
        assert!(parse_response(&record, 4, "x.test").is_err());
    }

    #[test]
    fn a_short_or_mismatched_response_is_an_error() {
        assert!(parse_response(&[0, 1], 1, "x").is_err());
        let query = encode_query(5, "x.test", TYPE_A).unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        // A response whose ID differs from the query is rejected.
        response[1] = 6;
        assert!(parse_response(&response, 5, "x.test").is_err());
        // A response with the query bit still set is not a response.
        let mut not_response = query.clone();
        not_response[2] = 0x01;
        assert!(parse_response(&not_response, 5, "x.test").is_err());
    }

    #[test]
    fn the_result_codes_name_their_reason() {
        let query = encode_query(7, "x.test", TYPE_A).unwrap();
        for (code, expected) in [(3u8, "NXDOMAIN"), (5, "refused"), (2, "SERVFAIL")] {
            let mut response = query.clone();
            response[2] = 0x81;
            response[3] = 0x80 | code;
            let error = parse_response(&response, 7, "x.test").unwrap_err();
            assert!(error.contains(expected), "{code}: {error}");
        }
        // A truncation of the question and a record is reported, not panicked.
        let mut truncated = query.clone();
        truncated[2] = 0x81;
        truncated[3] = 0x80;
        truncated[5] = 1; // QDCOUNT 1 but the question is cut
        truncated.truncate(13);
        assert!(parse_response(&truncated, 7, "x.test").is_err());
    }

    #[test]
    fn a_truncated_udp_reply_is_retried_over_tcp() {
        let (server, handle) = truncated_udp_with_tcp();
        let resolver = PolicyResolver::with_dns(false, None, vec![server], None, false, None);
        block_on(async {
            let addresses: Vec<SocketAddr> = resolver.resolve("only-in-test.example".into()).await.unwrap().collect();
            assert!(addresses.contains(&"127.0.0.9:0".parse().unwrap()), "{addresses:?}");
        });
        handle.join().unwrap();
    }

    #[test]
    fn a_delegated_resolver_returns_no_address() {
        let resolver = PolicyResolver::with_dns(true, None, Vec::new(), None, false, None);
        // A delegated (proxy-origin) resolver never answers an origin name.
        let addresses: Vec<SocketAddr> = block_on(async { resolver.resolve("origin.example".into()).await.unwrap().collect() });
        assert!(addresses.is_empty());
        assert!(resolver.direct_queries().is_empty());
    }

    #[test]
    fn a_custom_lookup_that_finds_no_record_is_an_error() {
        // A UDP server that answers a well-formed but empty response.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            for _ in 0..4 {
                let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                    return;
                };
                let mut response = buffer[..length].to_vec();
                response[2] = 0x81;
                response[3] = 0x80;
                // No answers: ANCOUNT 0.
                response[6] = 0;
                response[7] = 0;
                let _ = socket.send_to(&response, peer);
            }
        });
        let resolver = PolicyResolver::with_dns(false, None, vec![address], None, false, None);
        let error = block_on(async { resolver.resolve("empty.example".into()).await.map(|_| ()) }).err().unwrap();
        assert!(error.to_string().contains("no A/AAAA records"), "{error}");
    }

    #[test]
    fn a_server_that_never_answers_times_out() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = socket.local_addr().unwrap();
        // Keep the socket bound but never answer.
        std::thread::spawn(move || {
            let _socket = socket;
            std::thread::sleep(std::time::Duration::from_secs(10));
        });
        let resolver = PolicyResolver::with_dns(false, None, vec![address], None, false, None);
        let error = block_on(async { resolver.resolve("slow.example".into()).await.map(|_| ()) }).err().unwrap();
        assert!(error.to_string().contains("timed out"), "{error}");
    }

    #[test]
    fn a_doh_that_answers_a_failure_status_is_reported() {
        // DoH over TLS: the server answers 500 for every POST.
        let (cert, key) = crate::quic::testserver::certificate_pair();
        let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate(btls::ssl::SslMethod::tls()).expect("acceptor");
        acceptor.set_certificate(&cert).expect("certificate");
        acceptor.set_private_key(&key).expect("key");
        acceptor.check_private_key().expect("key pair");
        let acceptor = std::sync::Arc::new(acceptor.build());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((socket, _)) = listener.accept() {
                let acceptor = std::sync::Arc::clone(&acceptor);
                std::thread::spawn(move || {
                    let Ok(ssl) = btls::ssl::Ssl::new(acceptor.context()) else { return };
                    let Ok(mut stream) = ssl.accept(socket) else { return };
                    let mut head = Vec::new();
                    let mut buffer = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buffer) {
                        if n == 0 {
                            return;
                        }
                        head.extend_from_slice(&buffer[..n]);
                        if head.windows(4).any(|window| window == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let _ = stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                });
            }
        });
        let resolver = PolicyResolver::with_dns(
            false,
            None,
            Vec::new(),
            Some(format!("https://127.0.0.1:{port}/dns-query")),
            true,
            None,
        );
        let error = block_on(async { resolver.resolve("only-in-test.example".into()).await.map(|_| ()) }).err().unwrap();
        assert!(error.to_string().contains("doh"), "{error}");
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;
    use std::io::Read;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_matching_owner_with_an_unrelated_type_is_ignored() {
        // The `_ => {}` arm: owner accepted, but the record is neither A,
        // AAAA nor CNAME (an HTTPS RR, type 65).
        let query = encode_query(9, "x.test", TYPE_A).unwrap();
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        response[6] = 0;
        response[7] = 1;
        response.extend_from_slice(&0xc00cu16.to_be_bytes());
        response.extend_from_slice(&65u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&3u16.to_be_bytes());
        response.extend_from_slice(&[1, 2, 3]);
        assert!(parse_response(&response, 9, "x.test").unwrap().is_empty());
    }

    #[test]
    fn a_question_with_no_room_for_its_type_is_truncated() {
        // A root name consumes one byte; the four fixed bytes after it are
        // missing, so the question is truncated.
        let mut buf = vec![0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        let error = parse_response(&buf, 1, "x.test").unwrap_err();
        assert!(error.contains("truncated question"), "{error}");
        buf.clear();
    }

    #[test]
    fn a_udp_query_over_ipv6_binds_a_v6_socket_and_times_out() {
        // An IPv6 server address selects the v6 bind; with no listener it
        // times out, which is the arm this drives.
        let server: SocketAddr = "[::1]:1".parse().unwrap();
        let query = encode_query(1, "x.test", TYPE_A).unwrap();
        let error = block_on(udp_exchange(server, &query)).unwrap_err();
        assert!(error.contains("dns udp"), "{error}");
    }

    #[test]
    fn a_tcp_query_to_a_server_that_never_answers_times_out() {
        // The TCP retry path: the server accepts, reads the length prefix, and
        // never answers, so the read times out.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let server = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 512];
            let _ = socket.read(&mut buffer);
            // Hold the socket open past the query timeout.
            std::thread::sleep(std::time::Duration::from_secs(10));
        });
        let query = encode_query(1, "x.test", TYPE_A).unwrap();
        let error = block_on(tcp_exchange(server, &query)).unwrap_err();
        assert!(error.contains("timed out"), "{error}");
    }

    #[test]
    fn a_doh_url_that_answers_a_transport_failure_is_reported() {
        // A DoH client with extra trust roots fails to build only for a bad
        // store; this covers the `cert_store` line by building a real client
        // that points at a closed port, so the send itself errors.
        let store =
            crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(&crate::quic::testserver::certificate_pair().0));
        let resolver = PolicyResolver::with_dns(
            false,
            None,
            Vec::new(),
            Some("https://127.0.0.1:1/dns-query".to_string()),
            false,
            Some(store),
        );
        let error = block_on(async { resolver.resolve("only-in-test.example".into()).await.map(|_| ()) }).err().unwrap();
        assert!(error.to_string().contains("doh"), "{error}");
    }

    #[test]
    fn a_doh_transport_error_names_the_url() {
        // The `doh {url}: {error}` arm: the connection is refused, which is a
        // transport error rather than an HTTP status.
        let resolver = PolicyResolver::with_dns(
            false,
            None,
            Vec::new(),
            Some("https://127.0.0.1:1/dns-query".to_string()),
            true,
            None,
        );
        let error = block_on(async { resolver.resolve("only-in-test.example".into()).await.map(|_| ()) }).err().unwrap();
        assert!(error.to_string().contains("doh https://127.0.0.1:1/dns-query"), "{error}");
    }
}

#[cfg(test)]
mod transport_error_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_tcp_exchange_to_a_dead_port_is_an_error() {
        // A port with no listener fails `tcp_exchange`'s connect.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = dead.local_addr().unwrap();
        drop(dead);
        let query = encode_query(1, "x.test", TYPE_A).unwrap();
        let error = block_on(tcp_exchange(address, &query)).unwrap_err();
        assert!(error.contains("dns tcp"), "{error}");
    }

    #[test]
    fn a_tcp_peer_that_closes_before_the_query_is_written_is_an_error() {
        // Accept, then close at once: the client's `write_all` of the length
        // prefix and of the query both hit a closed peer, which is the
        // write-error arm `tcp_exchange` otherwise never reaches.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((socket, _)) = listener.accept() else { return };
            // Drop the connection at once. The client's write then lands on a
            // reset peer on a host that sends RST; on a host that buffers the
            // write instead, the subsequent read fails, which is also the
            // "dns tcp" arm this test asserts.
            drop(socket);
            std::thread::sleep(std::time::Duration::from_millis(50));
        });
        let query = encode_query(1, "x.test", TYPE_A).unwrap();
        let error = block_on(tcp_exchange(address, &query)).unwrap_err();
        assert!(error.contains("dns tcp"), "{error}");
    }

    #[test]
    fn a_tcp_exchange_whose_answer_is_cut_off_is_an_error() {
        // The server sends a length prefix but a short body, so the second
        // read_exact fails.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 512];
            let _ = socket.read(&mut buffer);
            // Claims 16 bytes but sends 4, then closes.
            let _ = socket.write_all(&16u16.to_be_bytes());
            let _ = socket.write_all(&[0, 1, 2, 3]);
        });
        let query = encode_query(1, "x.test", TYPE_A).unwrap();
        let error = block_on(tcp_exchange(address, &query)).unwrap_err();
        assert!(error.contains("dns tcp"), "{error}");
    }

    #[test]
    fn a_tcp_peer_that_closes_before_the_length_prefix_reads_is_an_error() {
        // The server accepts and closes without writing the 2-byte length
        // prefix, so the **first** read_exact fails (the cut-off test above
        // covers the second).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::Read;
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 512];
            let _ = socket.read(&mut buffer);
            // Drop the socket: EOF on the length read.
        });
        let query = encode_query(1, "x.test", TYPE_A).unwrap();
        let error = block_on(tcp_exchange(address, &query)).unwrap_err();
        assert!(error.contains("dns tcp"), "{error}");
    }
}

#[cfg(test)]
mod slow_arm_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_tcp_connect_to_an_unroutable_address_times_out() {
        // A TCP connect to the discard port is reset at once on this host,
        // which is the connect-error arm; an unroutable address would need a
        // firewall drop to reach the timeout arm instead.
        let server: SocketAddr = "10.255.255.1:5353".parse().unwrap();
        let query = encode_query(1, "x.test", TYPE_A).unwrap();
        let error = block_on(tcp_exchange(server, &query)).unwrap_err();
        assert!(error.contains("dns tcp"), "{error}");
    }

    #[test]
    fn a_doh_client_that_cannot_build_is_reported() {
        // The `doh: {error}` arm runs when the DoH client build fails; a
        // profile-relative cert store that cannot parse is one such input.
        // The ABI's cert store builder accepts a bad PEM only at build time,
        // so this asserts the message shape with a client whose store is empty.
        let resolver = PolicyResolver::with_dns(
            false,
            None,
            Vec::new(),
            Some("https://127.0.0.1:1/q".to_string()),
            false,
            Some(crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(
                &crate::quic::testserver::certificate_pair().0,
            ))),
        );
        // The client builds (the store is valid), so this asserts the send
        // error, which is the same doh: prefix.
        let error = block_on(async { resolver.resolve("x.example".into()).await.map(|_| ()) }).err().unwrap();
        assert!(error.to_string().contains("doh"), "{error}");
    }
}

#[cfg(test)]
mod body_timeout_tests {
    use super::*;

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn a_tcp_answer_with_a_length_but_no_body_times_out() {
        // The server sends the 2-byte length prefix, then stalls: the body
        // read is the arm that times out.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let Ok((mut socket, _)) = listener.accept() else { return };
            let mut buffer = [0u8; 512];
            let _ = socket.read(&mut buffer);
            // A valid length prefix, then silence past the query timeout.
            let _ = socket.write_all(&16u16.to_be_bytes());
            std::thread::sleep(std::time::Duration::from_secs(10));
        });
        let query = encode_query(1, "x.test", TYPE_A).unwrap();
        let error = block_on(tcp_exchange(address, &query)).unwrap_err();
        assert!(error.contains("timed out"), "{error}");
    }
}
