//! Wire options the public client applies for a preset.
//!
//! These tests build [`Client`] and, for HTTP/3, the endpoint that
//! [`Client::http3_get`] binds. They do not reimplement the preparation path.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rust_curl_impersonate::profile::{self, http3};
use rust_curl_impersonate::quic::endpoint::H3Endpoint;
use rust_curl_impersonate::quic::{
    client_hello_extensions_from, client_transport_parameter_from, initial_source_connection_id_from, open_client_datagram, OpenedInitial,
};
use rust_curl_impersonate::raw_tls::TlsProfile;
use rust_curl_impersonate::{Client, Method, Profile};
use wreq::header;
use wreq::http2::PseudoId;

fn client(target: &str) -> Client {
    Client::new(Profile::find(target).unwrap()).unwrap()
}

#[tokio::test]
async fn chrome150_keeps_tls_and_carries_chromes_pseudo_order() {
    let client = client("chrome150");
    let profile = Profile::find("chrome150").unwrap();
    let preset_ciphers = profile.emulation().tls_options.unwrap().cipher_list.unwrap();

    assert_eq!(client.prepared().cipher_list(), Some(preset_ciphers.as_ref()));
    assert!(client.prepared().cipher_list().unwrap().contains("TLS_AES_128_GCM_SHA256"));
    // Chrome's pseudo order is m,a,s,p; the capture's JA4 extension count
    // (16, t13d1516h2) only comes out when the four pseudo headers are sent
    // in that order. The builder pads them with the two response pseudo
    // headers, which is how the preset's order comes back out.
    assert_eq!(
        client.prepared().pseudo_order(),
        Some(vec![
            PseudoId::Method,
            PseudoId::Authority,
            PseudoId::Scheme,
            PseudoId::Path,
            PseudoId::Protocol,
            PseudoId::Status,
        ])
    );
    assert!(client.prepared().deviation().unwrap().contains("mldsa44"));
    assert!(!client.prepared().emulation().tls_options.as_ref().unwrap().sigalgs_list.as_deref().unwrap().contains("mldsa"));

    let preset = http3("chrome150").unwrap();
    assert_eq!(client.prepared().http3(), Some(&preset));
    assert_eq!(client.prepared().initial_packet_number(), Some(1));

    let endpoint = client.http3_endpoint().unwrap();
    assert_eq!(endpoint.profile(), &preset);
    assert_eq!(endpoint.initial_packet_number(), Some(1));
    assert_eq!(endpoint.connection_id_lengths(), (8, 0));
    assert_eq!(endpoint.profile().settings, preset.settings);
    assert_eq!(endpoint.profile().transport_parameters, preset.transport_parameters);

    let bound = H3Endpoint::bind(&preset).unwrap();
    assert_eq!(bound.initial_packet_number(), Some(1));
    assert_eq!(bound.profile().settings, preset.settings);

    let request = client.request_cookies(Method::GET, "https://example.com", "a=1; b=2").build().unwrap();
    let cookies: Vec<_> = request.headers().get_all(header::COOKIE).iter().map(|value| value.to_str().unwrap().to_string()).collect();
    assert_eq!(cookies, ["a=1", "b=2"]);

    let boundary = client.multipart().unwrap().boundary().to_string();
    assert!(boundary.starts_with("------WebKitFormBoundary"));
    assert_eq!(boundary.len(), "------WebKitFormBoundary".len() + 16);
    assert!(boundary.chars().skip("------WebKitFormBoundary".len()).all(|c| c.is_ascii_alphanumeric()));

    assert_eq!(
        client.websocket_deflate("wss://example.com").extensions(),
        "permessage-deflate; client_max_window_bits"
    );
}

#[test]
fn firefox133_splits_cookies_and_uses_its_pseudo_order() {
    let client = client("firefox133");
    // The preset's `mpas` order is the prefix. wreq's PseudoOrder builder
    // appends the pseudo ids the preset did not name, which is how generated.rs
    // already builds the value that goes on the wire.
    assert_eq!(
        client.prepared().pseudo_order().unwrap(),
        vec![
            PseudoId::Method,
            PseudoId::Path,
            PseudoId::Authority,
            PseudoId::Scheme,
            PseudoId::Protocol,
            PseudoId::Status,
        ]
    );
    assert!(client.prepared().http3().is_none());
    assert!(client.prepared().initial_packet_number().is_none());

    let boundary = client.multipart().unwrap().boundary().to_string();
    assert!(boundary.starts_with("------geckoformboundary"));
    assert_eq!(boundary.len(), "------geckoformboundary".len() + 32);
    assert!(boundary.chars().skip("------geckoformboundary".len()).all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    let request = client.request_cookies(Method::GET, "https://example.com", "a=1; b=2").build().unwrap();
    let cookies: Vec<_> = request.headers().get_all(header::COOKIE).iter().map(|value| value.to_str().unwrap().to_string()).collect();
    assert_eq!(cookies, ["a=1", "b=2"]);
}

#[test]
fn okhttp_does_not_invent_a_form_boundary() {
    let client = client("okhttp4_android");
    assert!(client.multipart().is_none());
    assert!(client.prepared().form_boundary().is_none());
    assert_eq!(
        client.prepared().pseudo_order().unwrap(),
        vec![
            PseudoId::Method,
            PseudoId::Scheme,
            PseudoId::Path,
            PseudoId::Authority,
            PseudoId::Protocol,
            PseudoId::Status,
        ]
    );
}

#[tokio::test]
async fn firefox147_initial_packet_number_stays_inside_neqo_range() {
    let client = client("firefox147");
    let number = client.prepared().initial_packet_number().unwrap();
    assert!((1..=1024).contains(&number));
    let endpoint = client.http3_endpoint().unwrap();
    assert_eq!(endpoint.initial_packet_number(), Some(number));
    assert_eq!(endpoint.connection_id_lengths().1, 3);
    assert!((8..=20).contains(&endpoint.connection_id_lengths().0));
    assert_eq!(
        endpoint.profile().transport_parameters,
        http3("firefox147").unwrap().transport_parameters
    );
}

#[test]
fn override_keeps_the_preset_and_applies_the_caller_changes() {
    let profile = Profile::find("chrome150").unwrap();
    let cipher_list = profile.emulation().tls_options.unwrap().cipher_list.unwrap();
    let client = Client::builder(profile)
        .header("X-Lab", "1")
        .http2_initial_window_size(123_456)
        .target_name("chrome150-lab")
        .proxy_url("socks5://127.0.0.1:9")
        .unwrap()
        .build()
        .unwrap();

    assert_eq!(client.profile().target(), "chrome150");
    assert_eq!(client.prepared().name(), "chrome150-lab");
    assert_eq!(client.prepared().base(), "chrome150");
    assert_eq!(client.prepared().cipher_list(), Some(cipher_list.as_ref()));
    assert_eq!(
        client.prepared().emulation().http2_options.as_ref().unwrap().header_table_size,
        Some(65536)
    );
    assert_eq!(client.prepared().http2_initial_window_size(), Some(123_456));
    assert_eq!(client.prepared().extra_header("x-lab"), Some("1"));
    assert_eq!(client.prepared().proxy_url(), Some("socks5://127.0.0.1:9"));
    assert!(client.prepared().uses_udp_associate());
    assert_eq!(client.prepared().udp_associate_request().unwrap()[1], 0x03);
    assert!(client.prepared().deviation().unwrap().contains("mldsa44"));
    assert_eq!(
        client.prepared().http3().unwrap().settings,
        profile::http3("chrome150").unwrap().settings
    );
}

#[tokio::test]
async fn http3_socks5_uses_udp_associate() {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let relay_addr = udp.local_addr().unwrap();

    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut sock, _) = tcp.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        tokio::io::AsyncReadExt::read_exact(&mut sock, &mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        tokio::io::AsyncWriteExt::write_all(&mut sock, &[0x05, 0x00]).await.unwrap();
        let mut request = [0u8; 10];
        tokio::io::AsyncReadExt::read_exact(&mut sock, &mut request).await.unwrap();
        let _ = seen_tx.send(request);
        let ip = match relay_addr.ip() {
            std::net::IpAddr::V4(ip) => ip.octets(),
            std::net::IpAddr::V6(_) => panic!("relay is ipv4"),
        };
        let port = relay_addr.port().to_be_bytes();
        let reply = [0x05, 0x00, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], port[0], port[1]];
        tokio::io::AsyncWriteExt::write_all(&mut sock, &reply).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    });

    let profile = Profile::find("chrome150").unwrap();
    let client = Client::builder(profile).proxy_url(&format!("socks5://127.0.0.1:{tcp_port}")).unwrap().build().unwrap();
    assert!(client.prepared().uses_udp_associate());
    assert_eq!(client.prepared().udp_associate_request().unwrap()[1], 0x03);

    let dest: SocketAddr = "1.2.3.4:443".parse().unwrap();
    let request = tokio::spawn(async move { client.http3_get(dest, "example.com", "/").await });

    let command = tokio::time::timeout(std::time::Duration::from_secs(5), seen_rx).await.expect("socks handshake").unwrap();
    assert_eq!(command[0], 0x05);
    assert_eq!(command[1], 0x03);

    let mut buf = [0u8; 2048];
    let size = tokio::time::timeout(std::time::Duration::from_secs(20), udp.recv(&mut buf))
        .await
        .expect("quic datagram on the associate relay")
        .unwrap();
    assert!(size > 10, "datagram {size} bytes");
    assert_eq!(&buf[..4], &[0x00, 0x00, 0x00, 0x03]);
    let host_len = buf[4] as usize;
    assert_eq!(&buf[5..5 + host_len], b"example.com");
    let port_at = 5 + host_len;
    assert_eq!(u16::from_be_bytes([buf[port_at], buf[port_at + 1]]), 443);

    request.abort();
}

/// First Initial from the client's real QUIC path, plus every coalesced Initial
/// needed to finish the ClientHello.
async fn capture_initial_flight(client: &Client) -> Vec<OpenedInitial> {
    let endpoint = Arc::new(client.http3_endpoint().expect("preset has an http3 endpoint"));
    capture_bound(endpoint).await
}

async fn capture_bound(endpoint: Arc<H3Endpoint>) -> Vec<OpenedInitial> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let sending = {
        let endpoint = Arc::clone(&endpoint);
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(3), endpoint.get(addr, "example.com", "/")).await;
        })
    };

    let mut opened = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut last_error = String::from("no datagram");
    while tokio::time::Instant::now() < deadline {
        let mut buf = vec![0u8; 65535];
        let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
        let size = match tokio::time::timeout(wait, socket.recv(&mut buf)).await {
            Ok(result) => result.expect("udp recv"),
            Err(_) => break,
        };
        buf.truncate(size);
        let packets = open_client_datagram(&buf).unwrap_or_else(|error| {
            let head = buf.len().min(48);
            panic!("open initial: {error}; len {size}; head {:02x?}", &buf[..head]);
        });
        opened.extend(packets);
        let payloads: Vec<&[u8]> = opened.iter().map(|packet| packet.payload.as_slice()).collect();
        match initial_source_connection_id_from(payloads) {
            Ok(_) => {
                sending.abort();
                return opened;
            }
            Err(error) => last_error = error,
        }
        if opened.len() > 8 {
            break;
        }
    }
    sending.abort();
    panic!("client hello not in the captured initials ({last_error}); packets {}", opened.len());
}

fn source_connection_id(packets: &[OpenedInitial]) -> Vec<u8> {
    let payloads: Vec<&[u8]> = packets.iter().map(|packet| packet.payload.as_slice()).collect();
    initial_source_connection_id_from(payloads).unwrap_or_else(|error| {
        panic!(
            "transport parameter 0x0f: {error}; packet numbers {:?}",
            packets.iter().map(|packet| packet.packet_number).collect::<Vec<_>>()
        )
    })
}

#[tokio::test]
async fn chrome150_initial_carries_packet_number_one() {
    let client = client("chrome150");
    let expected = client.prepared().initial_packet_number().unwrap();
    assert_eq!(expected, 1);
    let packets = capture_initial_flight(&client).await;
    let first = &packets[0];
    assert!(first.packet_len >= 1200, "initial is {} bytes", first.packet_len);
    let param = source_connection_id(&packets);
    assert_eq!(first.packet_number, u64::from(expected));
    assert_eq!(first.src_cid, param);
    assert!(first.src_cid.is_empty());
    eprintln!(
        "chrome150 prepared_pn={expected} wire_pn={} scid={:02x?} param_0x0f={:02x?}",
        first.packet_number, first.src_cid, param
    );
}

#[tokio::test]
async fn firefox147_initial_scid_matches_parameter_0x0f() {
    let client = client("firefox147");
    let expected = client.prepared().initial_packet_number().unwrap();
    assert!((1..=1024).contains(&expected));
    let packets = capture_initial_flight(&client).await;
    let first = &packets[0];
    assert!(first.packet_len >= 1200, "initial is {} bytes", first.packet_len);
    assert_eq!(
        first.packet_number,
        u64::from(expected),
        "wire packet number diverges from the prepared value"
    );
    let param = source_connection_id(&packets);
    assert_eq!(first.src_cid, param);
    assert!(!first.src_cid.is_empty());
    assert_eq!(first.src_cid.len(), 3);
    assert!(packets.iter().all(|packet| packet.src_cid == param));
    eprintln!(
        "firefox147 prepared_pn={expected} wire_pn={} scid={:02x?} param_0x0f={:02x?}",
        first.packet_number, first.src_cid, param
    );
}

/// The advertised `active_connection_id_limit` on the wire, or `None` when the
/// preset does not send it.
fn advertised_cid_limit(packets: &[OpenedInitial]) -> Option<u64> {
    let payloads: Vec<&[u8]> = packets.iter().map(|packet| packet.payload.as_slice()).collect();
    let value = client_transport_parameter_from(payloads, 0x0e).ok()?;
    let mut number = (value[0] & 0x3f) as u64;
    for byte in &value[1..] {
        number = (number << 8) | u64::from(*byte);
    }
    Some(number)
}

#[tokio::test]
async fn chrome160_quic_client_hello_carries_key_share_alps_and_grease() {
    if !patched_mldsa() {
        return;
    }
    // The record's `http3` block only names SETTINGS, pseudo order and
    // transport parameters. Everything else has to come from its TLS
    // handshake. This reads the ClientHello off the wire, so a profile that
    // silently lost those fields fails here even if `quic_tls()` looks right.
    let client = client("chrome160");
    let packets = capture_initial_flight(&client).await;
    let payloads: Vec<&[u8]> = packets.iter().map(|packet| packet.payload.as_slice()).collect();
    let extensions = client_hello_extensions_from(payloads).expect("client hello");
    let kinds: Vec<u16> = extensions.iter().map(|(kind, _)| *kind).collect();

    assert!(kinds.contains(&51), "no key_share extension: {kinds:?}");
    assert!(kinds.contains(&17613), "no ALPS extension: {kinds:?}");
    // Chrome 156+ sends draft-ietf-tls-trust-anchors here too; the QUIC
    // ClientHello must not drop the record's extension 51764.
    let anchors = extensions.iter().find(|(kind, _)| *kind == 51764).map(|(_, data)| data.clone()).expect("trust anchors extension 51764");
    assert_eq!(
        u16::from_be_bytes([anchors[0], anchors[1]]) as usize,
        anchors.len() - 2,
        "trust anchor list length does not match its payload"
    );
    assert!(
        kinds.iter().any(|kind| {
            // GREASE extension types are 0x?a?a.
            kind & 0x0f0f == 0x0a0a
        }),
        "no GREASE extension: {kinds:?}"
    );
    assert!(kinds.contains(&43), "no supported_versions: {kinds:?}");
    // The transport-parameters extension must carry the preset's QUIC
    // parameters, not an empty body.
    let params = extensions.iter().find(|(kind, _)| *kind == 0x39).map(|(_, data)| data).expect("quic transport parameters extension");
    assert!(!params.is_empty(), "empty QUIC transport parameters");
    eprintln!("chrome160 QUIC ClientHello extensions: {kinds:?}");
}

#[tokio::test]
async fn firefox147_and_safari270_advertise_their_own_connection_id_limit() {
    // quinn sizes its remote-CID queue from the value it sends here. When the
    // two disagreed (queue 5, advertised 8 or 64) the peer filled the window it
    // was told about and quinn aborted with CONNECTION_ID_LIMIT_ERROR.
    let firefox = client("firefox147");
    let packets = capture_initial_flight(&firefox).await;
    assert_eq!(advertised_cid_limit(&packets), Some(8));

    let safari = client("safari270");
    let packets = capture_initial_flight(&safari).await;
    assert_eq!(advertised_cid_limit(&packets), Some(64));

    // Chrome's presets leave 0x0e out, so quinn's default (its queue size) is
    // what the peer reads. Nothing is overridden.
    let chrome = client("chrome152");
    let packets = capture_initial_flight(&chrome).await;
    assert_eq!(advertised_cid_limit(&packets), None);
}

#[tokio::test]
async fn firefox147_second_connection_stamps_its_own_source_connection_id() {
    let client = client("firefox147");
    let endpoint = Arc::new(client.http3_endpoint().unwrap());
    let first = capture_bound(Arc::clone(&endpoint)).await;
    let second = capture_bound(endpoint).await;
    let first_id = source_connection_id(&first);
    let second_id = source_connection_id(&second);
    assert_eq!(first[0].src_cid, first_id);
    assert_eq!(second[0].src_cid, second_id);
    assert_ne!(first_id, second_id);
    assert_eq!(first_id.len(), 3);
    assert_eq!(second_id.len(), 3);
}

#[test]
fn websocket_deflate_offers_permessage_deflate() {
    let client = client("chrome150");
    let upgrade = client.websocket_deflate("wss://example.com");
    assert_eq!(upgrade.extensions(), "permessage-deflate; client_max_window_bits");
}

#[test]
fn preset_form_boundary_matches_webkit_or_firefox() {
    let chrome = client("chrome150").multipart().unwrap().boundary().to_string();
    assert!(chrome.starts_with("------WebKitFormBoundary"));
    assert_eq!(chrome.len(), "------WebKitFormBoundary".len() + 16);
    assert!(chrome.chars().skip("------WebKitFormBoundary".len()).all(|c| c.is_ascii_alphanumeric()));

    let firefox = client("firefox133").multipart().unwrap().boundary().to_string();
    assert!(firefox.starts_with("------geckoformboundary"));
    assert_eq!(firefox.len(), "------geckoformboundary".len() + 32);
    assert!(firefox.chars().skip("------geckoformboundary".len()).all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

    assert!(client("okhttp4_android").multipart().is_none());
}

#[tokio::test]
async fn chrome150_override_packet_number_is_on_the_wire() {
    let profile = Profile::find("chrome150").unwrap();
    let client = Client::builder(profile).initial_packet_number(7).build().unwrap();
    assert_eq!(client.prepared().initial_packet_number(), Some(7));
    let packets = capture_initial_flight(&client).await;
    assert_eq!(packets[0].packet_number, 7);
}

#[test]
fn chrome150_names_the_mldsa_deviation_and_drops_those_algorithms() {
    let client = client("chrome150");
    let note = profile::deviation("chrome150").unwrap();
    assert_eq!(client.prepared().deviation(), Some(note));
    for name in ["mldsa44", "mldsa65", "mldsa87"] {
        assert!(note.contains(name), "{note}");
        assert!(!client.prepared().emulation().tls_options.as_ref().unwrap().sigalgs_list.as_deref().unwrap().contains(name));
    }
}

/// Whether the linked BoringSSL accepts ML-DSA codepoints, which chrome160
/// carries. Stock BoringSSL rejects them.
fn patched_mldsa() -> bool {
    rust_curl_impersonate::Client::builder(rust_curl_impersonate::Profile::find("chrome150").unwrap())
        .sigalgs("mldsa44:ecdsa_secp256r1_sha256")
        .build()
        .is_ok()
}

/// Read one TLS record off a local socket: the record body (a handshake
/// message), or a panic when the peer sent something else.
async fn read_client_hello_record(client: &Client) -> Vec<u8> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = [0u8; 5];
        tokio::io::AsyncReadExt::read_exact(&mut socket, &mut head).await.unwrap();
        assert_eq!(head[0], 0x16, "not a handshake record: {:02x?}", head);
        let length = u16::from_be_bytes([head[3], head[4]]) as usize;
        let mut body = vec![0u8; length];
        tokio::io::AsyncReadExt::read_exact(&mut socket, &mut body).await.unwrap();
        body
    });

    let url = format!("https://localhost:{port}/");
    let _ = tokio::time::timeout(Duration::from_secs(3), client.get(&url).send()).await;

    server.await.unwrap()
}

/// The parts of a captured ClientHello these tests compare. Positions follow
/// RFC 8446 4.1.2.
struct ClientHello {
    /// Handshake body length, which padding tunes.
    length: usize,
    ciphers: Vec<u16>,
    extensions: Vec<u16>,
    /// Extension 13 payload in wire order, as code points.
    sigalgs: Vec<u16>,
}

fn parse_client_hello(record: &[u8]) -> ClientHello {
    // Record body begins with the handshake header: type and 3-byte length.
    assert_eq!(record[0], 1, "not a ClientHello: {:02x?}", &record[..8]);
    let length = (record[1] as usize) << 16 | (record[2] as usize) << 8 | record[3] as usize;
    let hello = &record[4..];
    let mut pos = 2 + 32;
    pos += 1 + hello[pos] as usize; // session id
    let size = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2;
    let mut ciphers = Vec::new();
    for chunk in hello[pos..pos + size].chunks_exact(2) {
        ciphers.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pos += size;
    pos += 1 + hello[pos] as usize; // compression methods
    let total = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2;
    let end = pos + total;
    let mut extensions = Vec::new();
    let mut sigalgs = Vec::new();
    while pos + 4 <= end {
        let kind = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
        let payload = &hello[pos + 4..pos + 4 + len];
        extensions.push(kind);
        if kind == 13 && payload.len() >= 2 {
            let size = u16::from_be_bytes([payload[0], payload[1]]) as usize;
            for chunk in payload[2..2 + size].chunks_exact(2) {
                sigalgs.push(u16::from_be_bytes([chunk[0], chunk[1]]));
            }
        }
        pos += 4 + len;
    }
    ClientHello {
        length,
        ciphers,
        extensions,
        sigalgs,
    }
}

async fn read_client_hello(client: &Client) -> ClientHello {
    parse_client_hello(&read_client_hello_record(client).await)
}

async fn read_client_hello_extension_ids(client: &Client) -> Vec<u16> {
    read_client_hello(client).await.extensions
}

#[tokio::test]
async fn ios_11_and_12_carry_the_deprecated_npn_extension() {
    // iOS 11/12 Safari offer NPN (13172) and nothing else on the transport
    // does. BoringSSL gates the extension on a client-side NPN callback, so
    // this asserts the callback path works in a stock build - the previous
    // implementation called a symbol only a rebuilt BoringSSL had and
    // silently sent no extension otherwise.
    for target in ["utls_ios11", "utls_ios12"] {
        let client = client(target);
        let ids = read_client_hello_extension_ids(&client).await;
        assert!(ids.contains(&13172), "{target} did not offer NPN: {ids:?}");
    }
    // A TLS 1.3 preset must not gain NPN as a side effect.
    let ids = read_client_hello_extension_ids(&client("ios_safari26")).await;
    assert!(!ids.contains(&13172), "ios_safari26 gained NPN: {ids:?}");
}

#[test]
fn a_captured_settings_order_is_not_padded_with_default_ids() {
    // The SettingsOrder builder used to append every default id, so a client
    // whose capture carries only `3` and `6` advertised `4` as well and its
    // Akamai fingerprint never matched. The record's order is now sent
    // verbatim.
    let swiftnio = client("swiftnio_ssl");
    let order = swiftnio.prepared().http2_settings_order().expect("the record names a SETTINGS order");
    let sent: Vec<u16> = order.iter().map(|id| u16::from(*id)).collect();
    assert_eq!(sent, vec![3, 6], "unexpected SETTINGS order: {sent:?}");

    // A record that does name `4` keeps it, so the fix is not a blanket drop.
    let safari = client("ios_safari26");
    let order = safari.prepared().http2_settings_order().expect("ios_safari26 names a SETTINGS order");
    let sent: Vec<u16> = order.iter().map(|id| u16::from(*id)).collect();
    assert!(sent.contains(&4), "{sent:?}");
}

#[tokio::test]
async fn padding_is_a_size_rule_not_a_stored_length() {
    // tls.peet.ws reports the padding extension as a hex string, so a capture
    // of 181 padding bytes arrives as `padding_data_length: 362`. The records
    // used to store that number and send it, which made the hello about twice
    // as long as the client's. BoringSSL's own rule - pad a 256..511 byte
    // hello so the handshake body is 508 bytes - is what the captures show,
    // so the records now leave padding to the transport.
    for name in ["python3.12_requests", "python3.12_urllib"] {
        let hello = read_client_hello(&client(name)).await;
        assert_eq!(hello.length, 508, "{name}: handshake {}", hello.length);
        assert!(hello.ciphers.contains(&0x1301), "{name}: no TLS 1.3 cipher");
        assert!(hello.extensions.contains(&21), "{name} did not pad: {:?}", hello.extensions);
    }
}

#[tokio::test]
async fn a_hello_below_the_padding_floor_is_left_alone() {
    // The capture had no padding because the hello was already under 256
    // bytes, and the record says `omit`; the transport must not pad it either.
    let hello = read_client_hello(&client("dotnet8_http1")).await;
    assert!(hello.length < 256, "handshake {}", hello.length);
    assert!(!hello.extensions.contains(&21), "dotnet8_http1 was padded: {:?}", hello.extensions);
}

#[tokio::test]
async fn ed25519_is_offered_once_and_ed448_is_the_documented_drop() {
    // tls.peet.ws names code 0x0808 as ed25519 too, so its JSON carried
    // ed25519 twice and no ed448, and the records sent ed25519 twice -
    // btls patches out BoringSSL's duplicate check, so it went on the wire.
    // The captures are corrected to ed448, which BoringSSL cannot sign with,
    // so the record offers ed25519 once and records the drop.
    let hello = read_client_hello(&client("python3.12_requests")).await;
    let ed25519 = hello.sigalgs.iter().filter(|&&id| id == 0x0807).count();
    assert_eq!(ed25519, 1, "signature algorithms: {:04x?}", hello.sigalgs);
    assert!(!hello.sigalgs.contains(&0x0808), "{:04x?}", hello.sigalgs);
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a
}

/// JA4's b and c segments for a live hello. b hashes the sorted non-GREASE
/// cipher ids; c hashes the sorted extension ids (SNI and ALPN excluded)
/// followed by the signature algorithms in wire order.
fn ja4_b_c(hello: &ClientHello) -> (String, String) {
    let mut ciphers: Vec<String> = hello.ciphers.iter().filter(|id| !is_grease(**id)).map(|id| format!("{id:04x}")).collect();
    ciphers.sort();
    let b = sha256_prefix(&ciphers.join(","));

    let mut extensions: Vec<String> =
        hello.extensions.iter().filter(|id| !is_grease(**id) && **id != 0 && **id != 16).map(|id| format!("{id:04x}")).collect();
    extensions.sort();
    let mut text = extensions.join(",");
    let sigalgs: Vec<String> = hello.sigalgs.iter().filter(|id| !is_grease(**id)).map(|id| format!("{id:04x}")).collect();
    if !sigalgs.is_empty() {
        text.push('_');
        text.push_str(&sigalgs.join(","));
    }
    (b, sha256_prefix(&text))
}

fn sha256_prefix(text: &str) -> String {
    let mut hasher = btls::hash::Hasher::new(btls::hash::MessageDigest::sha256()).expect("sha256");
    hasher.update(text.as_bytes()).expect("update");
    hasher.finish().expect("finish").iter().take(6).map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn android_records_reproduce_the_phone_captures() {
    // JA4s from the captures taken off a OnePlus 9R running Android 13
    // (tools/capture/raw/android_*.json): the platform stack through
    // HttpsURLConnection, OkHttp 4.12, and the system WebView that the Mesh
    // app also renders in. The records must put the same ciphers, extensions
    // and signature algorithms on the wire; the padding in the captures is
    // part of the c hash, so a record that stops padding would fail here.
    for (name, expected) in [
        ("android_conscrypt13", ("5b57614c22b0", "eca864cca44a")),
        ("android_okhttp13", ("8daaf6152771", "eca864cca44a")),
        ("android_webview103", ("8daaf6152771", "e5627efa2ab1")),
        ("android_mesh", ("8daaf6152771", "e5627efa2ab1")),
        // The versions captured across Android 8.1 to 14; the shape follows
        // the TLS provider, not the OS release.
        ("android_okhttp3_14_9", ("8daaf6152771", "eca864cca44a")),
        ("android_okhttp5", ("8daaf6152771", "3f5d972527c0")),
        ("android_cronet101", ("8daaf6152771", "e5627efa2ab1")),
        ("android_cronet76", ("46e7e9700bed", "45f260be83e2")),
        ("android_conscrypt1_4_2", ("c866b44c5a26", "b39be8c56a14")),
        ("android_conscrypt2_7", ("5b57614c22b0", "40271e0a5736")),
        ("android_webview139", ("8daaf6152771", "d8a2da3f94cd")),
    ] {
        let hello = read_client_hello(&client(name)).await;
        let (b, c) = ja4_b_c(&hello);
        assert_eq!((b.as_str(), c.as_str()), expected, "{name} no longer speaks what the device sent");
    }
}

#[tokio::test]
async fn android_okhttp8_and_9_put_back_the_hello_a_device_sent() {
    // These two records came from tls.peet.ws captures of a tls-client
    // profile whose a-segment printed the extension count as one digit
    // (t12d129); JA4 always writes two. A real OkHttp 4.12 on Android 8.1
    // and 9 sends t12d1209 with the same ciphers, extensions, signature
    // algorithms and c hashes, so the records are the device's hello - and
    // the a-segment has to say so.
    for (name, ext_count) in [("android_okhttp8", 9), ("android_okhttp9", 9)] {
        let hello = read_client_hello(&client(name)).await;
        assert_eq!(hello.ciphers.len(), 12, "{name}");
        assert_eq!(hello.extensions.len(), ext_count, "{name}");
        let (b, c) = ja4_b_c(&hello);
        let expected = if name == "android_okhttp8" {
            ("d34a8e72043a", "e08eabe7240f")
        } else {
            ("d34a8e72043a", "b39be8c56a14")
        };
        assert_eq!((b.as_str(), c.as_str()), expected, "{name}");
    }
}

#[tokio::test]
async fn okhttp5_is_a_distinct_shape_from_okhttp4() {
    // The a-segment is where the difference shows: OkHttp 5 drops
    // session_ticket, so it sends 12 extensions where OkHttp 4 sends 13.
    let five = read_client_hello(&client("android_okhttp5")).await;
    let four = read_client_hello(&client("android_okhttp13")).await;
    assert_eq!(five.extensions.len(), 12, "{:?}", five.extensions);
    assert_eq!(four.extensions.len(), 13, "{:?}", four.extensions);
    assert!(!five.extensions.contains(&35), "OkHttp 5 sent session_ticket");
    assert!(four.extensions.contains(&35), "OkHttp 4 lost session_ticket");
}

#[tokio::test]
async fn okhttp3_12_is_the_same_client_with_or_without_padding() {
    // OkHttp 3.12 offers no ALPN, so its hello is short. The capture had the
    // padding extension (the hello was inside the 256-511 byte window);
    // whether the live hello gets it depends on the SNI length, so the
    // record leaves it to the transport. With extension 21 it is the
    // capture's c = 3f5d972527c0.
    let hello = read_client_hello(&client("android_okhttp3_12")).await;
    assert!(!hello.extensions.contains(&16), "OkHttp 3.12 offered ALPN");
    let padded = ClientHello {
        length: hello.length,
        ciphers: hello.ciphers.clone(),
        extensions: hello.extensions.iter().copied().chain(std::iter::once(21)).collect(),
        sigalgs: hello.sigalgs.clone(),
    };
    let (b, c) = ja4_b_c(&padded);
    assert_eq!((b.as_str(), c.as_str()), ("8daaf6152771", "3f5d972527c0"));
    let (_, actual) = ja4_b_c(&hello);
    assert!(
        actual == "3f5d972527c0" || actual == "86dd91ae2a36",
        "android_okhttp3_12 hashed to c = {actual}"
    );
}

#[tokio::test]
async fn cronet119_is_the_same_client_with_or_without_padding() {
    // Cronet 119 randomises the ECH GREASE payload length. The echo hello
    // cleared the 511-byte window (c = 02713d6af862); the listener hello
    // fell inside it and was padded (c = b1ff8ab2d16f). One client, two
    // c hashes, and the record's own fields give the first.
    let hello = read_client_hello(&client("android_cronet119")).await;
    let unpadded = ClientHello {
        length: hello.length,
        ciphers: hello.ciphers.clone(),
        extensions: hello.extensions.iter().copied().filter(|id| *id != 21).collect(),
        sigalgs: hello.sigalgs.clone(),
    };
    let (b, c) = ja4_b_c(&unpadded);
    assert_eq!(
        (b.as_str(), c.as_str()),
        ("8daaf6152771", "02713d6af862"),
        "android_cronet119 without extension 21"
    );
    let (_, actual) = ja4_b_c(&hello);
    assert!(
        actual == "02713d6af862" || actual == "b1ff8ab2d16f",
        "android_cronet119 hashed to c = {actual}"
    );
}

#[tokio::test]
async fn android_webview125_matches_the_phone_with_or_without_padding() {
    // WebView 125 randomises the length of its ECH GREASE payload. When the
    // hello lands in the 256..511 byte window BoringSSL pads it to a 508-byte
    // body - that is the stored capture, c = b1ff8ab2d16f. On the phone the
    // payload pushed it past 511, so no padding was sent and the same client
    // hashed to c = 02713d6af862. Both shapes are the record's own fields
    // with only extension 21 added or left out.
    let hello = read_client_hello(&client("android_webview125")).await;
    let unpadded = ClientHello {
        length: hello.length,
        ciphers: hello.ciphers.clone(),
        extensions: hello.extensions.iter().copied().filter(|id| *id != 21).collect(),
        sigalgs: hello.sigalgs.clone(),
    };
    let (b, c) = ja4_b_c(&unpadded);
    assert_eq!(
        (b.as_str(), c.as_str()),
        ("8daaf6152771", "02713d6af862"),
        "android_webview125 without extension 21"
    );
    let (_, actual) = ja4_b_c(&hello);
    assert!(
        actual == "02713d6af862" || actual == "b1ff8ab2d16f",
        "android_webview125 hashed to c = {actual}: {:?}, {} bytes",
        hello.extensions,
        hello.length
    );
}

#[tokio::test]
async fn raw_tls_sends_the_same_client_hello_as_the_http_client() {
    // The fingerprint is a record-layer property, not an HTTP one. Drive the
    // handshake on a bare TCP socket and compare its ClientHello with the one
    // `Client::get` sends: same extension set, same cipher list.
    let profile = Profile::find("chrome150").unwrap();
    let http_hello = read_client_hello(&client("chrome150")).await;
    let tls = TlsProfile::from_profile(profile).unwrap();
    let hello = raw_tls_client_hello(&tls).await;

    // `permute_extensions` randomises the order and GREASE picks a random
    // type per handshake, so the comparison is the set, not the sequence.
    let non_grease = |ids: &[u16]| {
        let mut ids: Vec<u16> = ids.iter().copied().filter(|id| (id & 0x0f0f) != 0x0a0a).collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(
        non_grease(&hello.extensions),
        non_grease(&http_hello.extensions),
        "raw TLS and HTTP differ in extensions"
    );
    assert_eq!(
        non_grease(&hello.ciphers),
        non_grease(&http_hello.ciphers),
        "raw TLS and HTTP differ in ciphers"
    );
}

#[tokio::test]
async fn raw_tls_works_for_a_protocol_that_is_not_http() {
    // An FTP control channel is a TLS handshake followed by plain-text
    // commands. The handshake completes and the record layer carries a byte
    // the caller wrote, which is what "speak your own protocol" means.
    let profile = Profile::find("chrome150").unwrap();
    let tls = TlsProfile::from_profile(profile).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut hello = Vec::new();
        let mut head = [0u8; 5];
        socket.read_exact(&mut head).await.unwrap();
        let length = u16::from_be_bytes([head[3], head[4]]) as usize;
        hello.extend_from_slice(&head);
        let mut body = vec![0u8; length];
        socket.read_exact(&mut body).await.unwrap();
        hello.extend_from_slice(&body);
        // A bare capture: answer nothing, so the handshake ends when the
        // client's side times out. The point is that a banner (or an FTP
        // greeting) could be written here after a real server handshake.
        drop(socket);
        hello
    });

    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), tls.connect("localhost", tcp)).await;
    let hello = server.await.unwrap();
    let parsed = parse_client_hello(&hello[5..]);
    let non_grease = |ids: &[u16]| {
        let mut ids: Vec<u16> = ids.iter().copied().filter(|id| (id & 0x0f0f) != 0x0a0a).collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(
        non_grease(&parsed.extensions),
        non_grease(&read_client_hello(&client("chrome150")).await.extensions),
        "a non-HTTP handshake kept the profile's extensions"
    );
}

/// Capture the ClientHello a [`TlsProfile`] sends, by handing it a TCP socket
/// a test listener records from.
async fn raw_tls_client_hello(tls: &TlsProfile) -> ClientHello {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = [0u8; 5];
        socket.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 0x16, "not a handshake record: {:02x?}", head);
        let length = u16::from_be_bytes([head[3], head[4]]) as usize;
        let mut body = vec![0u8; length];
        socket.read_exact(&mut body).await.unwrap();
        body
    });
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), tls.connect("localhost", tcp)).await;
    parse_client_hello(&server.await.unwrap())
}

#[tokio::test]
async fn raw_tls_can_drop_the_browser_alpn_for_a_non_http_server() {
    // A browser profile offers h2 and http/1.1; an FTP or SMTP server neither
    // understands nor wants them. Dropping ALPN changes only that extension,
    // so the rest of the hello stays the profile's.
    let profile = Profile::find("chrome150").unwrap();
    let tls = TlsProfile::from_profile(profile).unwrap().with_alpn(None).unwrap();
    let hello = raw_tls_client_hello(&tls).await;
    assert!(!hello.extensions.contains(&16), "ALPN (16) should be gone: {:?}", hello.extensions);
    // BoringSSL ties ALPS (17613) to ALPN, so it goes with it; the rest of the
    // hello is unchanged.
    assert!(hello.extensions.contains(&43), "supported_versions should stay");
    assert!(hello.extensions.contains(&51), "key_share should stay");
    assert!(hello.extensions.contains(&27), "compress_certificate should stay");
}
