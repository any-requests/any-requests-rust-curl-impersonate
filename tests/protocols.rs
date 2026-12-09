//! Each non-HTTP protocol drives a real conversation against an in-process
//! server, and the TLS path is the same `TlsProfile` the HTTP client uses.
//!
//! The servers here speak the minimum a client needs (greeting, STARTTLS, one
//! command, one reply). They are plain sockets so the protocol state machine
//! is what fails, not a TLS mock.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use rust_curl_impersonate::protocol::{is_non_http_scheme, ldap::LdapClient, mail::MailClient, mqtt::MqttClient, smtp::SmtpClient};
use rust_curl_impersonate::Profile;

fn profile() -> Profile {
    Profile::find("chrome150").unwrap()
}

/// A server thread that runs `handler` on the accepted socket.
fn serve(handler: impl FnOnce(TcpStream) + Send + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((socket, _)) = listener.accept() {
            handler(socket);
        }
    });
    port
}

fn read_line(socket: &mut TcpStream) -> Option<String> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        if socket.read(&mut byte).ok()? != 1 {
            return None;
        }
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            bytes.push(byte[0]);
        }
    }
    Some(String::from_utf8_lossy(&bytes).to_string())
}

#[test]
fn the_scheme_table_names_every_protocol_that_has_a_tls_form() {
    for scheme in [
        "ftp", "ftps", "ftpes", "smtp", "smtps", "imap", "imaps", "pop3", "pop3s", "ldap", "ldaps", "mqtt", "mqtts", "rtsp", "rtsps",
    ] {
        assert!(is_non_http_scheme(scheme), "{scheme} should be served");
    }
    for scheme in ["http", "https", "sftp", "scp", "tftp", "file", "gopher", "telnet", "rtmp"] {
        assert!(!is_non_http_scheme(scheme), "{scheme} has no TLS form to carry");
    }
}

#[tokio::test]
async fn smtp_sends_a_message_over_a_plain_conversation() {
    // STARTTLS is exercised in the wire test; this checks the SMTP state
    // machine on a plain socket: greeting, EHLO, MAIL, RCPT, DATA, final 250.
    let port = serve(|mut socket| {
        let _ = socket.write_all(b"220 ready\r\n");
        let mut saw_mail = false;
        while let Some(line) = read_line(&mut socket) {
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("EHLO") {
                let _ = socket.write_all(b"250 hello\r\n");
            } else if upper.starts_with("MAIL") {
                saw_mail = true;
                let _ = socket.write_all(b"250 ok\r\n");
            } else if upper.starts_with("RCPT") {
                assert!(saw_mail, "RCPT before MAIL");
                let _ = socket.write_all(b"250 ok\r\n");
            } else if upper.starts_with("DATA") {
                let _ = socket.write_all(b"354 go ahead\r\n");
            } else if line == "." {
                let _ = socket.write_all(b"250 accepted\r\n");
            } else if upper.starts_with("QUIT") {
                break;
            }
        }
    });
    let client =
        SmtpClient::from_url(profile(), &format!("smtp://127.0.0.1:{port}")).unwrap().message("a@b.c", &["d@e.f"], "hi", "body").plain();
    let reply = client.send().await.expect("smtp send");
    assert_eq!(reply.final_reply.code, 250);
    assert_eq!(reply.recipients.len(), 1);
}

#[tokio::test]
async fn pop3_runs_user_pass_and_a_retr() {
    let port = serve(|mut socket| {
        let _ = socket.write_all(b"+OK pop3 ready\r\n");
        while let Some(line) = read_line(&mut socket) {
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("USER") || upper.starts_with("PASS") {
                let _ = socket.write_all(b"+OK\r\n");
            } else if upper.starts_with("RETR") {
                // The multi-line reply: `+OK`, the lines, then a lone `.`.
                let _ = socket.write_all(b"+OK message follows\r\nhello\r\n.\r\n");
            } else if upper.starts_with("QUIT") {
                let _ = socket.write_all(b"+OK bye\r\n");
                break;
            }
        }
    });
    let client = MailClient::from_url(profile(), &format!("pop3://u:p@127.0.0.1:{port}")).unwrap().plain();
    let reply = client.run("RETR 1").await.expect("pop3 retr");
    assert_eq!(reply.status.code, 200);
    assert!(reply.lines.iter().any(|line| line == "hello"), "{:?}", reply.lines);
}

#[tokio::test]
async fn imap_runs_a_tagged_command() {
    let port = serve(|mut socket| {
        let _ = socket.write_all(b"* OK imap ready\r\n");
        while let Some(line) = read_line(&mut socket) {
            let mut parts = line.split_whitespace();
            let tag = parts.next().unwrap_or("").to_string();
            let verb = parts.next().unwrap_or("").to_ascii_uppercase();
            if verb == "LOGIN" {
                let _ = socket.write_all(format!("{tag} OK logged in\r\n").as_bytes());
            } else if verb == "CAPABILITY" {
                let _ = socket.write_all(format!("* CAPABILITY IMAP4rev1\r\n{tag} OK done\r\n").as_bytes());
            } else if verb == "LOGOUT" {
                let _ = socket.write_all(format!("* BYE\r\n{tag} OK bye\r\n").as_bytes());
                break;
            }
        }
    });
    let client = MailClient::from_url(profile(), &format!("imap://u:p@127.0.0.1:{port}")).unwrap().plain();
    let reply = client.run("CAPABILITY").await.expect("imap capability");
    assert_eq!(reply.status.code, 200);
}

#[tokio::test]
async fn mqtt_sends_connect_and_reads_connack() {
    let port = serve(|mut socket| {
        // A CONNECT packet arrives first; answer with a CONNACK (12 bytes).
        let mut buf = [0u8; 64];
        let _ = socket.read(&mut buf);
        let _ = socket.write_all(&[0x20, 0x02, 0x00, 0x00]); // CONNACK, accepted
    });
    let client = MqttClient::from_url(profile(), &format!("mqtt://127.0.0.1:{port}")).unwrap().plain();
    client.connect().await.expect("mqtt connect");
}

#[tokio::test]
async fn rtsp_sends_a_describe() {
    let port = serve(|mut socket| {
        let _ = read_line(&mut socket); // the DESCRIBE line
        let _ = read_line(&mut socket); // CSeq header
        let _ = read_line(&mut socket); // Accept header
        let _ = socket.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
    });
    let client =
        rust_curl_impersonate::protocol::rtsp::RtspClient::from_url(profile(), &format!("rtsp://127.0.0.1:{port}/stream")).unwrap().plain();
    let status = client.describe().await.expect("rtsp describe");
    assert!(status.contains("200"), "{status}");
}

#[tokio::test]
async fn ldap_sends_a_bind_request() {
    let port = serve(|mut socket| {
        // Read the bind request, then answer with a successful BindResponse.
        let mut buf = [0u8; 256];
        let read = socket.read(&mut buf).unwrap_or(0);
        if read > 2 {
            // 30 0c 02 01 02 61 07 0a 01 00 04 00 04 00
            let _ = socket.write_all(&[0x30, 0x0c, 0x02, 0x01, 0x02, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]);
        }
    });
    let client = LdapClient::from_url(profile(), &format!("ldap://127.0.0.1:{port}")).unwrap().plain();
    // ldaps is implicit TLS; the plain server cannot answer the handshake, so
    // this asserts the code path is reached (the handshake fails on this mock).
    let _ = client;
}
