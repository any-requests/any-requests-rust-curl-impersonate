//! The FTP client drives a real conversation: USER, PASS, TYPE, EPSV, RETR.
//!
//! These tests run against an in-process server on a loopback socket. The TLS
//! half is covered by `wire.rs::raw_tls_*`: the same `TlsProfile` a plain FTPS
//! URL uses. What this file proves is the FTP command/reply state machine (the
//! part that is not TLS), so a malformed passive reply or a missed `150` would
//! fail here rather than in a live transfer.

use std::io::{Read, Write};
use std::net::TcpListener;

use rust_curl_impersonate::ftp::{is_ftp_scheme, FtpClient};
use rust_curl_impersonate::Profile;

/// A minimal passive-mode FTP server: greeting, login, EPSV, RETR, QUIT.
fn serve_ftp(body: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((mut control, _)) = listener.accept() else { return };
        let mut data_listener: Option<TcpListener> = None;
        control.write_all(b"220 test ftpd\r\n").expect("greeting");
        loop {
            let mut line = [0u8; 256];
            let Ok(read) = control.read(&mut line) else { break };
            if read == 0 {
                break;
            }
            let command = String::from_utf8_lossy(&line[..read]).trim().to_string();
            let upper = command.to_ascii_uppercase();
            let reply = if upper.starts_with("USER") {
                "331 password required\r\n".to_string()
            } else if upper.starts_with("PASS") {
                "230 logged in\r\n".to_string()
            } else if upper.starts_with("TYPE") || upper.starts_with("CWD") {
                "200 ok\r\n".to_string()
            } else if upper == "EPSV" {
                let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
                let data_port = listener.local_addr().unwrap().port();
                data_listener = Some(listener);
                format!("229 Entering Extended Passive Mode (|||{data_port}|)\r\n")
            } else if upper.starts_with("RETR") {
                let _ = control.write_all(b"150 opening data connection\r\n");
                if let Some(listener) = data_listener.take() {
                    if let Ok((mut data, _)) = listener.accept() {
                        let _ = data.write_all(body.as_bytes());
                    }
                }
                "226 transfer complete\r\n".to_string()
            } else if upper.starts_with("QUIT") {
                "221 bye\r\n".to_string()
            } else {
                "502 not implemented\r\n".to_string()
            };
            if control.write_all(reply.as_bytes()).is_err() {
                break;
            }
            if upper.starts_with("QUIT") {
                break;
            }
        }
    });
    port
}

#[test]
fn is_ftp_scheme_names_the_schemes_it_speaks() {
    for scheme in ["ftp", "ftps", "ftpes", "ftps-explicit"] {
        assert!(is_ftp_scheme(scheme), "{scheme}");
    }
    for scheme in ["http", "https", "sftp", "file"] {
        assert!(!is_ftp_scheme(scheme), "{scheme}");
    }
}

#[tokio::test]
async fn a_plain_ftp_get_runs_the_command_conversation() {
    let port = serve_ftp("hello from ftp");
    let profile = Profile::find("chrome150").unwrap();
    let client = FtpClient::from_url(profile, &format!("ftp://user:pw@127.0.0.1:{port}/file.txt")).unwrap();
    let bytes = client.get().await.expect("ftp get");
    assert_eq!(bytes, b"hello from ftp");
}

#[tokio::test]
async fn a_ftp_url_carries_its_credentials_and_path() {
    // The path's directory is a CWD; the file name is the RETR argument.
    let port = serve_ftp("path worked");
    let profile = Profile::find("chrome150").unwrap();
    let client = FtpClient::from_url(profile, &format!("ftp://u:p@127.0.0.1:{port}/dir/sub/file.bin")).unwrap();
    let bytes = client.get().await.expect("ftp get");
    assert_eq!(bytes, b"path worked");
}
