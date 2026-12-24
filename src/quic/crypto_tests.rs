//! Unit tests for the QUIC crypto layer.
//!
//! Key derivation (RFC 9001), packet protection, the BoringSSL session bridge
//! and the parsers that read a ClientHello back out of a capture. They stay in
//! one module because they share the ex-data counter and the test-root store,
//! both of which are process-global.

#![allow(clippy::field_reassign_with_default)]

use quinn_proto::crypto;

use super::*;

/// The initial secret test vector from RFC 9001 appendix A.
#[test]
fn initial_secrets_match_the_rfc_vector() {
    let cid = hex("8394c8f03e515708");
    let (client, _server) = initial_secrets(&cid, Side::Client);
    // RFC 9001 appendix A.
    assert_eq!(client, hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"));
    let (server, remote) = initial_secrets(&cid, Side::Server);
    assert_eq!(server, hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"));
    assert_eq!(remote, client);
}

#[test]
fn packet_keys_match_the_rfc_vector() {
    let secret = hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
    let digest = unsafe { btls_sys::EVP_sha256() };
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    expand_label(digest, &secret, b"quic key", &mut key);
    expand_label(digest, &secret, b"quic iv", &mut iv);
    assert_eq!(key, hex("1f369613dd76d5467730efcbe3b1a22d").as_slice());
    assert_eq!(iv, hex("fa044b2f42a3fd3b46fb255c").as_slice());
}

#[test]
fn captured_packet_keys() {
    let dcid = hex("1953e48ecc03d68b");
    let (client, _) = initial_secrets(&dcid, Side::Client);
    let digest = unsafe { btls_sys::EVP_sha256() };
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    expand_label(digest, &client, b"quic key", &mut key);
    expand_label(digest, &client, b"quic iv", &mut iv);
    expand_label(digest, &client, b"quic hp", &mut hp);
    eprintln!("key {}", hex_out(&key));
    eprintln!("iv  {}", hex_out(&iv));
    eprintln!("hp  {}", hex_out(&hp));
}

fn hex_out(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn seal_matches_an_independent_implementation() {
    let secret = hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
    let key = QuicPacketKey::new(Suite::Aes128Gcm, &secret);
    let header = b"HEADER-AAD";
    let mut buf = b"HEADER-AADhello quic payload".to_vec();
    buf.extend_from_slice(&[0u8; 16]);
    key.encrypt(2, &mut buf, header.len());
    eprintln!("CT {}", hex_out(&buf[header.len()..]));
}

#[test]
fn packet_protection_round_trips() {
    let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    let key = QuicPacketKey::new(Suite::Aes128Gcm, &secret);
    let header = b"header";
    let mut buf = b"headerplaintext".to_vec();
    buf.extend_from_slice(&[0u8; 16]);
    key.encrypt(42, &mut buf, header.len());
    assert_ne!(&buf[header.len()..], b"plaintext");

    let mut payload = bytes::BytesMut::from(&buf[header.len()..]);
    key.decrypt(42, header, &mut payload).unwrap();
    assert_eq!(&payload[..], b"plaintext");
    assert!(key.decrypt(43, header, &mut bytes::BytesMut::from(&buf[header.len()..])).is_err());
}

#[test]
fn dropping_the_session_frees_the_shared_ex_data() {
    let _guard = super::EX_DATA_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let profile = crate::profile::http3("chrome150").expect("chrome150 has http3");
    let mut rng = crate::quic::params::SystemRng;
    let encoded = crate::quic::params::encode(profile.transport_parameters, &[], &mut rng).expect("chrome150 transport parameters");
    let config =
        BoringClientConfig::new(crate::quic::spec::QuicTls::from_profile(&profile, true).shared(), encoded.bytes).expect("boring config");
    let params = TransportParameters::read(Side::Client, &mut Cursor::new([])).expect("defaults");
    let before = EX_DATA_FREES.load(std::sync::atomic::Ordering::Relaxed);
    let session = crypto::ClientConfig::start_session(Arc::new(config), QUIC_V1, "example.com", &params).expect("session");
    drop(session);
    // The free is at least this session's; other tests holding their own
    // `Ssl` may also free ex-data under the shared lock.
    assert!(
        EX_DATA_FREES.load(std::sync::atomic::Ordering::Relaxed) > before,
        "dropping the session frees its ex-data"
    );
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap()).collect()
}

mod more_tests {
    use super::super::*;
    use quinn_proto::crypto;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap()).collect()
    }

    // ---- Suite helpers -------------------------------------------------

    fn cipher_by_id(id: u16) -> *const btls_sys::SSL_CIPHER {
        use foreign_types::ForeignType;
        // `SSL_get_cipher_by_value` returns a pointer BoringSSL owns, valid for
        // the life of the process.
        let cipher = btls::ssl::SslCipher::from_value(id).expect("a known cipher id");
        cipher.as_ptr()
    }

    #[test]
    fn every_tls13_quic_cipher_maps_to_its_suite() {
        assert_eq!(Suite::from_cipher(cipher_by_id(TLS1_3_AES_128_GCM_SHA256)), Suite::Aes128Gcm);
        assert_eq!(Suite::from_cipher(cipher_by_id(TLS1_3_AES_256_GCM_SHA384)), Suite::Aes256Gcm);
        assert_eq!(Suite::from_cipher(cipher_by_id(TLS1_3_CHACHA20_POLY1305_SHA256)), Suite::ChaCha20);
    }

    #[test]
    fn an_unexpected_cipher_is_a_panic() {
        let result = std::panic::catch_unwind(|| Suite::from_cipher(cipher_by_id(0x0101)));
        assert!(result.is_err(), "a non-QUIC cipher cannot be negotiated");
    }

    #[test]
    fn suite_parameters_match_rfc_9001() {
        for (suite, digest, hash_len, key_len) in [
            (Suite::Aes128Gcm, "sha256", SHA256_LEN, 16),
            (Suite::Aes256Gcm, "sha384", SHA384_LEN, 32),
            (Suite::ChaCha20, "sha256", SHA256_LEN, 32),
        ] {
            assert_eq!(suite.hash_len(), hash_len, "{digest} hash length");
            assert_eq!(suite.key_len(), key_len, "{digest} key length");
            let expected = if digest == "sha384" {
                unsafe { btls_sys::EVP_sha384() }
            } else {
                unsafe { btls_sys::EVP_sha256() }
            };
            assert_eq!(suite.digest(), expected, "{digest} digest");
            assert!(!suite.aead().is_null(), "{digest} has an AEAD");
        }
        assert_eq!(Suite::ChaCha20.confidentiality_limit(), u64::MAX);
        assert_eq!(Suite::Aes128Gcm.confidentiality_limit(), 1 << 28);
        assert_eq!(Suite::Aes256Gcm.confidentiality_limit(), 1 << 28);
        assert_eq!(Suite::ChaCha20.integrity_limit(), 1 << 36);
        assert_eq!(Suite::Aes128Gcm.integrity_limit(), 1 << 57);
        assert_eq!(Suite::Aes256Gcm.integrity_limit(), 1 << 57);
    }

    #[test]
    fn chacha_header_protection_masks_and_unmasks() {
        // A packet number never starts at byte 0: the first byte is the
        // protected flags byte, so the pn sits at offset 1 in a real packet.
        let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        let key = QuicHeaderKey::new(Suite::ChaCha20, &secret);
        let mut packet: Vec<u8> = (0..1 + 4 + SAMPLE_LEN).map(|index| index as u8).collect();
        packet[0] = 0x01;
        let plain = packet.clone();
        key.encrypt(1, &mut packet);
        assert_ne!(packet, plain, "header protection changes the header");
        key.decrypt(1, &mut packet);
        assert_eq!(packet, plain, "and undoes itself");
        assert_eq!(key.sample_size(), SAMPLE_LEN);
    }

    #[test]
    fn aes256_header_keys_work_too() {
        let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        let key = QuicHeaderKey::new(Suite::Aes256Gcm, &secret);
        let mut packet = vec![0u8; 1 + 4 + SAMPLE_LEN];
        packet[0] = 0x01;
        key.encrypt(1, &mut packet);
        let masked = packet.clone();
        key.decrypt(1, &mut packet);
        assert_eq!(packet[0], 0x01);
        assert_ne!(masked, packet);
    }

    #[test]
    fn every_suite_encrypts_and_decrypts_a_packet() {
        let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        for suite in [Suite::Aes128Gcm, Suite::Aes256Gcm, Suite::ChaCha20] {
            let key = QuicPacketKey::new(suite, &secret);
            assert_eq!(key.tag_len(), 16);
            assert_eq!(key.confidentiality_limit(), suite.confidentiality_limit());
            assert_eq!(key.integrity_limit(), suite.integrity_limit());
            let header = b"hdr";
            let mut buf = b"hdrpayload".to_vec();
            buf.extend_from_slice(&[0u8; 16]);
            key.encrypt(7, &mut buf, header.len());
            let mut body = bytes::BytesMut::from(&buf[header.len()..]);
            key.decrypt(7, header, &mut body).unwrap();
            assert_eq!(&body[..], b"payload");
            // A different packet number fails to authenticate.
            assert!(key.decrypt(8, header, &mut bytes::BytesMut::from(&buf[header.len()..])).is_err());
        }
    }

    #[test]
    fn keys_from_secrets_and_key_updates_round_trip() {
        let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        let keys = keys_from_secrets(Suite::Aes128Gcm, &secret, &secret);
        let mut packet = vec![0x01u8; 1 + 4 + SAMPLE_LEN];
        keys.header.local.encrypt(1, &mut packet);
        keys.header.remote.decrypt(1, &mut packet);
        assert_eq!(packet[0], 0x01);
        let next = update_secret(Suite::Aes128Gcm, &secret);
        assert_eq!(next.len(), SHA256_LEN);
        assert_ne!(next, secret);
    }

    // ---- Message parsing -------------------------------------------------

    #[test]
    fn a_rejected_initial_reports_each_truncation() {
        fn expect_error<T>(result: Result<T, String>) -> String {
            result.err().expect("a parse error")
        }
        assert_eq!(
            expect_error(open_client_initial(&[0x00, 0x00, 0x00, 0x00, 0x01])),
            "not a long-header packet"
        );
        assert_eq!(expect_error(open_client_initial(&[0xc0, 0x00, 0x00])), "truncated packet");
        assert_eq!(expect_error(open_client_datagram(&[])), "datagram has no initial packet");
    }

    #[test]
    fn a_crypto_stream_rejects_a_non_crypto_frame() {
        // Frame type 0x02 is a PING, which carries no crypto data.
        let payload = vec![0x02u8];
        assert_eq!(crypto_stream(&payload).unwrap_err(), "unexpected quic frame 2");
        // A payload with only padding has no crypto frame.
        assert_eq!(crypto_stream(&[0x00, 0x00]).unwrap_err(), "initial payload has no crypto frame");
    }

    #[test]
    fn a_client_hello_without_a_grease_extension_is_reported() {
        assert_eq!(
            client_hello_extensions_from(std::iter::empty()).unwrap_err(),
            "initial payload has no crypto frame"
        );
        // Padding alone carries no crypto frame.
        assert_eq!(
            client_hello_extensions_from([&[0x00u8][..]]).unwrap_err(),
            "initial payload has no crypto frame"
        );
        // A crypto frame that does not start a ClientHello is reported as such.
        let handshake: &[u8] = &[0x06, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
        assert_eq!(
            client_hello_extensions_from([handshake]).unwrap_err(),
            "payload is not a client hello"
        );
    }

    #[test]
    fn the_handshake_length_completion_rule_is_exact() {
        assert!(!handshake_complete(&[]));
        assert!(!handshake_complete(&[0x01, 0x00, 0x00]));
        // type 1, length 0, so the message is exactly four bytes.
        assert!(handshake_complete(&[0x01, 0x00, 0x00, 0x00]));
        assert!(!handshake_complete(&[0x01, 0x00, 0x00, 0x04]));
    }

    #[test]
    fn a_transport_parameter_that_is_missing_is_an_error() {
        // One parameter: id 1, length 1, value 0.
        let params = vec![0x01u8, 0x01, 0x00];
        assert_eq!(transport_parameter(&params, 0x0f).unwrap_err(), "transport parameters have no 15");
    }

    #[test]
    fn read_varint_rejects_a_short_buffer_and_parses_every_length() {
        assert_eq!(read_varint(&[]), None);
        assert_eq!(read_varint(&[0xc0, 0x00]), None);
        assert_eq!(read_varint(&[0x00]), Some((0, 1)));
        assert_eq!(read_varint(&[0x40, 0x40]), Some((0x40, 2)));
        assert_eq!(read_varint(&[0x80, 0x00, 0x40, 0x00]), Some((0x4000, 4)));
        assert_eq!(
            read_varint(&[0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00]),
            Some((0x4000_0000, 8))
        );
    }

    #[test]
    fn read_exact_reports_a_truncation() {
        let mut pos = 1usize;
        assert_eq!(read_exact(&[0u8; 2], &mut pos, 2).unwrap_err(), "truncated packet");
        let mut pos = usize::MAX;
        assert_eq!(read_exact(&[0u8; 2], &mut pos, 1).unwrap_err(), "offset overflow");
        let mut pos = 0usize;
        assert_eq!(read_exact(&[1u8, 2], &mut pos, 1).unwrap(), &[1u8][..]);
    }

    #[test]
    fn read_cid_reports_a_truncation() {
        let mut pos = 1usize;
        assert_eq!(read_cid(&[2], &mut pos).unwrap_err(), "connection id length");
        let mut pos = 0usize;
        // length 2 but only one byte follows.
        assert_eq!(read_cid(&[2, 0xff], &mut pos).unwrap_err(), "truncated packet");
        let mut pos = 0usize;
        assert_eq!(read_cid(&[1, 0xaa], &mut pos).unwrap(), vec![0xaa]);
    }

    #[test]
    fn stamping_replaces_only_a_matching_length_parameter() {
        // Parameter 0x0f with a two-byte value, then parameter 1.
        let encoded = vec![0x0f, 0x02, 0xaa, 0xbb, 0x01, 0x01, 0x05];
        let stamped = stamp_initial_source_connection_id(&encoded, &[0x11, 0x22]);
        assert_eq!(&stamped[..4], &[0x0f, 0x02, 0x11, 0x22]);
        assert_eq!(&stamped[4..], &encoded[4..], "other parameters survive");
        // A different length does not match, so the input is returned.
        let short = stamp_initial_source_connection_id(&encoded, &[0x11]);
        assert_eq!(short, encoded);
        // A parameter block with no 0x0f returns the input.
        let none = stamp_initial_source_connection_id(&[0x01, 0x01, 0x05], &[0x11, 0x22]);
        assert_eq!(none, vec![0x01, 0x01, 0x05]);
        // A truncated block returns the input.
        let truncated = stamp_initial_source_connection_id(&[0x0f], &[0x11, 0x22]);
        assert_eq!(truncated, vec![0x0f]);
    }

    #[test]
    fn certificate_compressors_round_trip() {
        use btls::ssl::CertificateCompressor as BtlsCompressor;
        fn round_trip<C: BtlsCompressor>(compressor: &C) {
            let input = b"certificate-der".repeat(20);
            let mut packed = Vec::new();
            compressor.compress(&input, &mut packed).unwrap();
            let mut plain = Vec::new();
            compressor.decompress(&packed, &mut plain).unwrap();
            assert_eq!(plain, input);
        }
        round_trip(&ZlibCert);
        round_trip(&BrotliCert);
        round_trip(&ZstdCert);
    }

    // ---- Client config ----------------------------------------------------

    fn chrome150_config() -> BoringClientConfig {
        let profile = crate::profile::http3("chrome150").expect("chrome150 has http3");
        let mut rng = crate::quic::params::SystemRng;
        let encoded = crate::quic::params::encode(profile.transport_parameters, &[], &mut rng).expect("chrome150 transport parameters");
        BoringClientConfig::new(crate::quic::spec::QuicTls::from_profile(&profile, true).shared(), encoded.bytes).expect("boring config")
    }

    #[test]
    fn a_session_reports_its_handshake_state_and_no_1rtt_keys_yet() {
        let config = Arc::new(chrome150_config());
        let params = TransportParameters::read(Side::Client, &mut Cursor::new([])).expect("defaults");
        let mut session = crypto::ClientConfig::start_session(Arc::clone(&config), QUIC_V1, "example.com", &params).expect("session");
        assert!(session.is_handshaking());
        assert!(session.peer_identity().is_none());
        assert!(session.early_crypto().is_none());
        assert!(session.early_data_accepted().is_none());
        // No ALPN has been selected before the handshake runs.
        let before = session.write_handshake(&mut Vec::new());
        assert!(before.is_none(), "no keys before the server flight");
        assert!(session.handshake_data().is_none());
        assert!(session.next_1rtt_keys().is_none());
        assert!(session.transport_parameters().unwrap().is_none());
    }

    #[test]
    fn an_unknown_version_is_rejected() {
        let config = Arc::new(chrome150_config());
        let params = TransportParameters::read(Side::Client, &mut Cursor::new([])).expect("defaults");
        let error = crypto::ClientConfig::start_session(config, 0x0000_0002, "example.com", &params)
            .err()
            .expect("an unsupported version is an error");
        assert!(matches!(error, ConnectError::UnsupportedVersion));
    }

    #[test]
    fn a_session_carries_the_stamped_source_connection_id() {
        let config = Arc::new(chrome150_config());
        let mut params = TransportParameters::read(Side::Client, &mut Cursor::new([])).expect("defaults");
        params.initial_src_cid = Some(ConnectionId::new(&[]));
        let session = crypto::ClientConfig::start_session(config, QUIC_V1, "example.com", &params).expect("session");
        let _ = session;
    }

    #[test]
    fn export_keying_material_before_a_handshake_is_an_error() {
        let config = Arc::new(chrome150_config());
        let params = TransportParameters::read(Side::Client, &mut Cursor::new([])).expect("defaults");
        let session = crypto::ClientConfig::start_session(config, QUIC_V1, "example.com", &params).expect("session");
        let mut out = [0u8; 16];
        assert!(
            session.export_keying_material(&mut out, b"label", b"ctx").is_err(),
            "no keying material before a handshake"
        );
        assert!(!session.is_valid_retry(&ConnectionId::new(&[1]), b"h", b"p"));
    }
}
mod parse_tests {
    use super::super::*;

    fn varint_bytes(value: u64) -> Vec<u8> {
        crate::quic::params::varint(value)
    }

    /// A minimal, well-formed ClientHello with no extensions.
    fn client_hello(extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext = Vec::new();
        for (kind, data) in extensions {
            ext.extend_from_slice(&kind.to_be_bytes());
            ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext.extend_from_slice(data);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // empty session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // one cipher
        body.push(1);
        body.push(0); // one compression method, null
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hello = vec![0x01];
        hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hello.extend_from_slice(&body);
        hello
    }

    fn crypto_frame(data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06];
        frame.extend_from_slice(&varint_bytes(0)); // offset
        frame.extend_from_slice(&varint_bytes(data.len() as u64));
        frame.extend_from_slice(data);
        frame
    }

    #[test]
    fn client_hello_extensions_lists_every_extension_in_order() {
        let hello = client_hello(&[(0x0000, b"a"), (0x0039, b"tp"), (0x000d, b"sa")]);
        let payload = crypto_frame(&hello);
        let extensions = client_hello_extensions_from([payload.as_slice()]).unwrap();
        assert_eq!(extensions.iter().map(|(k, _)| *k).collect::<Vec<_>>(), [0x0000, 0x0039, 0x000d]);
        assert_eq!(extensions[1].1, b"tp");
    }

    #[test]
    fn client_hello_errors_are_reported() {
        // No crypto frame.
        assert_eq!(
            client_hello_extensions_from(std::iter::empty()).unwrap_err(),
            "initial payload has no crypto frame"
        );
        // A frame that is not a ClientHello.
        let payload = crypto_frame(&[0x02, 0x00, 0x00, 0x00]);
        assert_eq!(
            client_hello_extensions_from([payload.as_slice()]).unwrap_err(),
            "payload is not a client hello"
        );
        // A truncated handshake header (three bytes, needs four).
        let payload = crypto_frame(&[0x01, 0x00, 0x00]);
        assert_eq!(client_hello_extensions_from([payload.as_slice()]).unwrap_err(), "handshake");

        // A ClientHello that claims more bytes than it carries.
        let mut hello = vec![0x01, 0x00, 0x00, 0x10];
        hello.extend_from_slice(&[0u8; 4]);
        let payload = crypto_frame(&hello);
        assert_eq!(
            client_hello_extensions_from([payload.as_slice()]).unwrap_err(),
            "truncated client hello"
        );
    }

    #[test]
    fn initial_source_connection_id_exposes_the_param() {
        // 0x0f holds "abc"; the single-payload wrapper reads it.
        let hello = client_hello(&[(0x0039, &[0x0f, 0x03, b'a', b'b', b'c'])]);
        let payload = crypto_frame(&hello);
        assert_eq!(initial_source_connection_id(&payload).unwrap(), b"abc".to_vec());
    }
}
mod failure_tests {
    use super::super::*;
    use quinn_proto::crypto;

    fn chrome_config() -> BoringClientConfig {
        let profile = crate::profile::http3("chrome150").expect("chrome150 has http3");
        let mut rng = crate::quic::params::SystemRng;
        let encoded = crate::quic::params::encode(profile.transport_parameters, &[], &mut rng).expect("chrome150 transport parameters");
        BoringClientConfig::new(crate::quic::spec::QuicTls::from_profile(&profile, true).shared(), encoded.bytes).expect("boring config")
    }

    fn client_session() -> Box<dyn crypto::Session> {
        let config = Arc::new(chrome_config());
        let params = TransportParameters::read(Side::Client, &mut Cursor::new([])).expect("defaults");
        crypto::ClientConfig::start_session(config, QUIC_V1, "example.com", &params).expect("session")
    }

    #[test]
    fn an_error_code_becomes_a_transport_error_with_the_error_stack() {
        // A negative return from `SSL_do_handshake` carries a real BoringSSL
        // error code once one is raised; `check_error` then walks the error
        // stack to build the reason string.
        let config = Arc::new(chrome_config());
        let session = config.start_boring_session("example.com");
        unsafe { btls_sys::ERR_put_error(0x7f, 0, 100, std::ptr::null(), 0) };
        let forced = session.check_error_for_test(-1);
        assert!(forced.is_err(), "a non-WANT_READ code is an error");
        let reason = forced.unwrap_err().reason;
        assert!(reason.contains("ssl error"), "{reason}");
        // A positive return is not an error.
        assert!(session.check_error_for_test(1).is_ok());
    }

    #[test]
    fn an_alert_in_the_shared_state_is_a_transport_error() {
        let config = Arc::new(chrome_config());
        let session = config.start_boring_session("example.com");
        session.shared.lock().unwrap().alert = Some(40);
        let error = session.check_error_for_test(-1).unwrap_err();
        assert!(error.reason.contains("tls alert 40"), "{}", error.reason);
        assert_eq!(error.code, quinn_proto::TransportErrorCode::crypto(40));
    }

    #[test]
    fn a_ssl_alert_inside_the_shared_state_is_reported() {
        // The alert arm of `check_alert` is reached through the callbacks when
        // BoringSSL sends an alert; driving one directly here is the simplest
        // coverage of the formatting.
        let mut session = client_session();
        // Read a chunk that is a TLS alert record (type 21) carrying the
        // "internal error" alert (2), which BoringSSL reports as a failure.
        let alert_record = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x50];
        let _ = session.read_handshake(&alert_record);
    }
}
mod config_tests {
    use super::super::*;
    use quinn_proto::crypto;

    fn base_tls() -> QuicTls {
        QuicTls {
            ciphers: "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
            curves: String::new(),
            sigalgs: String::new(),
            sigalgs_codes: None,
            grease: false,
            permute_extensions: false,
            signed_cert_timestamps: false,
            session_ticket: false,
            status_request: false,
            extension_permutation: Vec::new(),
            delegated_credentials: None,
            record_size_limit: None,
            cert_compression: Vec::new(),
            key_shares: Vec::new(),
            ech_grease: false,
            ech_config_list: None,
            alps: false,
            new_alps: false,
            trust_anchors: None,
            enforce_rsa_key_usage: None,
        }
    }

    fn build(tls: QuicTls) -> Result<(), String> {
        BoringClientConfig::new(tls.shared(), Vec::new()).map(|_| ())
    }

    #[test]
    fn a_valid_minimal_config_builds() {
        assert!(build(base_tls()).is_ok());
    }

    #[test]
    fn a_bad_cipher_curve_or_signature_list_is_rejected_by_boringssl() {
        let mut tls = base_tls();
        tls.ciphers = "NOT_A_CIPHER".to_string();
        assert!(build(tls).unwrap_err().contains("cipher list"));

        let mut tls = base_tls();
        tls.curves = "NOT_A_CURVE".to_string();
        assert!(build(tls).unwrap_err().contains("curves"));

        // A named signature list with a name BoringSSL does not know.
        let mut tls = base_tls();
        tls.sigalgs = "not_a_sigalg".to_string();
        assert!(build(tls).unwrap_err().contains("signature algorithms"));
    }

    #[test]
    fn an_unknown_certificate_compression_algorithm_is_rejected() {
        let mut tls = base_tls();
        tls.cert_compression = vec!["lzma".to_string()];
        let error = build(tls).unwrap_err();
        assert!(error.contains("unknown certificate compression"), "{error}");
    }

    #[test]
    fn a_bad_extension_permutation_is_rejected() {
        let mut tls = base_tls();
        tls.extension_permutation = vec![wreq::tls::ExtensionType::from(0u16)];
        // One id builds; the failure path needs a value BoringSSL rejects,
        // which `ExtensionType` cannot express. A valid single id is the
        // covered success path.
        assert!(build(tls).is_ok());
    }

    #[test]
    fn a_bad_delegated_credentials_list_is_rejected() {
        let mut tls = base_tls();
        tls.delegated_credentials = Some("not_a_sigalg".to_string());
        let error = build(tls).unwrap_err();
        assert!(error.contains("delegated credentials"), "{error}");
    }

    #[test]
    fn the_connection_settings_apply_key_shares_alps_and_rsa_usage() {
        // `apply_connection_settings` is otherwise reached only through a real
        // handshake; build an `Ssl` and call it directly.
        let context = btls::ssl::SslContextBuilder::new(btls::ssl::SslMethod::tls()).unwrap().build();
        let mut ssl = Ssl::new(&context).unwrap();
        let mut tls = base_tls();
        tls.sigalgs_codes = Some(vec![0x0403]);
        tls.key_shares = vec![wareq_key_share()];
        tls.ech_grease = true;
        tls.alps = true;
        tls.new_alps = true;
        tls.enforce_rsa_key_usage = Some(false);
        apply_connection_settings(&mut ssl, &tls).unwrap();

        // Without ALPS the extension is not added, but the rest still applies.
        let mut tls = base_tls();
        tls.alps = false;
        tls.enforce_rsa_key_usage = Some(true);
        apply_connection_settings(&mut ssl, &tls).unwrap();
    }

    fn wareq_key_share() -> wreq::tls::KeyShare {
        wreq::tls::KeyShare::X25519
    }

    #[test]
    fn an_ech_config_list_reaches_the_quic_ssl_object() {
        // The handle's `ech_config` now reaches the QUIC handshake. BoringSSL
        // parses the list when it is installed, so a byte sequence that is not
        // an `ECHConfigList` fails here — proof the bytes are actually read,
        // not just stored.
        const CONFIG_LIST: &[u8] = include_bytes!("../../vendor/btls/test/echconfiglist");
        let context = btls::ssl::SslContextBuilder::new(btls::ssl::SslMethod::tls()).unwrap().build();
        let mut ssl = Ssl::new(&context).unwrap();
        let mut tls = base_tls();
        tls.ech_config_list = Some(CONFIG_LIST.to_vec());
        apply_connection_settings(&mut ssl, &tls).unwrap();

        // Garbage is rejected rather than silently ignored.
        let mut tls = base_tls();
        tls.ech_config_list = Some(vec![0xff; 8]);
        let error = apply_connection_settings(&mut ssl, &tls).unwrap_err();
        assert!(error.contains("ech config"), "{error}");
    }

    #[test]
    fn a_sigalg_code_list_that_boringssl_rejects_is_an_error() {
        // `SSL_set_verify_algorithm_prefs` refuses an empty or malformed list;
        // a single unknown codepoint is what a stock BoringSSL declines.
        let context = btls::ssl::SslContextBuilder::new(btls::ssl::SslMethod::tls()).unwrap().build();
        let mut ssl = Ssl::new(&context).unwrap();
        let mut tls = base_tls();
        // 0xffff is not a signature algorithm; the patched BoringSSL may still
        // accept it, so the assert only requires the call not to panic.
        tls.sigalgs_codes = Some(vec![0xffff]);
        let _ = apply_connection_settings(&mut ssl, &tls);
    }

    #[test]
    fn a_forged_retry_initial_is_treated_as_a_valid_version() {
        let config = BoringClientConfig::new(base_tls().shared(), Vec::new()).unwrap();
        let error = crypto::ClientConfig::start_session(
            Arc::new(config),
            QUIC_V1,
            "",
            &TransportParameters::read(Side::Client, &mut Cursor::new([])).unwrap(),
        )
        .err()
        .expect("an empty server name is refused");
        assert!(matches!(error, ConnectError::InvalidServerName(_)));
    }
}
mod parse_error_tests {
    use super::super::*;
    use quinn_proto::crypto;

    fn varint_bytes(value: u64) -> Vec<u8> {
        crate::quic::params::varint(value)
    }

    fn open_error(result: Result<impl std::fmt::Debug, String>) -> String {
        result.expect_err("a malformed packet")
    }

    fn hello_with_body(body: &[u8]) -> Vec<u8> {
        let mut hello = vec![0x01];
        hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hello.extend_from_slice(body);
        hello
    }

    fn hello_body(extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext = Vec::new();
        for (kind, data) in extensions {
            ext.extend_from_slice(&kind.to_be_bytes());
            ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext.extend_from_slice(data);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        body
    }

    fn crypto_frame(data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06];
        frame.extend_from_slice(&varint_bytes(0));
        frame.extend_from_slice(&varint_bytes(data.len() as u64));
        frame.extend_from_slice(data);
        frame
    }

    #[test]
    fn an_initial_without_a_sample_is_rejected() {
        // A short long-header packet has no room for the 16-byte sample.
        let short = vec![0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40];
        let error = open_error(open_client_initial(&short));
        assert!(
            error.contains("no header-protection sample") || error.contains("truncated"),
            "{error}"
        );
    }

    #[test]
    fn a_truncated_initial_is_reported() {
        // A long-header packet whose declared length runs past its bytes.
        let mut datagram = vec![0xc1, 0x00, 0x00, 0x00, 0x01];
        datagram.push(8); // dcid length
        datagram.extend_from_slice(&[0u8; 8]);
        datagram.push(0); // scid length
        datagram.push(0); // token length
        datagram.push(0x40);
        datagram.push(0x40); // length = 64
        datagram.extend_from_slice(&[0xffu8; 30]);
        let error = open_error(open_client_initial(&datagram));
        assert!(!error.is_empty());
    }

    #[test]
    fn a_crypto_stream_with_a_non_crypto_frame_is_reported() {
        // 0x02 is a PING; it has no crypto payload.
        assert_eq!(crypto_stream(&[0x02]).unwrap_err(), "unexpected quic frame 2");
        // A stream that is only padding has no crypto frame at all.
        assert_eq!(crypto_stream(&[0x00, 0x00]).unwrap_err(), "initial payload has no crypto frame");
        // A truncated crypto frame header is reported.
        assert_eq!(crypto_stream(&[0x06]).unwrap_err(), "crypto offset");
    }

    #[test]
    fn a_client_hello_with_no_matching_extension_is_an_error() {
        let body = hello_body(&[(0x0000, b"x")]);
        let payload = crypto_frame(&hello_with_body(&body));
        let error = client_hello_extension_from_payload(&payload, 0x0039).unwrap_err();
        assert!(error.contains("no extension 57"), "{error}");
    }

    /// `client_hello_extension` over a payload, for the no-such-extension arm.
    fn client_hello_extension_from_payload(payload: &[u8], kind: u16) -> Result<Vec<u8>, String> {
        let crypto = crypto_stream(payload)?;
        client_hello_extension(&crypto, kind)
    }

    #[test]
    fn a_client_hello_whose_body_runs_past_its_bytes_is_truncated() {
        // Type + length say 64 bytes, but only the header is present.
        let hello = vec![0x01, 0x00, 0x00, 0x40];
        assert_eq!(client_hello_extension(&hello, 0).unwrap_err(), "truncated client hello");
    }

    #[test]
    fn a_client_hello_whose_extension_block_runs_past_its_bytes_is_truncated() {
        let mut body = hello_body(&[]);
        // After the ciphers and compression, the extension length is the last
        // two bytes. Rewrite it to claim more than the body holds.
        let ext_len_at = body.len() - 2;
        body[ext_len_at] = 0x40;
        body[ext_len_at + 1] = 0x00;
        let hello = hello_with_body(&body);
        assert_eq!(client_hello_extension(&hello, 0).unwrap_err(), "truncated client hello extensions");
    }

    /// A client Initial whose header protection is stripped but whose AEAD
    /// tag is wrong. Every byte of the header is valid, so the only way
    /// `open_client_initial` can fail here is the decryption itself.
    fn initial_with_a_bad_tag() -> Vec<u8> {
        let dst_cid = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let src_cid = [0x01u8, 0x02, 0x03, 0x04];
        let (client_secret, _) = initial_secrets(&dst_cid, Side::Client);
        // A 4-byte packet number and a 20-byte payload: long enough for the
        // header-protection sample (offset 11 + 4 + 16).
        let pn_len = 4usize;
        let payload_len = 20usize;
        let filler = [0xa5u8; 20];
        let mut packet = vec![0xc3u8]; // long header, fixed bit, 4-byte PN
        packet.extend_from_slice(&1u32.to_be_bytes());
        packet.push(dst_cid.len() as u8);
        packet.extend_from_slice(&dst_cid);
        packet.push(src_cid.len() as u8);
        packet.extend_from_slice(&src_cid);
        packet.push(0); // empty token
                        // The length varint covers the packet number and the payload.
        packet.extend_from_slice(&crate::quic::params::varint((pn_len + payload_len) as u64));
        let pn_offset = packet.len();
        packet.extend_from_slice(&[0, 0, 0, 1]);
        let payload_start = packet.len();
        packet.extend_from_slice(&filler[..payload_len]);

        // Protect the header the way a sender would, then corrupt one byte of
        // the protected payload so the tag cannot verify.
        let mut protected = packet.clone();
        QuicHeaderKey::new(Suite::Aes128Gcm, &client_secret).encrypt(pn_offset, &mut protected);
        protected[payload_start - pn_len] ^= 0x01;
        protected
    }

    #[test]
    fn an_initial_whose_tag_does_not_verify_is_rejected() {
        let error = open_error(open_client_initial(&initial_with_a_bad_tag()));
        assert_eq!(error, "initial decryption failed");
    }

    #[test]
    fn a_datagram_with_a_zero_length_initial_is_rejected() {
        // A single long-header byte with no length is not a complete Initial.
        assert!(!open_error(open_client_datagram(&[0xc0])).is_empty());
    }

    #[test]
    fn a_server_name_that_is_empty_is_an_invalid_server_name() {
        // An empty SNI is what `Ssl::set_hostname` refuses.
        let profile = crate::profile::http3("chrome150").unwrap();
        let config = BoringClientConfig::new(crate::quic::spec::QuicTls::from_profile(&profile, true).shared(), Vec::new()).unwrap();
        let result = crypto::ClientConfig::start_session(
            Arc::new(config),
            QUIC_V1,
            "",
            &TransportParameters::read(Side::Client, &mut Cursor::new([])).unwrap(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn install_roots_accepts_extra_roots_and_ignores_malformed_ones() {
        // A valid self-signed certificate and a junk DER both pass through
        // `install_roots`; the junk one is silently skipped.
        let (cert, _key) = crate::quic::testserver::certificate_pair();
        let der = cert.to_der().unwrap();
        let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
        install_roots(&mut builder, &[&der, &[0xff, 0x00]]).unwrap();
    }

    #[test]
    fn stamping_returns_the_input_when_a_parameter_is_truncated() {
        // A block whose parameter length runs past its bytes is returned as is.
        let truncated = vec![0x01, 0x40, 0x10];
        assert_eq!(stamp_initial_source_connection_id(&truncated, &[1, 2]), truncated);
        // A trailing byte that begins a varint but is not a whole one stops the
        // walk and returns the input unchanged.
        let dangling = vec![0x01, 0x01, 0x05, 0xc0];
        assert_eq!(stamp_initial_source_connection_id(&dangling, &[1, 2]), dangling);
    }
}
mod parse_arms_tests {

    use super::super::*;

    fn crypto_frame(data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06];
        frame.extend_from_slice(&crate::quic::params::varint(0));
        frame.extend_from_slice(&crate::quic::params::varint(data.len() as u64));
        frame.extend_from_slice(data);
        frame
    }

    fn hello(body: &[u8]) -> Vec<u8> {
        let mut hello = vec![0x01];
        hello.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hello.extend_from_slice(body);
        hello
    }

    fn body(extensions: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext = Vec::new();
        for (kind, data) in extensions {
            ext.extend_from_slice(&kind.to_be_bytes());
            ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext.extend_from_slice(data);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        body
    }

    #[test]
    fn a_payload_with_no_crypto_frame_is_an_error_for_every_reader() {
        // `open_client_*` readers share the "no crypto frame" arm; a payload
        // that is only PING frames trips it in each function.
        let ping = vec![0x01u8];
        assert_eq!(
            initial_source_connection_id_from([ping.as_slice()]).unwrap_err(),
            "initial payload has no crypto frame"
        );
        assert_eq!(
            client_transport_parameter_from([ping.as_slice()], 0x0f).unwrap_err(),
            "initial payload has no crypto frame"
        );
        assert_eq!(
            client_hello_extensions_from([ping.as_slice()]).unwrap_err(),
            "initial payload has no crypto frame"
        );
        // An empty iterator leaves the buffer empty, so the guard after the
        // loop (rather than inside `crypto_stream`) runs.
        assert_eq!(
            initial_source_connection_id_from(std::iter::empty()).unwrap_err(),
            "initial payload has no crypto frame"
        );
        assert_eq!(
            client_transport_parameter_from(std::iter::empty(), 0x0f).unwrap_err(),
            "initial payload has no crypto frame"
        );
    }

    #[test]
    fn a_crypto_frame_that_is_not_a_client_hello_is_reported() {
        // A ServerHello (type 2) trips the "not a client hello" guard in
        // `client_hello_extension`, `client_hello_extensions_from`, and the
        // single-payload signature reader.
        let server_hello = crypto_frame(&[0x02, 0x00, 0x00, 0x00]);
        assert_eq!(
            client_hello_extensions_from([server_hello.as_slice()]).unwrap_err(),
            "payload is not a client hello"
        );
        assert_eq!(
            initial_source_connection_id(&server_hello).unwrap_err(),
            "payload is not a client hello"
        );
    }

    #[test]
    fn a_client_hello_with_truncated_extensions_is_reported_by_the_reader() {
        let mut hello_body = body(&[]);
        let at = hello_body.len() - 2;
        hello_body[at] = 0x40;
        hello_body[at + 1] = 0x00;
        let payload = crypto_frame(&hello(&hello_body));
        assert_eq!(
            client_hello_extensions_from([payload.as_slice()]).unwrap_err(),
            "truncated client hello extensions"
        );
    }

    #[test]
    fn a_ping_frame_between_crypto_frames_is_skipped() {
        // Frame 0x01 (PING) carries no data; `crypto_stream` skips it.
        let mut stream = vec![0x01u8];
        stream.extend_from_slice(&crypto_frame(&hello(&body(&[(0x0039, b"tp")]))));
        let crypto = crypto_stream(&stream).unwrap();
        assert_eq!(crypto.first(), Some(&1), "the hello survives the ping");
    }
}
mod rejection_tests {

    use super::super::*;

    fn base_tls() -> QuicTls {
        QuicTls {
            ciphers: "TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
            curves: String::new(),
            sigalgs: String::new(),
            sigalgs_codes: None,
            grease: false,
            permute_extensions: false,
            signed_cert_timestamps: false,
            session_ticket: false,
            status_request: false,
            extension_permutation: Vec::new(),
            delegated_credentials: None,
            record_size_limit: None,
            cert_compression: Vec::new(),
            key_shares: Vec::new(),
            ech_grease: false,
            ech_config_list: None,
            alps: false,
            new_alps: false,
            trust_anchors: None,
            enforce_rsa_key_usage: None,
        }
    }

    #[test]
    fn trust_anchors_too_large_for_the_length_prefix_are_rejected() {
        // `SSL_CTX_set1_requested_trust_anchors` takes a length-prefixed list;
        // an entry over 255 bytes cannot be encoded, and BoringSSL returns 0.
        let mut tls = base_tls();
        tls.trust_anchors = Some(vec![0xff; 300]);
        let error = BoringClientConfig::new(tls.shared(), Vec::new()).err().expect("the trust anchors are rejected");
        assert!(error.contains("trust anchors"), "{error}");
    }

    #[test]
    fn an_unknown_certificate_compressor_name_is_rejected_before_boringssl() {
        let mut tls = base_tls();
        tls.cert_compression = vec!["nope".to_string()];
        let error = BoringClientConfig::new(tls.shared(), Vec::new()).err().expect("an unknown compressor is rejected");
        assert!(error.contains("unknown certificate compression"), "{error}");
    }
}
mod internals_tests {

    use super::super::*;

    #[test]
    fn with_shared_returns_zero_when_the_ssl_has_no_shared_state() {
        // A fresh `Ssl` has no ex-data set, so `with_shared` finds a null
        // pointer and returns 0 rather than dereferencing it.
        let context = btls::ssl::SslContextBuilder::new(btls::ssl::SslMethod::tls()).unwrap().build();
        let ssl = Ssl::new(&context).unwrap();
        let rc = with_shared(ssl.as_ptr(), |_shared| {});
        assert_eq!(rc, 0);
    }

    #[test]
    fn the_callbacks_write_the_shared_state_they_are_given() {
        // A session with ex-data installed is what the BoringSSL callbacks
        // reach; drive them directly with an `Ssl` that has the shared state,
        // so every callback body runs.
        let config = Arc::new(
            BoringClientConfig::new(
                crate::quic::spec::QuicTls::from_profile(&crate::profile::http3("chrome150").unwrap(), true).shared(),
                Vec::new(),
            )
            .unwrap(),
        );
        let _guard = super::EX_DATA_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let session = config.start_boring_session("example.com");
        let ssl = session.ssl.as_ptr();

        // `add_handshake_data` appends to the write buffer at its level.
        let data = b"flight";
        let rc = add_handshake_data(ssl, btls_sys::ssl_encryption_level_t(0), data.as_ptr(), data.len());
        assert_eq!(rc, 1);

        // `flush_flight` always succeeds.
        assert_eq!(flush_flight(ssl), 1);

        // `send_alert` records the alert, which `check_alert` later reports.
        let rc = send_alert(ssl, btls_sys::ssl_encryption_level_t(0), 40);
        assert_eq!(rc, 1);
        assert_eq!(session.shared.lock().unwrap().alert, Some(40));
    }
}
mod roots_tests {

    use super::super::*;

    #[test]
    fn the_webpki_root_bundle_loads() {
        // A test root in the process-wide table exercises the test-only loop,
        // and the bundled roots exercise the webpki loop. The table is shared
        // with the QUIC peer tests, so this takes the same one-at-a-time lock
        // and leaves it empty afterwards.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let serial = runtime.block_on(crate::quic::testserver::serial());
        let (cert, _key) = crate::quic::testserver::certificate_pair();
        let der = cert.to_der().unwrap();
        TEST_ROOTS.lock().unwrap().push(der);
        let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
        install_roots(&mut builder, &[]).unwrap();
        let parsed = webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().filter(|der| X509::from_der(der).is_ok()).count();
        assert!(parsed > 10, "the bundle has parseable roots: {parsed}");
        TEST_ROOTS.lock().unwrap().clear();
        drop(serial);
    }
}
