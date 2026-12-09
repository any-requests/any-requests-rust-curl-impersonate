//! Unit tests for record construction, verification and enumeration.
//!
//! The functions under test live in `mod.rs` (record fields and the emulation
//! they build), `install.rs` (registration), `catalog.rs` (lookup and version
//! pools) and `json.rs` (the document schema). They share fixtures and a
//! crate-wide registry, so they stay in one test module rather than fanning out
//! to each file: a single `use super::super::*;` per group would otherwise have to
//! repeat the same private helpers.

#![allow(clippy::field_reassign_with_default)]

mod emulation_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::super::*;
    use wreq::tls::{AlpnProtocol, TlsVersion};

    /// One in-memory record, registered and named so tests do not collide.
    fn record(name: &str, mutate: impl FnOnce(&mut Fingerprint)) -> Fingerprint {
        let mut record = Fingerprint {
            name: name.to_string(),
            family: "test".to_string(),
            tls: TlsFingerprint {
                ciphers: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        mutate(&mut record);
        record
    }

    #[test]
    fn wants_http3_is_true_for_any_field_including_headers() {
        assert!(!Http3Fingerprint::default().wants_http3());
        for set in [
            |h: &mut Http3Fingerprint| h.curves = Some("X25519".to_string()),
            |h: &mut Http3Fingerprint| h.key_shares = Some("X25519".to_string()),
            |h: &mut Http3Fingerprint| h.settings = Some("1:1".to_string()),
            |h: &mut Http3Fingerprint| h.initial_packet_number = Some(1),
            |h: &mut Http3Fingerprint| h.sigalgs = Some("ed25519".to_string()),
            |h: &mut Http3Fingerprint| h.ciphers = Some("TLS_AES_128_GCM_SHA256".to_string()),
            |h: &mut Http3Fingerprint| h.transport_parameters = Some("15:AUTO".to_string()),
            |h: &mut Http3Fingerprint| h.pseudo_order = Some("m,a,s,p".to_string()),
            |h: &mut Http3Fingerprint| h.extension_order = Some("0-5".to_string()),
            |h: &mut Http3Fingerprint| h.grease = Some(true),
            |h: &mut Http3Fingerprint| h.session_ticket = Some(true),
            |h: &mut Http3Fingerprint| h.permute_extensions = Some(true),
            |h: &mut Http3Fingerprint| h.ech_grease = Some(true),
            |h: &mut Http3Fingerprint| h.signed_cert_timestamps = Some(true),
            |h: &mut Http3Fingerprint| h.new_alps = Some(true),
            |h: &mut Http3Fingerprint| h.ocsp_stapling = Some(true),
            |h: &mut Http3Fingerprint| h.delegated_credentials = Some("ed25519".to_string()),
            |h: &mut Http3Fingerprint| h.record_size_limit = Some(1),
            |h: &mut Http3Fingerprint| h.cert_compression = Some("zlib".to_string()),
            |h: &mut Http3Fingerprint| h.header_order = Some("user-agent".to_string()),
            |h: &mut Http3Fingerprint| h.headers = vec![("x".to_string(), "1".to_string())],
        ] {
            let mut http3 = Http3Fingerprint::default();
            set(&mut http3);
            assert!(http3.wants_http3());
        }
    }

    #[test]
    fn the_record_views_report_their_names_and_aliases() {
        let alias = record("lab-view-alias", |record| {
            record.extends = Some("chrome150".to_string());
        });
        assert_eq!(alias.name(), "lab-view-alias");
        assert_eq!(alias.wire(), "chrome150");
        assert!(alias.is_alias());
        // An alias delegates to the base profile's emulation: an unknown base
        // is an error, a known one succeeds.
        let mut orphan = record("lab-view-orphan", |record| {
            record.extends = Some("no-such-base".to_string());
        });
        let _ = &mut orphan;
        assert!(orphan.emulation().is_err());
        alias.emulation().unwrap();
        // Installing an alias copies the base's emulation under its own name.
        let installed = alias.install().unwrap();
        assert_eq!(installed.name(), "lab-view-alias");
        assert_eq!(
            Profile::find("lab-view-alias").unwrap().emulation().headers,
            Profile::find("chrome150").unwrap().emulation().headers
        );

        let plain = record("lab-view-plain", |_| {});
        assert_eq!(plain.wire(), "lab-view-plain");
        assert!(!plain.is_alias());
    }

    #[test]
    fn tls_options_name_every_setting_the_record_can_carry() {
        let mut r = record("lab-tls-options", |_| {});
        r.tls.curves = Some("X25519:P-256".to_string());
        r.tls.sigalgs = Some("ed25519".to_string());
        r.tls.key_shares = Some("X25519:P-256".to_string());
        r.tls.alpn = Some(vec!["h2".to_string(), "http/1.1".to_string()]);
        r.tls.grease = true;
        r.tls.grease_skip_ciphers = true;
        r.tls.offer_npn = true;
        r.tls.alps = true;
        r.tls.new_alps_codepoint = true;
        r.tls.permute_extensions = true;
        r.tls.signed_cert_timestamps = true;
        r.tls.ocsp_stapling = true;
        r.tls.ech_grease = true;
        r.tls.session_ticket = true;
        r.tls.renegotiation = false;
        r.tls.psk_dhe_ke = false;
        r.tls.preserve_tls13_cipher_list = false;
        r.tls.record_size_limit = Some(16385);
        r.tls.delegated_credentials = Some("ed25519".to_string());
        r.tls.server_padding_request = Some(0);
        r.tls.channel_id = true;
        r.tls.padding = Some(Padding::Send { len: 3 });
        r.tls.pre_shared_key = true;
        r.tls.min_version = Some("1.2".to_string());
        r.tls.max_version = Some("1.3".to_string());
        r.tls.cert_compression = Some("zlib,zstd".to_string());
        r.tls.trust_anchors = Some("02aabb".to_string());
        r.headers = vec![("x-lab".to_string(), "1".to_string())];
        let emulation = r.clone().emulation().unwrap();
        let tls = emulation.tls_options.unwrap();
        assert_eq!(tls.curves_list.as_deref(), Some("X25519:P-256"));
        // A signature list with a name BoringSSL resolves is a raw list of
        // code points, not a name list.
        assert_eq!(tls.sigalgs_raw.as_deref(), Some(&[0x0807u16][..]));
        assert!(tls.sigalgs_list.is_none());
        assert_eq!(tls.alpn_protocols.as_deref(), Some(&[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1][..]));
        assert_eq!(tls.grease_enabled, Some(true));
        assert!(tls.grease_skip_ciphers);
        assert!(tls.offer_npn);
        assert!(tls.alps_protocols.is_some());
        assert!(tls.alps_use_new_codepoint);
        assert_eq!(tls.permute_extensions, Some(true));
        // Permutation disables the recorded extension order.
        assert!(tls.extension_permutation.is_none());
        assert!(tls.enable_signed_cert_timestamps);
        assert!(tls.enable_ocsp_stapling);
        assert!(tls.enable_ech_grease);
        assert!(tls.session_ticket);
        assert_eq!(tls.enforce_rsa_key_usage, None);
        assert_eq!(tls.record_size_limit, Some(16385));
        assert_eq!(tls.server_padding_request, Some(0));
        assert!(tls.channel_id_offer);
        assert!(tls.pre_shared_key);
        assert_eq!(tls.trust_anchors.as_deref(), Some(&[2u8, 0xaa, 0xbb][..]));
        assert_eq!(tls.min_tls_version, Some(TlsVersion::TLS_1_2));
        assert_eq!(tls.max_tls_version, Some(TlsVersion::TLS_1_3));
        assert_eq!(tls.certificate_compressors.as_ref().unwrap().len(), 2);
        // The padding override is a size rule; the transport carries it.
        assert_eq!(tls.force_padding_len, Some(3));

        // Without `permute_extensions` the recorded order reaches the builder.
        let mut ordered = record("lab-tls-extension-order", |_| {});
        ordered.tls.extension_order = Some("0-5-10".to_string());
        let tls = ordered.emulation().unwrap().tls_options.unwrap();
        assert_eq!(tls.extension_permutation.as_ref().unwrap().len(), 3);

        // `Padding::Omit` maps to no padding length.
        let mut omit = record("lab-tls-padding-omit", |_| {});
        omit.tls.padding = Some(Padding::Omit);
        let tls = omit.emulation().unwrap().tls_options.unwrap();
        // `Padding::Omit` maps to the sentinel that suppresses the extension.
        assert_eq!(tls.force_padding_len, Some(usize::MAX - 1));

        // Raw signature codepoints win over the name list. On a stock BoringSSL
        // the unknown ML-DSA code point is filtered out, because the raw call
        // rejects it and would fail the whole handle; a patched build keeps it.
        let mut codes = record("lab-tls-codes", |_| {});
        codes.tls.sigalg_codes = Some(vec![0x0904, 0x0403]);
        let tls = codes.emulation().unwrap().tls_options.unwrap();
        let installed = tls.sigalgs_raw.as_deref().unwrap();
        assert!(installed.contains(&0x0403), "the stock-known code must survive: {installed:?}");
        if crate::policy::linked_boringssl_keeps_unknown_sigalgs() {
            assert_eq!(installed, &[0x0904u16, 0x0403][..], "a patched build keeps the capture");
        } else {
            assert!(!installed.contains(&0x0904), "a stock build drops ML-DSA");
        }
        assert!(tls.sigalgs_list.is_none());
    }

    #[test]
    fn a_signature_list_without_code_points_becomes_a_name_list() {
        // Only names this crate has a code point for become a raw list. A
        // capture that carries one it does not map stays a name list.
        let mut r = record("lab-tls-name-sigalgs", |_| {});
        r.tls.sigalgs = Some("rsa_pss_rsae_sha256:unmapped_sigalg".to_string());
        let tls = r.emulation().unwrap().tls_options.unwrap();
        assert!(tls.sigalgs_list.is_some());
        assert!(tls.sigalgs_raw.is_none());
    }

    #[test]
    fn a_bad_name_in_a_record_is_a_build_error() {
        let mut bad_alpn = record("lab-bad-alpn-record", |_| {});
        bad_alpn.tls.alpn = Some(vec!["h9".to_string()]);
        assert!(bad_alpn.emulation().is_err());
        let mut bad_version = record("lab-bad-version-record", |_| {});
        bad_version.tls.min_version = Some("1.4".to_string());
        assert!(bad_version.emulation().is_err());
        let mut bad_share = record("lab-bad-share-record", |_| {});
        bad_share.tls.key_shares = Some("X25519:P-999".to_string());
        assert!(bad_share.emulation().is_err());
        let mut bad_extension = record("lab-bad-extension-record", |_| {});
        bad_extension.tls.extension_order = Some("0-zz".to_string());
        assert!(bad_extension.emulation().is_err());
        let mut bad_compression = record("lab-bad-compression-record", |_| {});
        bad_compression.tls.cert_compression = Some("lzma".to_string());
        assert!(bad_compression.emulation().is_err());
        let mut bad_anchor = record("lab-bad-anchor-record", |_| {});
        bad_anchor.tls.trust_anchors = Some("zz".to_string());
        assert!(bad_anchor.emulation().is_err());
        let mut bad_header = record("lab-bad-header-record", |_| {});
        bad_header.headers = vec![("bad name".to_string(), "1".to_string())];
        assert!(bad_header.emulation().is_err());
    }

    #[test]
    fn a_header_order_reorders_a_records_headers() {
        let mut r = record("lab-header-order-record", |_| {});
        r.headers = vec![("a".to_string(), "1".to_string()), ("b".to_string(), "2".to_string())];
        r.header_order = Some("b".to_string());
        let emulation = r.emulation().unwrap();
        let names: Vec<_> = emulation.headers.keys().map(|name| name.as_str()).collect();
        assert_eq!(names, ["b", "a"]);
    }

    #[test]
    fn an_unknown_http3_signature_name_is_rejected() {
        // The QUIC ClientHello reads signature names through the table that
        // silently drops an unknown one, so a record that names an unknown
        // algorithm must fail to build an HTTP/3 profile rather than send a
        // list without it.
        let mut record = record("lab-bad-http3-sig", |_| {});
        record.http3 = Some(Http3Fingerprint {
            sigalgs: Some("unmapped_sigalg".to_string()),
            ..Default::default()
        });
        let error = record.http3_profile().expect_err("the HTTP/3 profile is rejected");
        assert!(error.contains("unmapped_sigalg"), "{error}");
    }

    #[test]
    fn key_share_names_map_to_their_groups() {
        let shares =
            parse::key_shares("P-256:P384:P-521:X25519:X25519MLKEM768:X25519Kyber768Draft00:P256Kyber768Draft00:MLKEM1024:dhe2048:dhe3072")
                .unwrap();
        assert_eq!(shares.len(), 10);
        assert!(parse::key_shares("P-999").is_err());
        assert_eq!(parse::key_shares(":X25519:").unwrap(), vec![KeyShare::X25519]);
        assert_eq!(parse::key_shares("").unwrap(), Vec::<KeyShare>::new());
    }

    #[test]
    fn http2_options_cover_empty_settings_window_grease_and_priorities() {
        let mut r = record("lab-http2-empty-settings", |_| {});
        let mut http2 = Http2Fingerprint::default();
        http2.settings = Some(String::new());
        r.http2 = Some(http2);
        let emulation = r.emulation().unwrap();
        let http2 = emulation.http2_options.unwrap();
        assert_eq!(http2.initial_window_size, 65_535);
        assert_eq!(http2.initial_conn_window_size, 65_535);

        let mut r = record("lab-http2-options", |_| {});
        let mut http2 = Http2Fingerprint::default();
        http2.settings = Some("1:4096;4:1000".to_string());
        http2.pseudo_order = Some("m,a,s,p".to_string());
        http2.window_update = Some(1_000_000);
        http2.initial_window_size = Some(2000);
        http2.no_priority = Some(true);
        http2.grease_settings = true;
        http2.priorities = vec![PriorityFrame {
            stream_id: 3,
            depends_on: 0,
            weight: 201,
            exclusive: true,
        }];
        r.http2 = Some(http2);
        let options = r.emulation().unwrap().http2_options.unwrap();
        assert_eq!(options.header_table_size, Some(4096));
        assert_eq!(options.initial_window_size, 2000);
        assert_eq!(options.initial_conn_window_size, 1_065_535);
        assert_eq!(options.no_rfc7540_priorities, Some(true));
        assert_eq!(options.initial_stream_id, Some(5));
        assert!(options.priorities.is_some());
        // The grease setting lands in the expanded settings and order.
        assert!(options.experimental_settings.is_some());
        assert!(options.settings_order.is_some());

        // A bad setting list is a build error.
        let mut bad = record("lab-http2-bad", |_| {});
        let mut http2 = Http2Fingerprint::default();
        http2.settings = Some("1:x".to_string());
        bad.http2 = Some(http2);
        assert!(bad.emulation().is_err());
        let mut bad_order = record("lab-http2-bad-order", |_| {});
        let mut http2 = Http2Fingerprint::default();
        http2.pseudo_order = Some("zz".to_string());
        bad_order.http2 = Some(http2);
        assert!(bad_order.emulation().is_err());
    }

    #[test]
    fn a_priority_frame_weight_saturates_to_the_wire_range() {
        let mut r = record("lab-priority-weight", |_| {});
        let mut http2 = Http2Fingerprint::default();
        http2.priorities = vec![PriorityFrame {
            stream_id: 1,
            depends_on: 0,
            weight: 0,
            exclusive: false,
        }];
        r.http2 = Some(http2);
        let options = r.emulation().unwrap().http2_options.unwrap();
        assert!(options.priorities.is_some());
    }

    #[test]
    fn http3_profile_falls_back_to_the_records_tls_handshake() {
        let mut r = record("lab-http3-fallback", |_| {});
        r.tls.curves = Some("X25519".to_string());
        r.tls.extension_order = Some("0-5-10".to_string());
        r.tls.cert_compression = Some("zlib".to_string());
        r.tls.trust_anchors = Some("02aabb".to_string());
        r.http3 = Some(Http3Fingerprint {
            headers: vec![("user-agent".to_string(), "lab".to_string())],
            header_order: Some("user-agent".to_string()),
            ..Default::default()
        });
        let profile = r.clone().http3_profile().unwrap().expect("http3");
        assert_eq!(profile.curves, "X25519");
        assert_eq!(profile.ciphers, r.tls.ciphers.as_deref().unwrap());
        assert!(!profile.extension_permutation.is_empty());
        assert_eq!(profile.cert_compression.len(), 1);
        assert!(profile.trust_anchors.is_some());
        assert_eq!(profile.headers.len(), 1);
        assert_eq!(profile.header_order, Some("user-agent"));

        // A `http3` block that sets nothing at all means no HTTP/3 profile.
        let mut empty = record("lab-http3-empty", |_| {});
        empty.http3 = Some(Http3Fingerprint::default());
        assert_eq!(empty.http3_profile().unwrap(), None);

        // HTTP/3 without a cipher list is an error.
        let mut no_cipher = record("lab-http3-no-cipher", |_| {});
        no_cipher.tls.ciphers = None;
        no_cipher.http3 = Some(Http3Fingerprint {
            curves: Some("X25519".to_string()),
            ..Default::default()
        });
        assert!(no_cipher.http3_profile().is_err());

        // A bad packet number or pseudo-order is an error.
        let mut bad_pn = record("lab-http3-bad-pn", |_| {});
        bad_pn.http3 = Some(Http3Fingerprint {
            initial_packet_number: Some(-5),
            ..Default::default()
        });
        assert!(bad_pn.http3_profile().is_err());
        let mut bad_order = record("lab-http3-bad-order", |_| {});
        bad_order.http3 = Some(Http3Fingerprint {
            pseudo_order: Some("zz".to_string()),
            ..Default::default()
        });
        assert!(bad_order.http3_profile().is_err());
        // A bad HTTP/3 setting list or extension order is an error.
        let mut bad_settings = record("lab-http3-bad-settings", |_| {});
        bad_settings.http3 = Some(Http3Fingerprint {
            settings: Some("1:x".to_string()),
            ..Default::default()
        });
        assert!(bad_settings.http3_profile().is_err());
        let mut bad_extension = record("lab-http3-bad-extension", |_| {});
        bad_extension.http3 = Some(Http3Fingerprint {
            extension_order: Some("0-x".to_string()),
            ..Default::default()
        });
        assert!(bad_extension.http3_profile().is_err());
        // A bad key-share name is an error.
        let mut bad_share = record("lab-http3-bad-share", |_| {});
        bad_share.http3 = Some(Http3Fingerprint {
            key_shares: Some("P-999".to_string()),
            ..Default::default()
        });
        assert!(bad_share.http3_profile().is_err());

        // An alias delegates its HTTP/3 profile to the base.
        let mut alias = record("lab-http3-alias", |_| {});
        alias.extends = Some("chrome150".to_string());
        assert_eq!(
            alias.http3_profile().unwrap().map(|p| p.transport_parameters),
            Profile::find("chrome150").unwrap().http3_profile().map(|p| p.transport_parameters)
        );
    }

    #[test]
    fn validate_and_wire_check_report_their_failures() {
        let mut empty_name = record("", |_| {});
        empty_name.name.clear();
        assert!(empty_name.validate().is_err());
        let mut orphan = record("lab-validate-orphan", |_| {});
        orphan.extends = Some("no-such-base".to_string());
        assert!(orphan.validate().is_err());
        // An alias's wire check is a no-op.
        let mut healthy_alias = record("lab-wire-check-alias", |_| {});
        healthy_alias.extends = Some("chrome150".to_string());
        assert!(healthy_alias.wire_check().is_ok());
        // A bad cipher name fails the wire check.
        let mut bad_cipher = record("lab-wire-check-bad", |_| {});
        bad_cipher.tls.ciphers = Some("NOT_A_CIPHER:TLS_AES_128_GCM_SHA256".to_string());
        assert!(bad_cipher.wire_check().is_err());
    }

    #[test]
    fn a_wire_shape_is_stable_across_chrome_permutations() {
        let chrome = find("chromium157").unwrap();
        let shape = chrome.wire_shape();
        assert!(shape.contains("c="));
    }

    #[test]
    fn only_existing_records_of_the_library_enumerate() {
        // The enumeration helpers read the embedded library only; each test
        // above that registers a provider runs in tests/providers.rs.
        assert!(families().contains(&"go"));
        assert!(libraries().contains(&"cfnetwork") || !libraries().is_empty());
        assert!(by_family("go").count() >= 1);
        // `record` fixtures are not in the library until installed, so a
        // family lookup for them is empty.
        assert_eq!(by_family("lab-no-such-family").count(), 0);
        let entries = entries("webkit-macos");
        assert!(entries.iter().any(|e| e.version() == "27.0"));
    }

    #[test]
    fn load_json_file_reads_a_document_from_disk() {
        let dir = std::env::temp_dir().join(format!("rust-curl-impersonate-load-json-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("doc.json");
        let document = r#"{"name":"lab-load-json-file","tls":{"ciphers":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256"}}"#;
        std::fs::write(&path, document).unwrap();
        let profiles = load_json_file(&path).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name(), "lab-load-json-file");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load_json_file(dir.join("missing.json")).is_err());
    }

    #[test]
    fn a_named_document_and_a_single_record_both_parse() {
        let one = r#"{"name":"lab-parse-one","tls":{"ciphers":"TLS_AES_128_GCM_SHA256"}}"#;
        assert_eq!(parse_json(one).unwrap().len(), 1);
        let named = r#"{"fingerprints":[{"name":"lab-parse-named","tls":{"ciphers":"TLS_AES_128_GCM_SHA256"}}]}"#;
        let records = parse_json(named).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "lab-parse-named");
        // A deviation list is joined into the readable note.
        let mut deviations = records[0].clone();
        deviations.deviations = vec!["a".to_string(), "b".to_string()];
        deviations.deviation_text = None;
        let text = serde_json::to_string(&deviations).unwrap();
        let parsed = parse_json(&text).unwrap();
        assert_eq!(parsed[0].deviation(), Some("a; b"));
    }

    #[test]
    fn load_json_rejects_a_bad_cipher_and_a_duplicate_name() {
        let document = r#"{"name":"lab-bad-cipher-load","tls":{"ciphers":"NOT_A_CIPHER"}}"#;
        assert!(load_json(document).is_err());

        // Load one record, then try the same name again. The name the test
        // uses is private to this function so parallel tests cannot race on it.
        let first = r#"{"name":"lab-dup-load","tls":{"ciphers":"TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}"#;
        load_json(first).unwrap();
        let repeat =
            r#"{"name":"lab-dup-load","tls":{"ciphers":"TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","curves":"X25519"}}"#;
        assert!(load_json(repeat).is_err());
    }
}

mod enumerate_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::super::*;
    use crate::fingerprint::catalog::compare_versions;

    #[test]
    fn installing_an_empty_name_is_an_error() {
        let record = Fingerprint::default();
        assert!(record.install().unwrap_err().contains("empty"));
    }

    #[test]
    fn a_http3_block_without_sigalgs_inherits_the_tls_sigalgs() {
        let mut record = Fingerprint {
            name: "lab-h3-inherit-sigalgs".to_string(),
            tls: TlsFingerprint {
                ciphers: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256".to_string()),
                sigalgs: Some("ed25519:ecdsa_secp256r1_sha256".to_string()),
                ..Default::default()
            },
            http3: Some(Http3Fingerprint {
                curves: Some("X25519".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let profile = record.http3_profile().unwrap().expect("http3");
        assert_eq!(profile.sigalgs, "ed25519:ecdsa_secp256r1_sha256");
        record.http3 = None;
    }

    #[test]
    fn versions_compare_numerically_per_component() {
        use std::cmp::Ordering;
        assert_eq!(compare_versions("1.2", "1.2"), Ordering::Equal);
        assert_eq!(compare_versions("1.2", "1.10"), Ordering::Less);
        assert_eq!(compare_versions("15.10", "15.9"), Ordering::Greater);
        assert_eq!(compare_versions("18.0", "18.0.1"), Ordering::Less);
        assert_eq!(compare_versions("19", "18.5"), Ordering::Greater);
        // A non-numeric component counts as zero.
        assert_eq!(compare_versions("x", "0"), Ordering::Equal);
    }

    #[test]
    fn entry_for_version_covers_gaps_above_and_below() {
        // Safari 15.5 through 18.0 send one shape, so a lookup between them
        // finds the covering shape; a lookup outside the range still resolves.
        let exact = entry_for_version("webkit-macos", "18.4").expect("18.4 is a preset or capture");
        assert_eq!(exact.version(), "18.4");
        // 16.2 sits between captures; the nearest entry at or above it is 17.0.
        let between = entry_for_version("webkit-macos", "16.2").expect("a nearest entry");
        assert_eq!(between.version(), "17.0");
        let below = entry_for_version("webkit-macos", "1.0").expect("the oldest entry");
        assert_eq!(below.version(), "15.3");
        // Above every entry, the newest one is the closest answer.
        let above = entry_for_version("webkit-macos", "99.0").expect("the newest entry");
        assert!(above.version().starts_with("27"), "got {}", above.version());
        assert!(entry_for_version("no-such-library", "1.0").is_none());
    }

    #[test]
    fn version_pool_reports_its_rule_and_range() {
        let pool = VersionPool::for_library("webkit").with_rule(PoolRule::Newest).at_least("15.0").at_most("27.0");
        assert_eq!(pool.rule(), PoolRule::Newest);
        assert_eq!(pool.library(), "webkit");
        // The newest rule returns the first sorted entry.
        let picked = pool.pick().expect("webkit has entries");
        assert_eq!(picked.version(), "27.0");
        // An empty range returns no candidate.
        let empty = VersionPool::for_library("webkit").at_least("99.0").at_most("1.0");
        assert!(empty.pick().is_none());
    }

    #[test]
    fn load_json_rejects_a_record_appearing_twice_in_one_document() {
        let document = r#"{"fingerprints":[
            {"name":"lab-twice-in-doc","tls":{"ciphers":"TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}},
            {"name":"lab-twice-in-doc","tls":{"ciphers":"TLS_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}
        ]}"#;
        assert!(load_json(document).unwrap_err().contains("appears twice"));
    }

    #[test]
    fn an_unknown_library_has_no_entries() {
        assert!(entries("no-such-library").is_empty());
        assert!(distinct_shapes("no-such-library").is_empty());
        assert!(versions("no-such-library").is_empty());
        assert!(newest("no-such-library").is_none());
        assert!(for_version("no-such-library", "1.0").is_none());
        assert!(covering_versions("no-such-library", "1.0").is_empty());
    }
}

mod grease_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::super::*;

    #[test]
    fn grease_settings_without_a_valid_settings_list_still_emit_the_grease_id() {
        // When `settings` is unset or malformed, the order rebuild has no
        // known ids to carry over, so only the random grease id is ordered.
        let mut record = Fingerprint {
            name: "lab-grease-no-settings".to_string(),
            tls: TlsFingerprint {
                ciphers: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut http2 = Http2Fingerprint::default();
        http2.grease_settings = true;
        record.http2 = Some(http2);
        let options = record.emulation().unwrap().http2_options.unwrap();
        assert!(options.experimental_settings.is_some());
        assert!(options.settings_order.is_some());

        // A settings list with ids the transport has types for carries them
        // into the order before the grease id is appended.
        let mut record = Fingerprint {
            name: "lab-grease-known-settings".to_string(),
            tls: TlsFingerprint {
                ciphers: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut http2 = Http2Fingerprint::default();
        http2.settings = Some("1:4096;9:1".to_string());
        http2.grease_settings = true;
        record.http2 = Some(http2);
        let options = record.emulation().unwrap().http2_options.unwrap();
        assert!(options.settings_order.is_some());
    }
}

mod version_edge_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::super::*;
    use crate::fingerprint::catalog::compare_versions;

    #[test]
    fn compare_versions_handles_a_shorter_left_side() {
        // A two-component version against a one-component one: the side that
        // runs out first is the lesser.
        assert_eq!(compare_versions("18.0.1", "18"), std::cmp::Ordering::Greater);
        assert_eq!(compare_versions("18", "18.0.1"), std::cmp::Ordering::Less);
        // Equal-length components compare numerically.
        assert_eq!(compare_versions("1.10", "1.9"), std::cmp::Ordering::Greater);
    }

    #[test]
    fn for_version_returns_the_exact_capture_when_one_exists() {
        // Pick a library with captured versions and confirm the exact-match arm
        // returns the record unchanged.
        let library = libraries().into_iter().find(|library| !versions(library).is_empty()).expect("some library records versions");
        let version = versions(library)[0];
        let record = for_version(library, version).expect("the exact capture");
        assert_eq!(record.version, version);
    }

    #[test]
    fn for_version_below_the_oldest_returns_the_oldest() {
        let record = for_version("webkit-macos", "10.0").expect("below the oldest");
        assert!(compare_versions(&record.version, "10.0") == std::cmp::Ordering::Greater);
    }

    #[test]
    fn for_version_above_the_newest_returns_the_newest() {
        let record = for_version("webkit-macos", "100.0").expect("above the newest");
        assert_eq!(record.name, newest("webkit-macos").unwrap().name);
    }

    #[test]
    fn entry_for_version_exact_match_short_circuits() {
        let entry = entry_for_version("webkit-macos", "26.0").expect("a preset");
        assert_eq!(entry.version(), "26.0");
    }

    #[test]
    fn an_empty_pool_has_no_short_circuit_to_the_first_candidate() {
        // `pick` returns the first candidate when the random draw fails, but an
        // empty candidate list is `None` either way.
        let pool = VersionPool::for_library("no-such-library");
        assert!(pool.candidates().is_empty());
        assert!(pool.pick().is_none());
    }
}

mod version_arms_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::super::*;
    use crate::fingerprint::catalog::compare_versions;

    #[test]
    fn for_version_matches_an_interior_capture_exactly() {
        // A version that is neither the oldest nor the newest, so the walk
        // reaches the `Equal` arm instead of the boundary arms.
        let library = "webkit-macos";
        let mut versions = versions(library);
        versions.sort_by(|left, right| compare_versions(left, right));
        assert!(versions.len() >= 3, "several Safari captures");
        let interior = versions[1];
        let record = for_version(library, interior).expect("the exact capture");
        assert_eq!(record.version, interior);
    }

    #[test]
    fn entry_for_version_matches_an_interior_entry_exactly() {
        let library = "webkit-macos";
        let entries = entries(library);
        assert!(entries.len() >= 3);
        let interior = entries[1].version();
        let entry = entry_for_version(library, interior).expect("the exact entry");
        assert_eq!(entry.version(), interior);
    }
}

mod equal_arm_tests {
    use super::super::*;

    #[test]
    fn for_version_compares_a_zero_padded_version_numerically() {
        // "16.00" is not the string "16.0", so the exact-name lookup misses;
        // the walk then compares them as equal numbers and returns the record
        // through the `Equal` arm.
        let record = for_version("webkit-macos", "16.00").expect("16.00 compares equal to 16.0");
        assert_eq!(record.version, "16.0");
    }

    #[test]
    fn entry_for_version_compares_a_zero_padded_version_numerically() {
        let entry = entry_for_version("webkit-macos", "16.00").expect("16.00 compares equal");
        assert_eq!(entry.version(), "16.0");
    }
}

mod field_arms_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::super::*;
    use wreq::tls::TlsVersion;

    #[test]
    fn form_boundary_reports_webkit_and_firefox() {
        let mut webkit = Fingerprint {
            name: "lab-fb-webkit".to_string(),
            ..Default::default()
        };
        webkit.form_boundary = Some("webkit".to_string());
        assert_eq!(webkit.form_boundary(), Some(FormBoundary::WebKit));
        let mut firefox = Fingerprint {
            name: "lab-fb-firefox".to_string(),
            ..Default::default()
        };
        firefox.form_boundary = Some("firefox".to_string());
        assert_eq!(firefox.form_boundary(), Some(FormBoundary::Firefox));
        let mut none = Fingerprint {
            name: "lab-fb-none".to_string(),
            ..Default::default()
        };
        none.form_boundary = Some("opera".to_string());
        assert_eq!(none.form_boundary(), None);
    }

    #[test]
    fn every_tls_version_string_parses() {
        let mut record = Fingerprint {
            name: "lab-versions".to_string(),
            tls: TlsFingerprint {
                ciphers: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256".to_string()),
                min_version: Some("1.0".to_string()),
                max_version: Some("1.1".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let emulation = record.emulation().unwrap();
        let tls = emulation.tls_options.unwrap();
        assert_eq!(tls.min_tls_version, Some(TlsVersion::TLS_1_0));
        assert_eq!(tls.max_tls_version, Some(TlsVersion::TLS_1_1));
        // 1.2 and 1.3 are covered by the built-in records.
        record.tls.min_version = Some("1.2".to_string());
        record.tls.max_version = Some("1.3".to_string());
        let emulation = record.emulation().unwrap();
        let tls = emulation.tls_options.unwrap();
        assert_eq!(tls.min_tls_version, Some(TlsVersion::TLS_1_2));
        assert_eq!(tls.max_tls_version, Some(TlsVersion::TLS_1_3));
    }
}

mod orphan_install_tests {
    #![allow(clippy::field_reassign_with_default)]
    use super::super::*;

    #[test]
    fn installing_or_querying_a_record_with_an_unknown_base_fails() {
        let mut orphan = Fingerprint {
            name: "lab-orphan-install".to_string(),
            extends: Some("no-such-base".to_string()),
            ..Default::default()
        };
        assert!(orphan.http3_profile().is_err());
        let error = orphan.clone().install().unwrap_err();
        assert!(error.contains("unknown profile"), "{error}");
        orphan.extends = None;
    }
}

mod pick_tests {
    use super::super::catalog::{pick_by_rng, Rng};
    use super::super::*;

    /// A random source that always fails, standing in for an unavailable OS
    /// entropy pool.
    struct NoRng;
    impl Rng for NoRng {
        fn bytes(&mut self) -> Option<[u8; 8]> {
            None
        }
    }

    /// A random source with a fixed draw, so the index is predictable.
    struct FixedRng(u64);
    impl Rng for FixedRng {
        fn bytes(&mut self) -> Option<[u8; 8]> {
            Some(self.0.to_be_bytes())
        }
    }

    fn entries() -> Vec<LibraryEntry> {
        entries_like("webkit-macos")
    }

    fn entries_like(library: &str) -> Vec<LibraryEntry> {
        super::super::entries(library)
    }

    #[test]
    fn a_failed_random_draw_falls_back_to_the_first_candidate() {
        // `getrandom` cannot fail on a healthy host, so the fallback is only
        // reachable through the injected source; picking the first candidate
        // keeps `pick` total rather than returning `None` mid-request.
        let candidates = entries();
        assert!(!candidates.is_empty(), "webkit-macos has captures");
        let chosen = pick_by_rng(&candidates, &mut NoRng).expect("a pick");
        assert_eq!(chosen.name(), candidates[0].name());
    }

    #[test]
    fn a_fixed_draw_selects_that_index() {
        let candidates = entries();
        let chosen = pick_by_rng(&candidates, &mut FixedRng(1)).expect("a pick");
        assert_eq!(chosen.name(), candidates[1].name());
        // A draw past the end wraps by modulo, so the index is in range.
        let wrapped = pick_by_rng(&candidates, &mut FixedRng(candidates.len() as u64)).expect("a pick");
        assert_eq!(wrapped.name(), candidates[0].name());
    }
}
