//! The redirect policy a session installs, and the state a derived client
//! shares with it.
//!
//! A followed redirect needs three decisions: how long the chain may get, an
//! optional refusal of a private/loopback target (`follow_safe`), and a log the
//! session reports as `CURLINFO_REDIRECT_HISTORY`. Keeping all three here lets
//! the builder and the per-request policy in the C ABI apply the same rules.

use std::net::ToSocketAddrs;
use std::sync::{Arc, Mutex};

use crate::cookies::ChangeLog;
use crate::dns::PolicyResolver;
use crate::policy;

/// State a derived client shares with the handle it was made from.
///
/// A per-request `dns`/`doh_url`/client certificate needs a second connector,
/// but it must keep the handle's cookies and redirect log.
/// [`Client::shares`](crate::Client::shares) takes this from a built client and
/// [`ClientBuilder::shares`](crate::ClientBuilder::shares) installs it.
#[derive(Clone)]
pub struct ClientShares {
    pub(crate) cookies: Arc<ChangeLog>,
    pub(crate) redirects: Arc<Mutex<Vec<String>>>,
}

/// Whether a redirect target points at a private or loopback address, so a
/// `follow_safe` policy can refuse it. Public so a per-request policy in the C
/// ABI applies the same classification.
pub fn redirect_target_blocked(uri: &wreq::Uri) -> bool {
    let Some(host) = uri.host() else {
        return false;
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return policy::redirect_address_blocked(ip);
    }
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 });
    match (host, port).to_socket_addrs() {
        Ok(addresses) => addresses.map(|address| address.ip()).any(policy::redirect_address_blocked),
        Err(_) => false,
    }
}

/// The same classification, but resolved through the client's own resolver.
///
/// [`redirect_target_blocked`] asks the system resolver. A handle that was built
/// with `dns=` or `doh_url=` does not use the system resolver for the request it
/// actually sends, so the two can disagree: a redirect to a name the custom
/// resolver maps onto a private address would be classified against whatever the
/// system resolver answers, and the connection would then go to the private
/// address the guard was supposed to refuse. `follow_safe` is a security
/// property, not a convenience, so the decision has to come from the same
/// resolver the connector uses.
///
/// The lookup runs on a small blocking helper, because the redirect policy is a
/// synchronous closure and the resolver is async. A name the resolver cannot
/// resolve is treated as not blocked, matching [`redirect_target_blocked`]: the
/// connection that follows fails on its own, and reporting it as "blocked" would
/// mislabel a DNS failure as a policy refusal.
pub fn redirect_target_blocked_for(uri: &wreq::Uri, resolver: &Arc<PolicyResolver>) -> bool {
    let Some(host) = uri.host() else {
        return false;
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return policy::redirect_address_blocked(ip);
    }
    let addresses = crate::dns::resolve_blocking(resolver, host);
    addresses.iter().map(|address| address.ip()).any(policy::redirect_address_blocked)
}

/// [`policy`], but the `safe` check resolves through `resolver` instead of the
/// system resolver.
pub(crate) fn policy_with_resolver(
    log: Arc<Mutex<Vec<String>>>,
    limit: usize,
    safe: bool,
    resolver: Arc<PolicyResolver>,
) -> wreq::redirect::Policy {
    wreq::redirect::Policy::custom(move |attempt| {
        if let Some(previous) = attempt.previous.last() {
            log.lock().expect("redirect history").push(policy::redirect_history_line(attempt.status.as_u16(), &previous.to_string()));
        }
        if attempt.previous.len() > limit {
            return attempt.error("too many redirects");
        }
        if safe && redirect_target_blocked_for(&attempt.uri, &resolver) {
            return attempt.error("redirect address is blocked");
        }
        attempt.follow()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::SocketAddr;

    fn resolver(servers: Vec<SocketAddr>) -> Arc<PolicyResolver> {
        Arc::new(PolicyResolver::with_dns(false, None, servers, None, false, None))
    }

    #[test]
    fn follow_safe_classifies_through_the_clients_resolver() {
        // A DNS server that maps `evil.test` onto a private address, and that
        // never answers for anything else. The system resolver knows nothing
        // about `evil.test`, so `redirect_target_blocked` cannot see the block;
        // the resolver-aware form must.
        let server = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp bind");
        // A bounded wait: if the resolver-aware path ever stops sending its
        // query, this fails the test after five seconds instead of hanging the
        // suite forever waiting on a socket that will never see a datagram.
        server.set_read_timeout(Some(std::time::Duration::from_secs(5))).expect("read timeout");
        let address = server.local_addr().expect("udp address");
        let handle = std::thread::spawn(move || {
            // One query, one answer: A 10.0.0.5 for whatever name was asked.
            let mut buffer = [0u8; 512];
            let mut got = None;
            // The test's resolver asks A first; answer that one and let the
            // AAAA query time out (the resolver's own timeout ends it).
            for _ in 0..1 {
                let (length, peer) = match server.recv_from(&mut buffer) {
                    Ok(pair) => pair,
                    Err(_) => return,
                };
                let mut reply = buffer[..length].to_vec();
                // Header: same id, QR=1, QD=1, AN=1.
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[6] = 0x00;
                reply[7] = 0x01;
                // Append an answer with a compression pointer to the question.
                let mut answer = Vec::new();
                answer.extend_from_slice(&[0xc0, 0x0c]); // name -> offset 12
                answer.extend_from_slice(&[0x00, 0x01]); // TYPE A
                answer.extend_from_slice(&[0x00, 0x01]); // CLASS IN
                answer.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c]); // TTL
                answer.extend_from_slice(&[0x00, 0x04]); // RDLENGTH
                answer.extend_from_slice(&[10, 0, 0, 5]);
                reply.extend_from_slice(&answer);
                got = server.send_to(&reply, peer).ok();
            }
            let _ = got;
        });
        // Tiny DNS TTL so the resolver's own cache cannot outlive the test.
        let resolver = resolver(vec![address]);
        let evil = wreq::Uri::from_static("http://evil.test/x");
        // The system resolver cannot classify it, and it is not a literal IP.
        assert!(!redirect_target_blocked(&evil), "the system resolver has no answer for evil.test");
        assert!(
            redirect_target_blocked_for(&evil, &resolver),
            "the client's resolver maps it onto 10.0.0.5"
        );
        let _ = handle.join();
    }

    #[test]
    fn resolve_blocking_covers_both_thread_modes_and_a_missing_answer() {
        // Outside a runtime: the inline path. `localhost` resolves, so the
        // successful `Ok(addresses) => collect` arm runs.
        let direct = resolver(Vec::new());
        let addrs = crate::dns::resolve_blocking(&direct, "localhost");
        assert!(addrs.iter().any(|address| address.ip().is_loopback()));
        // A name the resolver cannot answer is an empty list, the `Err`
        // arm of the inner `block_on`.
        let none = crate::dns::resolve_blocking(&direct, "no-such-host.invalid");
        assert!(none.is_empty());
        // Inside a runtime: `resolve_blocking` itself takes the scoped-thread
        // path (it sees a current handle), so the nested-runtime-free branch
        // runs. The thread is joined by the function under test, not by the
        // test.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let direct = resolver(Vec::new());
        let inside = runtime.block_on(async { crate::dns::resolve_blocking(&direct, "localhost") });
        assert!(inside.iter().any(|address| address.ip().is_loopback()));
    }

    #[test]
    fn a_uri_without_a_host_is_never_blocked() {
        // A relative URI has no host to classify, so the guard says "not
        // blocked"; the connection itself fails on the bad URL.
        let relative = wreq::Uri::from_static("/only-a-path");
        assert!(!redirect_target_blocked_for(&relative, &resolver(Vec::new())));
    }

    #[test]
    fn a_literal_private_address_is_blocked_without_a_lookup() {
        // The literal-IP fast path does not need the resolver at all; this is
        // what keeps a `follow_safe` check from paying a DNS exchange for the
        // common case.
        let private = wreq::Uri::from_static("http://10.1.2.3/x");
        assert!(redirect_target_blocked_for(&private, &resolver(Vec::new())));
        let public = wreq::Uri::from_static("https://8.8.8.8/x");
        assert!(!redirect_target_blocked_for(&public, &resolver(Vec::new())));
    }
}
