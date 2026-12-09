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

/// Build the policy that records every hop into `log`, stops after `limit`
/// hops, and, when `safe`, refuses a target on a private/loopback address.
pub(crate) fn policy(log: Arc<Mutex<Vec<String>>>, limit: usize, safe: bool) -> wreq::redirect::Policy {
    wreq::redirect::Policy::custom(move |attempt| {
        if let Some(previous) = attempt.previous.last() {
            log.lock().expect("redirect history").push(policy::redirect_history_line(attempt.status.as_u16(), &previous.to_string()));
        }
        if attempt.previous.len() > limit {
            return attempt.error("too many redirects");
        }
        if safe && redirect_target_blocked(&attempt.uri) {
            return attempt.error("redirect address is blocked");
        }
        attempt.follow()
    })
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
