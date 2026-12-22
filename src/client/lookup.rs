//! The lookup and resolver accessors on a client handle.
//!
//! HTTP/1.1 and HTTP/2 reach the origin through wreq's connector, which asks
//! this client's resolver. HTTP/3 does not: it takes an explicit `addr`, so a
//! caller that must resolve `addr` itself (the C ABI does) has to ask this
//! resolver for the same answer the request path would produce. A redirect
//! guard has the same need. Keeping those accessors together here leaves the
//! client's request-building code in `client.rs`.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::dns::PolicyResolver;
use wreq::dns::Resolve;

use super::Client;

impl Client {
    /// Resolve `host` with the resolver this client installed, and return the
    /// addresses that resolver produced.
    ///
    /// A delegated proxy yields no addresses and does not call the system
    /// resolver. A local SOCKS proxy returns the system lookup.
    pub fn lookup_origin(&self, host: &str) -> Vec<SocketAddr> {
        let resolving = self.resolver.resolve(host.into());
        let drive = move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("dns runtime");
            match runtime.block_on(resolving) {
                Ok(addrs) => addrs.collect(),
                Err(_) => Vec::new(),
            }
        };
        // `getaddrinfo` runs on a tokio runtime. A caller that is already on
        // one cannot start a second runtime on the same thread.
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|scope| scope.spawn(drive).join().expect("dns thread"))
        } else {
            drive()
        }
    }

    /// The same lookup as [`Self::lookup_origin`], driven from a caller that is
    /// already inside a runtime.
    ///
    /// HTTP/3 sends its initial flight from inside the handle's runtime, so it
    /// cannot call the blocking form without nesting a runtime. This returns
    /// the empty list on a resolver error, the same way the blocking form does.
    pub async fn lookup_origin_async(&self, host: &str) -> Vec<SocketAddr> {
        match self.resolver.resolve(host.into()).await {
            Ok(addresses) => addresses.collect(),
            Err(_) => Vec::new(),
        }
    }

    /// The resolver this client connects through, so a caller that classifies a
    /// redirect target (`follow_safe`) asks the same resolver the connection
    /// will use, not the system one.
    pub fn resolver(&self) -> Arc<PolicyResolver> {
        Arc::clone(&self.resolver)
    }
}
