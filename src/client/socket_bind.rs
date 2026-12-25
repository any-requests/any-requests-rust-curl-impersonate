//! The source-address and read-bound setters of a [`super::ClientBuilder`].
//!
//! They are one job — where outbound sockets leave from and how long a
//! stalled read may wait — and live apart from the builder's transport
//! setters so neither file carries the other's lines.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::ClientBuilder;

impl ClientBuilder {
    /// Bound each gap while reading the response (wreq's `read_timeout`): a
    /// stalled body, not a slow total.
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = Some(timeout);
        self
    }

    /// Bind outbound sockets to this source address before connecting
    /// (curl's `CURLOPT_INTERFACE` when it names an address). A v4 address
    /// binds v4 sockets, a v6 address v6; the QUIC UDP socket binds to it too.
    pub fn local_address(mut self, address: IpAddr) -> Self {
        self.local_addresses = match address {
            IpAddr::V4(v4) => (Some(v4), None),
            IpAddr::V6(v6) => (None, Some(v6)),
        };
        self
    }

    /// Bind each address family to its own source address, so a name resolving
    /// to both families connects from the caller's v4 and v6 addresses.
    pub fn local_addresses(mut self, ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>) -> Self {
        self.local_addresses = (ipv4, ipv6);
        self
    }
}
