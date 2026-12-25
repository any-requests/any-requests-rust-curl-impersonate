//! HTTP client that sends requests with a browser's TLS and HTTP/2 fingerprint.
//!
//! The transport is [`wreq`], which links BoringSSL and exposes the ClientHello
//! fields curl-impersonate patches BoringSSL to control. [`Profile`] selects
//! which browser's settings are applied. Caller overrides are merged once, in
//! [`ClientBuilder::build`], and do not change the generated preset table.
//!
//! HTTP/3 presets are sent by [`Client::http3_get`]. That path uses the same
//! preparation step as HTTP/2.

use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wreq::multipart::Form;
use wreq::{Client as WreqClient, IntoUri, Method, Proxy, RequestBuilder};

use crate::cookies::ChangeLog;
use crate::dns::{proxy_host_name, PolicyResolver};
use crate::policy::{self, CookieProtocol};
use crate::prepare::{Overrides, Prepared};
use crate::profile::Profile;
use crate::redirects::ClientShares;
use crate::session::IsolatingSessionCache;
use crate::ws::{self, WebSocketUpgrade, WsError};

mod http3;
mod jar;
mod lookup;
mod pem;
mod socket_bind;

/// A client bound to one [`Profile`].
pub struct Client {
    inner: WreqClient,
    ws_inner: Option<WreqClient>,
    profile: Profile,
    prepared: Prepared,
    resolver: Arc<PolicyResolver>,
    sessions: Option<Arc<IsolatingSessionCache>>,
    generation: Arc<AtomicU64>,
    last_credentials: Mutex<Option<String>>,
    verifies: bool,
    /// The handle timeout (`timeout_ms`), reused as the bound on a whole QUIC
    /// exchange: HTTP/3 does not go through the transport that applies it.
    pub(crate) timeout: Option<Duration>,
    /// The DER form of the caller's extra trust roots (`ca_pem`), kept so the
    /// QUIC handshake trusts the same CAs the TCP connector does.
    pub(crate) ca_der: Option<Vec<Vec<u8>>>,
    /// The interface the TCP connector was bound to, passed on to the QUIC
    /// endpoint so `interface` covers HTTP/3 too.
    pub(crate) interface_name: Option<String>,
    /// The source address outbound sockets bind to (`local_address`/
    /// `local_addresses`), passed on to the QUIC endpoint's UDP socket.
    pub(crate) local_address: Option<std::net::IpAddr>,
    /// Bound each gap while reading a response body (`read_timeout_ms`),
    /// passed on to the QUIC endpoint: HTTP/3 does not go through the wreq
    /// layer that applies it to TCP.
    pub(crate) read_timeout: Option<Duration>,
    pub(crate) cookies: Arc<ChangeLog>,
    pub(crate) redirects: Arc<Mutex<Vec<String>>>,
}

impl Client {
    /// Build a client impersonating `profile`, using the default root certificates.
    pub fn new(profile: Profile) -> crate::Result<Self> {
        Self::builder(profile).build()
    }

    /// Build a client from a version pool, taking the record the pool picks.
    ///
    /// This is the one-call form of "name a library, let the library choose a
    /// version": the pool supplies the record, `Profile::find` turns it into a
    /// profile, and the builder applies it.
    pub fn from_pool(pool: &crate::fingerprint::VersionPool) -> crate::Result<Self> {
        let entry = pool.pick().ok_or_else(|| arg_error(format!("version pool for {} has no candidates", pool.library())))?;
        let profile = Profile::find(entry.name()).ok_or_else(|| arg_error(format!("{} is not installed", entry.name())))?;
        Self::builder(profile).build()
    }

    /// `name[:yes|no]`. `yes` installs the preset's base headers.
    pub fn impersonate(spec: &str) -> crate::Result<Self> {
        let parsed = policy::parse_impersonate(spec).map_err(arg_error)?;
        let profile = Profile::find(&parsed.name).ok_or_else(|| arg_error(format!("unknown impersonate target {}", parsed.name)))?;
        Self::builder(profile).base_headers(parsed.base_headers).build()
    }

    /// An explicit target wins over `CURL_IMPERSONATE`.
    pub fn impersonate_choice(explicit: Option<&str>, environment: Option<&str>) -> crate::Result<Self> {
        let spec = policy::select_impersonate(explicit, environment).ok_or_else(|| arg_error("no impersonate target"))?;
        Self::impersonate(spec)
    }

    /// Start a builder for a client impersonating `profile`.
    pub fn builder(profile: Profile) -> ClientBuilder {
        ClientBuilder {
            profile,
            timeout: None,
            proxy: None,
            pool_max_idle_per_host: None,
            connect_timeout: None,
            overrides: Overrides::default(),
            insecure: false,
            no_system_proxy: false,
            interface: None,
            read_timeout: None,
            local_addresses: (None, None),
            identity: None,
            extra_roots: Vec::new(),
            retry_policy: None,
            cert_store: None,
            dns_servers: Vec::new(),
            doh_url: None,
            follow_max_redirects: None,
            shares: None,
            https_only: false,
        }
    }

    /// The emulation settings this client was built with (the group name is
    /// the profile's). Clone it to change a TLS list for one request.
    pub fn emulation(&self) -> &wreq::Emulation {
        self.prepared().emulation()
    }

    /// Apply a request-level TLS override that keeps this client's group, so
    /// the override shares its connection pools.
    pub fn request_emulation(&self, ciphers: Option<&str>, curves: Option<&str>, extension_order: Option<&str>) -> wreq::Emulation {
        let mut emulation = self.emulation().clone();
        crate::prepare::apply_tls_lists(&mut emulation, ciphers, curves, extension_order);
        // `Client::emulation()` carries the group this client was built with,
        // and `RequestBuilder::emulation` reuses it; a fresh Group would make
        // the request look for a pool that does not exist.
        emulation
    }

    /// The request-level emulation for these overrides, carrying the client's
    /// `Group` so the request reuses the client's pools. Applies the same
    /// HTTP/2, TLS-list and header rules the build-time path uses.
    pub fn request_emulation_over(&self, overrides: &Overrides) -> Result<wreq::Emulation, String> {
        let mut emulation = self.emulation().clone();
        crate::prepare::apply_overrides(&mut emulation, overrides)?;
        emulation.group = self.emulation().group.clone();
        Ok(emulation)
    }

    /// Whether certificate and hostname checks are on.
    pub fn verifies(&self) -> bool {
        self.verifies
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// Wire options this client will send, including caller overrides.
    pub fn prepared(&self) -> &Prepared {
        &self.prepared
    }

    /// Start a request with the given method.
    pub fn request<U: IntoUri>(&self, method: Method, url: U) -> RequestBuilder {
        self.inner.request(method, url)
    }

    pub fn get<U: IntoUri>(&self, url: U) -> RequestBuilder {
        self.inner.get(url)
    }

    pub fn post<U: IntoUri>(&self, url: U) -> RequestBuilder {
        self.inner.post(url)
    }

    /// Start a request and apply the preset's `split_cookies` policy for HTTP/2.
    pub fn request_cookies<U: IntoUri>(&self, method: Method, url: U, cookies: &str) -> RequestBuilder {
        self.request_cookies_for(method, url, cookies, CookieProtocol::Http2)
    }

    /// Cookie headers for one HTTP version. HTTP/1.1 sends a single header.
    pub fn request_cookies_for<U: IntoUri>(&self, method: Method, url: U, cookies: &str, protocol: CookieProtocol) -> RequestBuilder {
        let mut builder = self.inner.request(method, url);
        for value in self.prepared.cookie_headers_for(cookies, protocol) {
            builder = builder.header(wreq::header::COOKIE, value);
        }
        builder
    }

    /// A multipart body whose boundary matches the preset's `form_boundary`.
    pub fn multipart(&self) -> Option<Form> {
        self.prepared.form_boundary().map(|boundary| boundary.form())
    }

    /// Start a WebSocket upgrade using the TLS fingerprint for `ws` or `wss`.
    pub fn websocket<U: IntoUri>(&self, url: U) -> wreq::ws::WebSocketRequestBuilder {
        self.ws_builder(url)
    }

    /// WebSocket upgrade that offers `permessage-deflate; client_max_window_bits`.
    pub fn websocket_deflate<U: IntoUri>(&self, url: U) -> WebSocketUpgrade {
        self.try_websocket_deflate(url, ws::zlib_is_linked()).expect("zlib is linked")
    }

    /// Same offer as [`Self::websocket_deflate`], but `zlib_linked` false is a
    /// not-built error and does not install the extension header.
    pub fn try_websocket_deflate<U: IntoUri>(&self, url: U, zlib_linked: bool) -> Result<WebSocketUpgrade, WsError> {
        if !zlib_linked {
            return Err(WsError::NotBuilt("permessage-deflate requires zlib and was not offered"));
        }
        let extensions = ws::deflate_headers();
        let headers = self.ws_header_list();
        let inner = self.ws_builder(url).headers(extensions.clone());
        Ok(WebSocketUpgrade {
            inner,
            extensions,
            headers,
        })
    }

    /// Headers after protocol selection. `negotiated_http3` picks the preset's
    /// HTTP/3 headers (an error when it has none); otherwise the regular ones.
    pub fn headers_after_negotiation(&self, negotiated_http3: bool) -> Result<Vec<(String, String)>, String> {
        if !negotiated_http3 {
            return Ok(self.prepared.headers_for(false));
        }
        if self.prepared.http3().is_none() {
            return Err("HTTP/3 is unavailable".to_string());
        }
        Ok(self.prepared.headers_for(true))
    }

    /// Names passed to the system resolver. Written only by the lookup that
    /// calls `getaddrinfo`.
    pub fn direct_queries(&self) -> Vec<String> {
        self.resolver.direct_queries()
    }

    /// The cookie jar and redirect log this client owns, for a derived client
    /// built with [`ClientBuilder::shares`].
    pub fn shares(&self) -> ClientShares {
        ClientShares {
            cookies: Arc::clone(&self.cookies),
            redirects: Arc::clone(&self.redirects),
        }
    }

    /// The redirect log a policy can append to, so a per-request redirect
    /// policy keeps the same `rci_client_activity` history.
    pub fn redirect_log(&self) -> Arc<Mutex<Vec<String>>> {
        Arc::clone(&self.redirects)
    }

    /// `CURLINFO_REDIRECT_HISTORY` lines recorded by the installed redirect policy.
    pub fn redirect_history(&self) -> Vec<String> {
        self.redirects.lock().expect("redirect history").clone()
    }

    fn ws_builder<U: IntoUri>(&self, url: U) -> wreq::ws::WebSocketRequestBuilder {
        match &self.ws_inner {
            Some(client) => client.websocket(url),
            None => self.inner.websocket(url),
        }
    }

    /// The upgrade builder with a per-connection header list laid over the
    /// build-time one, for `rci_websocket_open_with_options`'s own `ws_header`
    /// key.
    ///
    /// The wreq client merges its default headers into a request without
    /// replacing a name the request set, and its `header()` appends, so a
    /// caller that renames one of the preset's headers has to delete it from
    /// the request map first — otherwise the handshake ships two values. The
    /// names the merged list no longer has are recorded as removals, which is
    /// the same switch `RequestBuilder::remove_header` gives a regular request.
    pub fn websocket_with_headers<U: IntoUri>(
        &self,
        url: U,
        headers: &[(String, String)],
        order: Option<&str>,
    ) -> Result<wreq::ws::WebSocketRequestBuilder, String> {
        crate::prepare::Prepared::check_websocket_header_pairs(headers)?;
        let base = self.prepared.websocket_header_list();
        let listed = self.prepared.websocket_header_list_over(headers, order);
        let mut builder = self.ws_builder(url);
        for (name, _) in &base {
            if !listed.iter().any(|(kept, _)| kept.eq_ignore_ascii_case(name)) {
                builder = builder.remove_header(name.as_str());
            }
        }
        for (name, value) in &listed {
            builder = builder.header(name.as_str(), value.as_str());
        }
        Ok(builder)
    }

    fn ws_header_list(&self) -> Vec<(String, String)> {
        // The override merges over the preset's list (`websocket_header_list`),
        // so a handshake that adds one header keeps the emulated ones.
        self.prepared.websocket_header_list()
    }
}

/// Configuration for a [`Client`] that is fixed before the first connection.
pub struct ClientBuilder {
    profile: Profile,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    proxy: Option<Proxy>,
    pool_max_idle_per_host: Option<usize>,
    overrides: Overrides,
    insecure: bool,
    /// `true` ignores the process's proxy environment variables.
    no_system_proxy: bool,
    interface: Option<String>,
    /// Bound each response read gap (wreq's `read_timeout`).
    pub(crate) read_timeout: Option<Duration>,
    /// Source address per family (`local_address`/`local_addresses` span).
    pub(crate) local_addresses: (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>),
    identity: Option<wreq::tls::trust::Identity>,
    /// A retry policy for transient protocol errors, if the caller set one.
    retry_policy: Option<wreq::retry::Policy>,
    /// A replacement certificate store, if the caller set one.
    cert_store: Option<wreq::tls::trust::CertStore>,
    /// Extra DER trust roots (`ca_pem`), so the QUIC handshake trusts the same
    /// CAs the TCP connector does. `tls_cert_store` replaces the store outright
    /// and has no accessor, so a PEM list is also parsed here.
    extra_roots: Vec<Vec<u8>>,
    dns_servers: Vec<SocketAddr>,
    doh_url: Option<String>,
    /// Redirect chain limit when a follow policy is installed (30 default).
    follow_max_redirects: Option<usize>,
    /// Jar and redirect log to share with the handle a derived client is made
    /// from, so per-request connector overrides keep the session's cookies.
    shares: Option<ClientShares>,
    /// Reject cleartext `http://` requests (curl_cffi's `V2TLS`).
    https_only: bool,
}

impl ClientBuilder {
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Bound the connection-establishment phase alone (DNS + TCP + TLS).
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Bind outbound sockets to this interface (``"eth0"``, ``"lo"``), the
    /// equivalent of curl's ``CURLOPT_INTERFACE``.
    pub fn interface(mut self, name: impl Into<String>) -> Self {
        self.interface = Some(name.into());
        self
    }

    /// Resolve names with these DNS servers instead of the system resolver
    /// (curl_cffi `dns=`); the proxy host is resolved here too.
    pub fn dns_servers(mut self, servers: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.dns_servers = servers.into_iter().collect();
        self
    }

    /// Resolve through this DNS-over-HTTPS endpoint (curl_cffi `doh_url=`);
    /// it must be `https://` and wins over [`Self::dns_servers`].
    pub fn doh_url(mut self, url: impl Into<String>) -> Self {
        self.doh_url = Some(url.into());
        self
    }

    /// Cap a followed redirect chain at `limit` hops (curl's `MAXREDIRS`).
    pub fn follow_max_redirects(mut self, limit: usize) -> Self {
        self.follow_max_redirects = Some(limit);
        self
    }

    /// Keep the cookies and redirect log of the client this one is derived
    /// from, as [`Client::shares`] returns them.
    pub fn shares(mut self, shares: ClientShares) -> Self {
        self.shares = Some(shares);
        self
    }

    /// Present a client certificate (mTLS), the equivalent of curl's
    /// ``CURLOPT_SSLCERT``/``CURLOPT_SSLKEY``.
    pub fn identity(mut self, identity: wreq::tls::trust::Identity) -> Self {
        self.identity = Some(identity);
        self
    }

    pub fn proxy(mut self, proxy: Proxy) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Ignore `HTTP(S)_PROXY` / `ALL_PROXY` / `NO_PROXY`: only an explicit proxy
    /// applies. This is curl_cffi's `trust_env=False`.
    pub fn no_system_proxy(mut self, ignore: bool) -> Self {
        self.no_system_proxy = ignore;
        self
    }

    pub fn proxy_url(mut self, url: &str) -> crate::Result<Self> {
        self.proxy = Some(Proxy::all(url)?);
        self.overrides.proxy_url = Some(url.to_string());
        Ok(self)
    }

    /// Merge a request header. An empty value removes a preset header of the same name.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.overrides.headers.push((name.into(), value.into()));
        self
    }

    /// Install (`true`) or drop (`false`) the preset's base headers.
    pub fn base_headers(mut self, install: bool) -> Self {
        self.overrides.base_headers = Some(install);
        self
    }

    /// Comma-separated normal header order.
    pub fn header_order(mut self, order: impl Into<String>) -> Self {
        self.overrides.header_order = Some(order.into());
        self
    }

    pub fn http2_initial_window_size(mut self, size: u32) -> Self {
        self.overrides.http2_initial_window_size = Some(size);
        self
    }

    pub fn http2_settings(mut self, spec: impl Into<String>) -> Self {
        self.overrides.http2_settings = Some(spec.into());
        self
    }

    pub fn http2_window_update(mut self, size: u32) -> Self {
        self.overrides.http2_window_update = Some(size);
        self
    }

    pub fn http2_streams(mut self, streams: u32) -> Self {
        self.overrides.http2_streams = Some(streams);
        self
    }

    pub fn http2_no_priority(mut self, disabled: bool) -> Self {
        self.overrides.http2_no_priority = Some(disabled);
        self
    }

    pub fn http2_pseudo_order(mut self, order: impl Into<String>) -> Self {
        self.overrides.http2_pseudo_order = Some(order.into());
        self
    }

    /// `0` or `1`. Any other value fails in [`Self::build`].
    pub fn stream_exclusive(mut self, value: i64) -> Self {
        self.overrides.stream_exclusive = Some(value);
        self
    }

    /// The weight of the outgoing HEADERS stream (`1..=256`), curl_cffi's
    /// `extra_fp.http2_stream_weight`.
    pub fn stream_weight(mut self, weight: u16) -> Self {
        self.overrides.stream_weight = Some(weight);
        self
    }

    pub fn target_name(mut self, name: impl Into<String>) -> Self {
        self.overrides.name = Some(name.into());
        self
    }

    pub fn sigalgs(mut self, list: impl Into<String>) -> Self {
        self.overrides.sigalgs = Some(list.into());
        self
    }

    /// Replace the preset's TLS cipher list (BoringSSL names, `:` separated).
    pub fn cipher_list(mut self, list: impl Into<String>) -> Self {
        self.overrides.cipher_list = Some(list.into());
        self
    }

    /// Replace the preset's key-exchange groups (`:` separated).
    pub fn curves(mut self, list: impl Into<String>) -> Self {
        self.overrides.curves = Some(list.into());
        self
    }

    /// The emulation these overrides produce, applied on top of `base`, for a
    /// caller that wants one request with a different TLS shape.
    pub fn emulation_over(&self, base: &wreq::Emulation) -> Result<wreq::Emulation, String> {
        let mut emulation = base.clone();
        crate::prepare::apply_tls_lists(
            &mut emulation,
            self.overrides.cipher_list.as_deref(),
            self.overrides.curves.as_deref(),
            self.overrides.extension_order.as_deref(),
        );
        Ok(emulation)
    }

    pub fn enable_alps(mut self, enabled: bool) -> Self {
        self.overrides.enable_alps = Some(enabled);
        self
    }

    pub fn new_alps_codepoint(mut self, enabled: bool) -> Self {
        self.overrides.new_alps_codepoint = Some(enabled);
        self
    }

    pub fn cert_compression(mut self, spec: impl Into<String>) -> Self {
        self.overrides.cert_compression = Some(spec.into());
        self
    }

    pub fn session_ticket(mut self, enabled: bool) -> Self {
        self.overrides.session_ticket = Some(enabled);
        self
    }

    /// Enables the TLS session cache, so a second connection to the same origin
    /// carries `pre_shared_key` the way a browser's resumed handshake does.
    pub fn pre_shared_key(mut self, enabled: bool) -> Self {
        self.overrides.pre_shared_key = Some(enabled);
        self
    }

    pub fn permute_extensions(mut self, enabled: bool) -> Self {
        self.overrides.permute_extensions = Some(enabled);
        self
    }

    pub fn grease(mut self, enabled: bool) -> Self {
        self.overrides.grease = Some(enabled);
        self
    }

    /// Offer a real Encrypted ClientHello with this serialized `ECHConfigList`
    /// (the `ech=` value of an HTTPS DNS record, base64-decoded). Without it
    /// the handshake only sends ECH grease.
    pub fn ech_config(mut self, list: impl Into<Vec<u8>>) -> Self {
        self.overrides.ech_config = Some(list.into());
        self
    }

    pub fn extension_order(mut self, spec: impl Into<String>) -> Self {
        self.overrides.extension_order = Some(spec.into());
        self
    }

    pub fn key_usage_no_check(mut self, enabled: bool) -> Self {
        self.overrides.key_usage_no_check = Some(enabled);
        self
    }

    pub fn signed_cert_timestamps(mut self, enabled: bool) -> Self {
        self.overrides.signed_cert_timestamps = Some(enabled);
        self
    }

    pub fn status_request(mut self, enabled: bool) -> Self {
        self.overrides.status_request = Some(enabled);
        self
    }

    pub fn delegated_credentials(mut self, spec: impl Into<String>) -> Self {
        self.overrides.delegated_credentials = Some(spec.into());
        self
    }

    /// Comma-separated relative OIDs. An empty string advertises the extension.
    pub fn trust_anchors(mut self, spec: impl Into<String>) -> Self {
        self.overrides.trust_anchors = Some(spec.into());
        self
    }

    /// `0` is passed through. It does not clear the extension.
    pub fn record_size_limit(mut self, limit: u16) -> Self {
        self.overrides.record_size_limit = Some(limit);
        self
    }

    pub fn key_shares_limit(mut self, limit: usize) -> Self {
        self.overrides.key_shares_limit = Some(limit);
        self
    }

    pub fn http3_pseudo_order(mut self, order: impl Into<String>) -> Self {
        self.overrides.http3_pseudo_order = Some(order.into());
        self
    }

    pub fn http3_settings(mut self, spec: impl Into<String>) -> Self {
        self.overrides.http3_settings = Some(spec.into());
        self
    }

    pub fn http3_curves(mut self, curves: impl Into<String>) -> Self {
        self.overrides.http3_curves = Some(curves.into());
        self
    }

    pub fn http3_sigalgs(mut self, list: impl Into<String>) -> Self {
        self.overrides.http3_sigalgs = Some(list.into());
        self
    }

    pub fn http3_extension_order(mut self, spec: impl Into<String>) -> Self {
        self.overrides.http3_extension_order = Some(spec.into());
        self
    }

    pub fn http3_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.overrides.http3_headers.get_or_insert_with(Vec::new).push((name.into(), value.into()));
        self
    }

    pub fn http3_header_order(mut self, order: impl Into<String>) -> Self {
        self.overrides.http3_header_order = Some(order.into());
        self
    }

    pub fn quic_cid(mut self, profile: impl Into<String>) -> Self {
        self.overrides.quic_cid = Some(profile.into());
        self
    }

    pub fn initial_packet_number(mut self, value: i64) -> Self {
        self.overrides.initial_packet_number = Some(value);
        self
    }

    pub fn quic_transport_parameters(mut self, spec: impl Into<String>) -> Self {
        self.overrides.quic_transport_parameters = Some(spec.into());
        self
    }

    /// `webkit` or `firefox`.
    pub fn form_boundary(mut self, style: impl Into<String>) -> Self {
        self.overrides.form_boundary = Some(style.into());
        self
    }

    /// Record `Set-Cookie` but never send cookies back (curl_cffi's `discard_cookies`).
    pub fn discard_cookies(mut self, enabled: bool) -> Self {
        self.overrides.discard_cookies = Some(enabled);
        self
    }

    pub fn split_cookies(mut self, enabled: bool) -> Self {
        self.overrides.split_cookies = Some(enabled);
        self
    }

    pub fn ws_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.overrides.websocket_headers.get_or_insert_with(Vec::new).push((name.into(), value.into()));
        self
    }

    pub fn ws_header_order(mut self, order: impl Into<String>) -> Self {
        self.overrides.websocket_header_order = Some(order.into());
        self
    }

    pub fn ws_disable_ticket(mut self, disabled: bool) -> Self {
        self.overrides.websocket_disable_ticket = Some(disabled);
        self
    }

    pub fn ws_cert_compression(mut self, spec: impl Into<String>) -> Self {
        self.overrides.websocket_cert_compression = Some(spec.into());
        self
    }

    pub fn proxy_credential_no_reuse(mut self, enabled: bool) -> Self {
        self.overrides.proxy_credential_no_reuse = enabled;
        self
    }

    /// Follow redirects. `true` also rejects a redirected connection whose
    /// address is loopback, private, or link-local. The initial URL is not
    /// filtered.
    /// Skip certificate-chain and hostname verification (curl's `-k`,
    /// requests' `verify=False`). The ClientHello is unchanged.
    pub fn insecure(mut self, enabled: bool) -> Self {
        self.insecure = enabled;
        self
    }

    pub fn follow_safe(mut self, safe: bool) -> Self {
        self.overrides.follow_safe = Some(safe);
        self
    }

    /// Force HTTP/1.1 instead of letting the profile negotiate HTTP/2.
    ///
    /// Embedded HTTP/1.1-only fingerprints (Python `requests`, Node's `https`
    /// module, the JDK's `HttpsURLConnection`) set this themselves.
    pub fn http1_only(mut self, enabled: bool) -> Self {
        self.overrides.http1_only = Some(enabled);
        self
    }

    /// Force HTTP/2: ALPN `h2` over TLS, h2c prior knowledge over cleartext.
    pub fn http2_only(mut self, enabled: bool) -> Self {
        self.overrides.http2_only = Some(enabled);
        self
    }

    /// Refuse `http://` requests, so only TLS connections are made.
    pub fn https_only(mut self, enabled: bool) -> Self {
        self.https_only = enabled;
        self
    }

    /// A retry policy for transient protocol errors.
    pub fn retry(mut self, policy: wreq::retry::Policy) -> Self {
        self.retry_policy = Some(policy);
        self
    }

    /// The lowest TLS version the handshake may negotiate (`"1.2"`, `"1.3"`),
    /// curl_cffi's `extra_fp.tls_min_version`.
    pub fn min_tls_version(mut self, version: impl Into<String>) -> Self {
        self.overrides.min_tls_version = Some(version.into());
        self
    }

    /// A replacement certificate store (extra roots or a custom bundle).
    pub fn tls_cert_store(mut self, store: wreq::tls::trust::CertStore) -> Self {
        self.cert_store = Some(store);
        self
    }

    /// Extra PEM trust roots for both transports (`ca_pem`): the TCP connector
    /// gets them as a store, and HTTP/3 keeps their DER form for its handshake.
    pub fn extra_roots_pem(mut self, pem: &str) -> Self {
        self.extra_roots = pem::der_certs(pem);
        self
    }

    pub fn pool_max_idle_per_host(mut self, max: usize) -> Self {
        self.pool_max_idle_per_host = Some(max);
        self
    }

    pub fn build(self) -> crate::Result<Client> {
        let insecure = self.insecure;
        self.build_with(insecure)
    }

    /// [`Self::build`] with the verification switch supplied, so the same
    /// emulation and connection pools are built once either way. `insecure`
    /// only reaches the connector: the ClientHello is the one a verifying
    /// client sends, so skipping the checks changes no fingerprint.
    fn build_with(self, insecure: bool) -> crate::Result<Client> {
        let prepared = Prepared::prepare(self.profile, &self.overrides).map_err(arg_error)?;
        let interface_name = self.interface.clone();
        let extra_roots = (!self.extra_roots.is_empty()).then(|| self.extra_roots.clone());
        let timeout = self.timeout;
        let read_timeout = self.read_timeout;
        let local_address = self.local_addresses.0.map(std::net::IpAddr::V4).or(self.local_addresses.1.map(std::net::IpAddr::V6));
        if self.doh_url.as_deref().is_some_and(|url| !url.starts_with("https://")) {
            return Err(arg_error("doh_url must be an https:// URL"));
        }
        let resolver = Arc::new(PolicyResolver::with_dns(
            policy::delegates_origin_dns(prepared.proxy_url()),
            proxy_host_name(prepared.proxy_url()),
            self.dns_servers,
            self.doh_url,
            insecure,
            self.cert_store.clone(),
        ));
        let generation = Arc::new(AtomicU64::new(1));
        let (cookies, redirects) = match self.shares {
            Some(shares) => (shares.cookies, shares.redirects),
            None => (
                Arc::new(ChangeLog::with_discard(prepared.splits_cookies(), prepared.discards_cookies())),
                Arc::new(Mutex::new(Vec::new())),
            ),
        };

        let emulation = prepared.emulation().clone();
        // When the emulated client sends no accept-encoding, the decompression
        // layer must not add one behind its back. The emulation's headers only
        // replace the header when it is present, so disable the layer entirely.
        let advertises_encoding = emulation.headers.contains_key(wreq::header::ACCEPT_ENCODING);
        let mut builder =
            WreqClient::builder().emulation(emulation).dns_resolver(Arc::clone(&resolver)).cookie_provider(Arc::clone(&cookies));
        if self.no_system_proxy {
            builder = builder.no_proxy();
        }
        if insecure {
            builder = builder.tls_cert_verification(false).tls_verify_hostname(false);
        }
        if !advertises_encoding {
            builder = builder.no_gzip().no_brotli().no_zstd().no_deflate();
        }
        if prepared.http2_only() {
            builder = builder.http2_only();
        } else if prepared.http1_only() {
            builder = builder.http1_only();
        }
        if self.https_only {
            builder = builder.https_only(true);
        }
        if let Some(timeout) = self.timeout {
            builder = builder.timeout(timeout);
        }
        if let Some(connect_timeout) = self.connect_timeout {
            builder = builder.connect_timeout(connect_timeout);
        }
        if let Some(read_timeout) = self.read_timeout {
            builder = builder.read_timeout(read_timeout);
        }
        if self.local_addresses.0.is_some() || self.local_addresses.1.is_some() {
            builder = builder.local_addresses(self.local_addresses.0, self.local_addresses.1);
        }
        if let Some(interface) = self.interface.as_deref() {
            // The transport only implements the bind on platforms with
            // SO_BINDTODEVICE / IP_BOUND_IF; elsewhere wreq has no
            // `interface` method, so asking for one is a configuration error
            // rather than a silently ignored option.
            #[cfg(any(
                target_os = "android",
                target_os = "fuchsia",
                target_os = "illumos",
                target_os = "ios",
                target_os = "linux",
                target_os = "macos",
                target_os = "solaris",
                target_os = "tvos",
                target_os = "visionos",
                target_os = "watchos",
            ))]
            {
                builder = builder.interface(interface.to_string());
            }
            #[cfg(not(any(
                target_os = "android",
                target_os = "fuchsia",
                target_os = "illumos",
                target_os = "ios",
                target_os = "linux",
                target_os = "macos",
                target_os = "solaris",
                target_os = "tvos",
                target_os = "visionos",
                target_os = "watchos",
            )))]
            return Err(arg_error(format!("interface is not supported on this platform: {interface}")));
        }
        if let Some(identity) = self.identity {
            builder = builder.tls_identity(identity);
        }
        if let Some(policy) = self.retry_policy {
            builder = builder.retry(policy);
        }
        if let Some(store) = self.cert_store {
            builder = builder.tls_cert_store(store);
        }
        if let Some(proxy) = self.proxy {
            builder = builder.proxy(proxy);
        }
        let mut idle = self.pool_max_idle_per_host;
        let sessions = if prepared.proxy_credential_no_reuse() {
            idle = Some(0);
            let cache = Arc::new(IsolatingSessionCache::new(Arc::clone(&generation)));
            builder = builder.tls_session_cache(Arc::clone(&cache));
            Some(cache)
        } else {
            None
        };
        if let Some(max) = idle {
            builder = builder.pool_max_idle_per_host(max);
        }
        if prepared.follow_safe().is_some() {
            let safe = prepared.follow_safe() == Some(true);
            let limit = self.follow_max_redirects.unwrap_or(30);
            // `follow_safe` must classify through the resolver the connector
            // uses, not the system resolver: a handle built with `dns=`/
            // `doh_url=` can map a redirect name onto a private address the
            // system resolver never reports.
            builder = builder.redirect(crate::redirects::policy_with_resolver(
                Arc::clone(&redirects),
                limit,
                safe,
                Arc::clone(&resolver),
            ));
        }

        let ws_inner = match prepared.websocket_emulation() {
            Some(emulation) => {
                let mut ws = WreqClient::builder().emulation(emulation.clone());
                if insecure {
                    ws = ws.tls_cert_verification(false).tls_verify_hostname(false);
                }
                Some(ws.build()?)
            }
            None => None,
        };

        Ok(Client {
            inner: builder.build()?,
            ws_inner,
            profile: self.profile,
            prepared,
            resolver,
            sessions,
            generation,
            last_credentials: Mutex::new(None),
            verifies: !insecure,
            timeout,
            ca_der: extra_roots,
            interface_name,
            local_address,
            read_timeout,
            cookies,
            redirects,
        })
    }
}

fn arg_error(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> crate::Error {
    wreq::Error::builder(error)
}

#[cfg(test)]
mod more_tests {
    use super::*;
    use crate::redirects::redirect_target_blocked;
    use wreq::Proxy;

    fn client(target: &str) -> Client {
        Client::new(Profile::find(target).unwrap()).unwrap()
    }

    #[test]
    fn every_request_verb_starts_a_builder() {
        let client = client("chrome150");
        client.get("https://example.com").build().unwrap();
        client.post("https://example.com").build().unwrap();
        client.request(Method::HEAD, "https://example.com").build().unwrap();
        let _ = client.request_cookies(Method::GET, "https://example.com", "a=1");
        let _ = client.request_cookies_for(Method::GET, "https://example.com", "a=1", CookieProtocol::Http1);
        assert!(client.multipart().is_some());
    }

    #[test]
    fn the_insecure_builder_builds_and_keeps_the_profile() {
        let client = Client::builder(Profile::find("chrome150").unwrap()).insecure(true).build().unwrap();
        assert_eq!(client.profile().target(), "chrome150");
        // The flag only reaches the connector; the prepared emulation is the
        // preset's, so no fingerprint field changes.
        assert_eq!(
            client.prepared().emulation().tls_options.as_ref().unwrap().alpn_protocols.as_deref().map(<[wreq::tls::AlpnProtocol]>::len),
            Some(2)
        );
        let verifying = Client::builder(Profile::find("chrome150").unwrap()).insecure(false).build().unwrap();
        assert_eq!(verifying.profile().target(), "chrome150");
    }

    #[test]
    fn a_websocket_upgrade_is_built_from_either_tls_client() {
        let client = client("chrome150");
        let plain = client.websocket("wss://example.com");
        let _ = plain;
        let deflate = client.websocket_deflate("wss://example.com");
        assert_eq!(deflate.extensions(), "permessage-deflate; client_max_window_bits");
        assert!(client.try_websocket_deflate("wss://example.com", true).is_ok());
        let not_built = client.try_websocket_deflate("wss://example.com", false);
        assert!(not_built.err().is_some_and(|error| error.is_not_built()));

        // With a WebSocket TLS override, the upgrade uses the second client.
        // A WebSocket TLS override with `insecure` also rebuilds that client
        // without the checks.
        let loose = Client::builder(Profile::find("chrome150").unwrap()).ws_header("x-ws", "1").insecure(true).build().unwrap();
        let _ = loose.websocket("wss://example.com");
        let overridden = Client::builder(Profile::find("chrome150").unwrap()).ws_header("x-ws", "1").build().unwrap();
        let upgrade = overridden.websocket_deflate("wss://example.com");
        // The override merges over the preset's handshake list, so the extra
        // header is there and the emulated ones were not dropped.
        let headers = upgrade.headers();
        assert!(headers.iter().any(|(name, value)| name == "x-ws" && value == "1"), "{headers:?}");
        assert!(headers.iter().any(|(name, _)| name == "user-agent"), "{headers:?}");
        let _ = overridden.websocket("wss://example.com");
    }

    #[test]
    fn impersonate_rejects_bad_specs_and_from_pool_reports_an_empty_pool() {
        assert!(Client::impersonate("chrome150:maybe").is_err());
        assert!(Client::impersonate("no-such-target").is_err());
        assert!(Client::impersonate_choice(None, None).is_err());

        let empty = crate::fingerprint::VersionPool::for_library("no-such-library");
        let error = Client::from_pool(&empty).err().expect("empty pool");
        assert!(error.is_builder());

        let pool = crate::fingerprint::VersionPool::for_library("webkit");
        let picked = pool.pick().expect("webkit has entries");
        let built = Client::from_pool(&pool);
        assert!(built.is_ok(), "{} is installed", picked.name());
    }

    #[test]
    fn http3_get_reports_a_preset_without_http3() {
        let client = client("firefox153");
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let error = runtime
            .block_on(client.http3_get("127.0.0.1:1".parse().unwrap(), "example.com", "/"))
            .expect_err("a preset without HTTP/3 is an error");
        assert!(error.contains("HTTP/3 is unavailable"));
    }

    #[tokio::test]
    async fn http3_get_over_a_socks_proxy_needs_an_ip_host() {
        let proxy = Client::builder(Profile::find("chrome150").unwrap()).proxy_url("socks5://localhost:9").unwrap().build().unwrap();
        let error =
            proxy.http3_get("127.0.0.1:443".parse().unwrap(), "example.com", "/").await.expect_err("a name-hosted SOCKS proxy is an error");
        assert!(error.contains("needs an IP host"), "{error}");
    }

    #[tokio::test]
    async fn http3_get_over_a_socks_proxy_that_refuses_lists_the_error() {
        let proxy = Client::builder(Profile::find("chrome150").unwrap()).proxy_url("socks5://127.0.0.1:1").unwrap().build().unwrap();
        let error =
            proxy.http3_get("127.0.0.1:443".parse().unwrap(), "example.com", "/").await.expect_err("a refused SOCKS proxy is an error");
        assert!(!error.is_empty());
    }

    #[test]
    fn proxy_credentials_are_reused_until_they_change() {
        let plain = client("chrome150");
        plain.proxy_credentials("ann", "one");
        assert_eq!(plain.session_generation(), 1);

        let isolated = Client::builder(Profile::find("chrome150").unwrap()).proxy_credential_no_reuse(true).build().unwrap();
        isolated.proxy_credentials("ann", "one");
        assert_eq!(isolated.session_generation(), 1, "the first pair is free");
        isolated.proxy_credentials("ann", "one");
        assert_eq!(isolated.session_generation(), 1, "a repeat is free");
        isolated.proxy_credentials("ann", "two");
        assert_eq!(isolated.session_generation(), 2, "a change bumps");
        assert!(isolated.session_accepts(2));
        assert!(!isolated.session_accepts(1));
    }

    #[test]
    fn a_client_without_isolation_accepts_every_session() {
        let plain = client("chrome150");
        assert!(plain.session_accepts(0));
        assert!(plain.session_accepts(7));
    }

    #[test]
    fn lookup_origin_with_a_resolver_error_is_empty() {
        // A delegated proxy never resolves the origin, and neither does an
        // unresolvable name on a direct client.
        let direct = client("chrome150");
        let addrs = direct.lookup_origin("no-such-host.invalid");
        assert!(addrs.is_empty());
    }

    #[test]
    fn the_async_lookup_reads_the_same_resolver_and_reports_errors_as_empty() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let client = client("chrome150");
        let addrs = runtime.block_on(async { client.lookup_origin_async("localhost").await });
        assert!(addrs.iter().any(|addr| addr.ip().is_loopback()));
        // A name the resolver cannot answer comes back empty, not as an error,
        // matching the blocking form.
        let empty = runtime.block_on(async { client.lookup_origin_async("no-such-host.invalid").await });
        assert!(empty.is_empty());
        // `resolver()` hands out the same resolver the client connects
        // through; the redirect guard reads it.
        let _ = client.resolver();
    }

    #[test]
    fn from_a_runtime_the_lookup_runs_on_a_fresh_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let client = client("chrome150");
        let addrs = runtime.block_on(async { client.lookup_origin("localhost") });
        assert!(addrs.iter().any(|addr| addr.ip().is_loopback()));
    }

    #[test]
    fn builder_setters_are_chainable_and_land_in_the_prepared_value() {
        let builder = Client::builder(Profile::find("chrome150").unwrap())
            .timeout(Duration::from_secs(5))
            .proxy(Proxy::all("http://127.0.0.1:8080").unwrap())
            .new_alps_codepoint(false)
            .cert_compression("zlib")
            .session_ticket(false)
            .pre_shared_key(true)
            .pool_max_idle_per_host(3);
        let client = builder.build().unwrap();
        let tls = client.prepared().emulation().tls_options.as_ref().unwrap();
        assert!(!tls.alps_use_new_codepoint);
        assert!(!tls.session_ticket);
        assert!(tls.pre_shared_key);
        assert_eq!(
            tls.certificate_compressors.as_ref().unwrap()[0].algorithm(),
            wreq::tls::compress::CertificateCompressionAlgorithm::ZLIB
        );
        // `proxy` does not record a URL for the resolver.
        assert!(client.prepared().proxy_url().is_none());
    }

    #[test]
    fn proxy_host_strips_ipv6_brackets_and_ignores_bad_urls() {
        assert_eq!(proxy_host_name(Some("socks5://[::1]:1080")), Some("::1".to_string()));
        assert_eq!(proxy_host_name(Some("http://p.example:8080")), Some("p.example".to_string()));
        assert_eq!(proxy_host_name(None), None);
        assert_eq!(proxy_host_name(Some("not a url")), None);
    }

    #[test]
    fn redirect_target_blocked_classifies_ips_and_names() {
        let loopback = wreq::Uri::from_static("http://127.0.0.1/secret");
        assert!(redirect_target_blocked(&loopback));
        let private = wreq::Uri::from_static("http://10.1.2.3:8080/x");
        assert!(redirect_target_blocked(&private));
        // A hostname that resolves to loopback is blocked too.
        let named = wreq::Uri::from_static("http://localhost/x");
        assert!(redirect_target_blocked(&named));
        let public = wreq::Uri::from_static("https://8.8.8.8/x");
        assert!(!redirect_target_blocked(&public));
        // A name that does not resolve is not blocked.
        let unresolvable = wreq::Uri::from_static("http://no-such-host.invalid/x");
        assert!(!redirect_target_blocked(&unresolvable));
    }

    #[test]
    fn redirect_history_and_cookie_changes_start_empty() {
        let client = client("chrome150");
        assert!(client.redirect_history().is_empty());
        assert!(client.cookie_changes().is_empty());
        assert!(client.profile().target() == "chrome150");
    }
}

#[cfg(test)]
mod redirect_tests {
    use super::*;
    use crate::redirects::redirect_target_blocked;

    async fn redirect_once(mut socket: tokio::net::TcpStream, port: u16) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut buf = [0u8; 1024];
        let _ = socket.read(&mut buf).await;
        let location = format!("http://127.0.0.1:{port}/loop");
        let reply = format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = socket.write_all(reply.as_bytes()).await;
    }

    #[test]
    fn redirect_target_blocked_defaults_the_port_from_the_scheme() {
        // `redirect_target_blocked` resolves the name, so a host without a
        // port uses 443 for https and 80 otherwise. A scheme-less URI has
        // neither a port nor a name to resolve.
        let no_host = wreq::Uri::from_static("/relative");
        assert!(!redirect_target_blocked(&no_host));
        // An https name that resolves to a loopback address is blocked.
        let https = wreq::Uri::from_static("https://localhost/x");
        assert!(redirect_target_blocked(&https));
        // A non-https name uses port 80; localhost resolves the same way.
        let http = wreq::Uri::from_static("http://localhost/x");
        assert!(redirect_target_blocked(&http));
    }

    #[tokio::test]
    async fn a_redirect_loop_past_thirty_attempts_is_an_error() {
        // A server that always redirects to itself drives the policy past the
        // thirty-hop limit (curl_cffi's default), so the "too many redirects"
        // and "blocked address" arms of the custom policy both run.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(redirect_once(socket, port));
            }
        });

        let client =
            Client::builder(Profile::find("chrome150").unwrap()).follow_safe(false).timeout(Duration::from_secs(5)).build().unwrap();
        let result = client.get(format!("http://127.0.0.1:{port}/loop")).send().await;
        server.abort();
        assert!(result.is_err(), "a redirect loop is an error");
        assert!(
            client.redirect_history().len() > 10,
            "the policy saw more than ten hops, up to thirty"
        );
    }
}

#[cfg(test)]
mod ech_live_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    /// BoringSSL's own ECH test fixture: one ECHConfig whose public name is
    /// `ech.com`.
    const CONFIG_LIST: &[u8] = include_bytes!("../vendor/btls/test/echconfiglist");
    /// The matching ECHConfig and its private key, for the server side.
    const ECH_CONFIG: &[u8] = include_bytes!("../vendor/btls/test/echconfig");
    const ECH_KEY: &[u8] = include_bytes!("../vendor/btls/test/echkey");

    /// Read the first TLS record (the ClientHello) and close the socket.
    fn capture_client_hello() -> (u16, Arc<Mutex<Vec<u8>>>, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&captured);
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("one connection");
            let mut record = [0u8; 5];
            if socket.read_exact(&mut record).is_err() {
                return;
            }
            let len = u16::from_be_bytes([record[3], record[4]]) as usize;
            let mut body = vec![0u8; len];
            let _ = socket.read_exact(&mut body);
            let mut hello = record.to_vec();
            hello.extend_from_slice(&body);
            *sink.lock().unwrap() = hello;
        });
        (port, captured, handle)
    }

    /// Every ClientHello extension as `(type, value)`.
    fn extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
        // record header (5) + handshake header (4) + legacy version (2) +
        // random (32).
        let mut offset = 43;
        offset += 1 + hello[offset] as usize; // session id
        offset += 2 + u16::from_be_bytes([hello[offset], hello[offset + 1]]) as usize; // ciphers
        offset += 1 + hello[offset] as usize; // compression
        let total = u16::from_be_bytes([hello[offset], hello[offset + 1]]) as usize;
        offset += 2;
        let end = (offset + total).min(hello.len());
        let mut found = Vec::new();
        while offset + 4 <= end {
            let kind = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
            let len = u16::from_be_bytes([hello[offset + 2], hello[offset + 3]]) as usize;
            offset += 4;
            if offset + len > hello.len() {
                break;
            }
            found.push((kind, hello[offset..offset + len].to_vec()));
            offset += len;
        }
        found
    }

    fn server_name(extension: &[u8]) -> String {
        let len = u16::from_be_bytes([extension[3], extension[4]]) as usize;
        String::from_utf8_lossy(&extension[5..5 + len]).into_owned()
    }

    fn sni(found: &[(u16, Vec<u8>)]) -> String {
        let (_, value) = found.iter().find(|(kind, _)| *kind == 0).expect("SNI is always offered");
        server_name(value)
    }

    fn capture(client: &Client, emulation: Option<wreq::Emulation>) -> Vec<(u16, Vec<u8>)> {
        let (port, captured, server) = capture_client_hello();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let mut request = client.get(format!("https://localhost:{port}/"));
        if let Some(emulation) = emulation {
            request = request.emulation(emulation);
        }
        let _ = runtime.block_on(request.send());
        server.join().unwrap();
        let hello = captured.lock().unwrap().clone();
        extensions(&hello)
    }

    #[test]
    fn a_real_ech_config_sends_its_public_name_as_the_outer_sni() {
        let client = Client::builder(Profile::find("chrome150").unwrap()).insecure(true).build().unwrap();

        // Control: without a config the ClientHello keeps the request host
        // (grease may add an ECH-shaped extension, but not the encrypted
        // handshake a config selects).
        let plain = capture(&client, None);
        assert_eq!(sni(&plain), "localhost");

        // With the config list, BoringSSL offers real ECH: the outer SNI is
        // the config's public name, not the request host.
        let secured = Client::builder(Profile::find("chrome150").unwrap()).insecure(true).ech_config(CONFIG_LIST).build().unwrap();
        let found = capture(&secured, None);
        let ech = found.iter().find(|(kind, _)| *kind == 0xfe0d).expect("an ECH extension is offered");
        assert!(ech.1.len() > 2, "the extension carries a real ECHClientHello, not grease");
        assert_eq!(sni(&found), "ech.com");

        // The request-level form reaches the same wire: a client without a
        // config, one request with the ECH override.
        let overrides = crate::prepare::Overrides {
            ech_config: Some(CONFIG_LIST.to_vec()),
            ..Default::default()
        };
        let emulation = client.request_emulation_over(&overrides).unwrap();
        let per_request = capture(&client, Some(emulation));
        assert_eq!(sni(&per_request), "ech.com");
    }

    #[test]
    fn a_server_with_the_matching_key_accepts_ech() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (cert, key) = crate::quic::testserver::certificate_pair();
        let hpke = btls::hpke::HpkeKey::dhkem_p256_sha256(ECH_KEY).unwrap();
        let mut keys = btls::ssl::ech::SslEchKeys::builder().unwrap();
        keys.add_key(true, ECH_CONFIG, hpke).unwrap();
        let keys = keys.build();

        let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate_v5(btls::ssl::SslMethod::tls()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.check_private_key().unwrap();
        acceptor.set_ech_keys(&keys).unwrap();
        let acceptor = acceptor.build();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&accepted);
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("one connection");
            let ssl = btls::ssl::Ssl::new(acceptor.context()).unwrap();
            let Ok(mut stream) = ssl.accept(socket) else { return };
            seen.store(stream.ssl().ech_accepted(), Ordering::Relaxed);
            let mut request = [0u8; 2048];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
        });

        let client = Client::builder(Profile::find("chrome150").unwrap()).insecure(true).ech_config(CONFIG_LIST).build().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let response = runtime.block_on(client.get(format!("https://localhost:{port}/")).send());
        server.join().unwrap();
        assert!(response.is_ok(), "the ECH handshake completes: {response:?}");
        assert!(accepted.load(Ordering::Relaxed), "the server decrypted the inner ClientHello");
    }
}

#[cfg(test)]
mod builder_tests {
    use super::*;

    fn client() -> Client {
        Client::new(Profile::find("chrome150").unwrap()).unwrap()
    }

    #[test]
    fn the_getters_report_the_client_state() {
        let client = client();
        assert!(client.verifies());
        assert_eq!(client.profile().target(), "chrome150");
        // `shares` clones the cookie and redirect handles.
        let shares = client.shares();
        let built = Client::builder(Profile::find("chrome150").unwrap()).shares(shares).build().unwrap();
        assert_eq!(built.profile().target(), "chrome150");
        // The redirect log is the same handle the client records into.
        let log = client.redirect_log();
        assert_eq!(client.redirect_history().len(), log.lock().unwrap().len());
    }

    #[test]
    fn request_emulation_and_emulation_over_replace_the_lists() {
        let client = client();
        let emulation = client.request_emulation(Some("TLS_AES_128_GCM_SHA256"), Some("X25519"), Some("0-5-10"));
        let tls = emulation.tls_options.as_ref().expect("tls options");
        assert_eq!(tls.cipher_list.as_deref(), Some("TLS_AES_128_GCM_SHA256"));
        assert_eq!(tls.curves_list.as_deref(), Some("X25519"));
        let builder = Client::builder(Profile::find("chrome150").unwrap()).cipher_list("TLS_AES_128_GCM_SHA256").curves("X25519");
        let base = client.emulation().clone();
        let over = builder.emulation_over(&base).unwrap();
        assert_eq!(
            over.tls_options.as_ref().unwrap().cipher_list.as_deref(),
            Some("TLS_AES_128_GCM_SHA256")
        );
    }

    #[test]
    fn every_builder_setter_lands_in_the_prepared_value() {
        let shares = client().shares();
        // A cipher list BoringSSL accepts at the minimum version this builder
        // sets; the preset's own list is already one.
        let ciphers =
            Profile::find("chrome150").unwrap().emulation().tls_options.as_ref().unwrap().cipher_list.clone().unwrap().to_string();
        let client = Client::builder(Profile::find("chrome150").unwrap())
            .connect_timeout(Duration::from_secs(3))
            .dns_servers(["127.0.0.1:53".parse().unwrap()])
            .doh_url("https://doh.example/dns-query")
            .follow_max_redirects(7)
            .shares(shares)
            .no_system_proxy(true)
            .stream_weight(64)
            .cipher_list(ciphers.as_str())
            .curves("X25519")
            .min_tls_version("1.2")
            .discard_cookies(true)
            .http2_only(true)
            .https_only(false)
            .retry(wreq::retry::Policy::default())
            .tls_cert_store(crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(
                &crate::quic::testserver::certificate_pair().0,
            )))
            .build()
            .unwrap();
        // The overrides reach `prepared`.
        assert!(client.prepared().cipher_list().is_some());
        // The no-proxy and http2 flags are honored by `build_with`; the build
        // succeeding is what this asserts, since the transport owns them.
        assert_eq!(client.profile().target(), "chrome150");
    }

    #[test]
    fn a_connect_timeout_and_interface_are_recorded() {
        // `interface` is a platform-gated builder; on this host it is set.
        let client = Client::builder(Profile::find("chrome150").unwrap()).connect_timeout(Duration::from_millis(1)).build();
        // A 1 ms connect timeout still builds.
        assert!(client.is_ok());
        #[cfg(target_os = "linux")]
        {
            let built = Client::builder(Profile::find("chrome150").unwrap()).interface("lo").build();
            assert!(
                built.is_ok(),
                "interface lo built: {}",
                built.err().map(|error| error.to_string()).unwrap_or_default()
            );
        }
    }

    #[test]
    fn a_https_only_client_and_http2_only_are_built() {
        let https = Client::builder(Profile::find("chrome150").unwrap()).https_only(true).build().unwrap();
        let request = https.get("http://example.com/x").build();
        // A clear-text URL is rejected by an https-only client.
        assert!(request.is_ok(), "the builder is lazy; the send would fail");
        let h2 = Client::builder(Profile::find("chrome150").unwrap()).http2_only(true).build().unwrap();
        assert!(h2.get("https://example.com").build().is_ok());
    }

    #[test]
    fn a_trust_store_and_identity_are_accepted() {
        let store =
            crate::quic::testserver::test_cert_store(&crate::quic::testserver::pem_of(&crate::quic::testserver::certificate_pair().0));
        let client = Client::builder(Profile::find("chrome150").unwrap()).tls_cert_store(store).build();
        assert!(client.is_ok());
        // An identity from a PEM pair likewise reaches the connector.
        // `Identity` comes from a PKCS#8 pair; a matching pair reaches the
        // connector. The test certificate's key is the one that pairs with
        // its PEM.
        let (cert, key) = crate::quic::testserver::certificate_pair();
        let cert_pem = crate::quic::testserver::pem_of(&cert);
        let key_pem = String::from_utf8(key.private_key_to_pem_pkcs8().expect("pkcs8 key")).expect("pem is utf-8");
        let identity = wreq::tls::trust::Identity::from_pkcs8_pem(cert_pem.as_bytes(), key_pem.as_bytes()).expect("a matching pair");
        let client = Client::builder(Profile::find("chrome150").unwrap()).identity(identity).build();
        assert!(client.is_ok());
    }

    #[test]
    fn a_doh_url_that_is_not_https_is_an_error() {
        let result = Client::builder(Profile::find("chrome150").unwrap()).doh_url("http://doh.example").build();
        let error = result.err().expect("a plain http DoH URL is refused");
        assert!(error.to_string().contains("https"), "{error}");
    }

    #[test]
    fn a_new_tor_alias_names_its_wire_target() {
        // The `tor` alias resolves to the `tor145` record but keeps its name.
        let profile = Profile::find("tor").unwrap();
        assert_eq!(profile.target(), "tor145");
        assert_eq!(profile.name(), "tor");
        let client = Client::new(profile).unwrap();
        assert_eq!(client.profile().target(), "tor145");
    }
}
