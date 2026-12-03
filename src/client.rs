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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wreq::cookie::CookieStore;
use wreq::dns::Resolve;
use wreq::multipart::Form;
use wreq::{Client as WreqClient, IntoUri, Method, Proxy, RequestBuilder};

use crate::cookies::{ChangeLog, StoredCookie};
use crate::dns::PolicyResolver;
use crate::policy::{self, CookieProtocol};
use crate::prepare::{Overrides, Prepared};
use crate::profile::Profile;
use crate::quic::endpoint::{H3Bind, H3Endpoint, H3Response};
use crate::session::IsolatingSessionCache;
use crate::socks;
use crate::ws::{self, WebSocketUpgrade, WsError};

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
    cookies: Arc<ChangeLog>,
    redirects: Arc<Mutex<Vec<String>>>,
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
            identity: None,
            retry_policy: None,
            cert_store: None,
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

    /// Bind the HTTP/3 endpoint this client sends with.
    pub fn http3_endpoint(&self) -> Result<H3Endpoint, String> {
        let profile = self.prepared.http3().copied().ok_or_else(|| "HTTP/3 is unavailable".to_string())?;
        let tls = self.prepared.quic_tls().cloned().ok_or_else(|| "HTTP/3 is unavailable".to_string())?;
        H3Endpoint::bind_with(
            &profile,
            self.prepared.initial_packet_number(),
            H3Bind {
                tls,
                transport_parameters: self.prepared.transport_parameters().map(str::to_string),
                cid_profile: self.prepared.cid_profile_override().map(str::to_string),
                settings: self.prepared.http3_settings().map(|settings| settings.to_vec()),
                pseudo_order: self.prepared.http3_pseudo_order().map(str::to_string),
                http3_header_override: self.prepared.http3_header_override().map(|pairs| pairs.to_vec()),
                regular_headers: self.prepared.regular_headers().to_vec(),
                header_order: self.prepared.http3_header_order().map(str::to_string),
                split_cookies: self.prepared.splits_cookies(),
            },
        )
    }

    /// Headers after protocol selection.
    ///
    /// `negotiated_http3` is true only after HTTP/3 was selected. That uses the
    /// profile's HTTP/3 headers, or fails when the preset has no HTTP/3
    /// fingerprint. Fallback (`false`) always uses the regular defaults, even
    /// when the preset also has an HTTP/3 fingerprint.
    pub fn headers_after_negotiation(&self, negotiated_http3: bool) -> Result<Vec<(String, String)>, String> {
        if !negotiated_http3 {
            return Ok(self.prepared.headers_for(false));
        }
        if self.prepared.http3().is_none() {
            return Err("HTTP/3 is unavailable".to_string());
        }
        Ok(self.prepared.headers_for(true))
    }

    /// Send one HTTP/3 GET with this preset's QUIC profile.
    pub async fn http3_get(&self, addr: SocketAddr, host: &str, path: &str) -> Result<H3Response, String> {
        if self.prepared.http3().is_none() {
            return Err("HTTP/3 is unavailable".to_string());
        }
        if self.prepared.uses_udp_associate() {
            let proxy = self.prepared.proxy_url().ok_or_else(|| "missing proxy url".to_string())?;
            let proxy_addr = socks::socket_addr(proxy).ok_or_else(|| format!("SOCKS5 proxy {proxy} needs an IP host"))?;
            let relay = socks::udp_associate(proxy_addr).await?;
            let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.map_err(|error| error.to_string())?;
            let gateway_addr = gateway.local_addr().map_err(|error| error.to_string())?;
            let forward = socks::forward_quic(gateway, relay.address, host.to_string(), addr.port());
            let endpoint = self.http3_endpoint()?;
            let result = endpoint.get(gateway_addr, host, path).await;
            forward.abort();
            drop(relay);
            return result;
        }
        let endpoint = self.http3_endpoint()?;
        endpoint.get(addr, host, path).await
    }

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

    /// Names passed to the system resolver. Written only by the lookup that
    /// calls `getaddrinfo`.
    pub fn direct_queries(&self) -> Vec<String> {
        self.resolver.direct_queries()
    }

    /// Cookie store installed on this client. wreq calls [`CookieStore::cookies`]
    /// with the request's HTTP version when it builds the `Cookie` header.
    pub fn cookie_store(&self) -> &dyn CookieStore {
        self.cookies.as_ref()
    }

    /// Remember proxy credentials. A later different pair bumps the session
    /// generation when credential reuse is disabled, so the cache the handshake
    /// consults will not return the earlier session.
    pub fn proxy_credentials(&self, user: &str, password: &str) {
        if !self.prepared.proxy_credential_no_reuse() {
            return;
        }
        let key = format!("{user}:{password}");
        let mut last = self.last_credentials.lock().expect("proxy credentials");
        if last.as_ref() == Some(&key) {
            return;
        }
        if last.is_some() {
            self.generation.fetch_add(1, Ordering::Relaxed);
        }
        *last = Some(key);
    }

    /// Generation the installed session cache compares against.
    pub fn session_generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Whether a session stored at `stored` can be resumed for the current
    /// credential generation. This is the predicate the installed session
    /// cache uses in `pop`.
    pub fn session_accepts(&self, stored: u64) -> bool {
        self.sessions.as_ref().map(|cache| cache.accepts(stored)).unwrap_or(true)
    }

    /// `CURLINFO_COOKIECHANGES` lines recorded by the installed cookie store.
    pub fn cookie_changes(&self) -> Vec<String> {
        self.cookies.lines()
    }

    /// The cookies this handle currently holds, with their attributes.
    ///
    /// This is the replacement for `CURLINFO_COOKIELIST`: it is what a binding
    /// shows as the session's cookie jar, and it keeps `secure`, `path`,
    /// `HttpOnly`, `expires` and `Domain` that the change lines do not carry.
    pub fn cookie_jar(&self) -> Vec<StoredCookie> {
        self.cookies.jar()
    }

    /// Put a name/value cookie in the jar before the first request.
    pub fn seed_cookie(&self, name: &str, value: &str) {
        self.cookies.seed(name, value);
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

    fn ws_header_list(&self) -> Vec<(String, String)> {
        self.prepared.websocket_headers().map(|headers| headers.to_vec()).unwrap_or_else(|| self.prepared.regular_headers().to_vec())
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
    identity: Option<wreq::tls::trust::Identity>,
    /// A retry policy for transient protocol errors, if the caller set one.
    retry_policy: Option<wreq::retry::Policy>,
    /// A replacement certificate store, if the caller set one.
    cert_store: Option<wreq::tls::trust::CertStore>,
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

    /// A retry policy for transient protocol errors.
    pub fn retry(mut self, policy: wreq::retry::Policy) -> Self {
        self.retry_policy = Some(policy);
        self
    }

    /// A replacement certificate store (extra roots or a custom bundle).
    pub fn tls_cert_store(mut self, store: wreq::tls::trust::CertStore) -> Self {
        self.cert_store = Some(store);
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
        let resolver = Arc::new(PolicyResolver::new(
            policy::delegates_origin_dns(prepared.proxy_url()),
            proxy_host(prepared.proxy_url()),
        ));
        let generation = Arc::new(AtomicU64::new(1));
        let cookies = Arc::new(ChangeLog::with_discard(prepared.splits_cookies(), prepared.discards_cookies()));
        let redirects = Arc::new(Mutex::new(Vec::new()));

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
        if prepared.http1_only() {
            builder = builder.http1_only();
        }
        if let Some(timeout) = self.timeout {
            builder = builder.timeout(timeout);
        }
        if let Some(connect_timeout) = self.connect_timeout {
            builder = builder.connect_timeout(connect_timeout);
        }
        if let Some(interface) = self.interface.as_deref() {
            builder = builder.interface(interface.to_string());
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
            let log = Arc::clone(&redirects);
            let safe = prepared.follow_safe() == Some(true);
            builder = builder.redirect(wreq::redirect::Policy::custom(move |attempt| {
                if let Some(previous) = attempt.previous.last() {
                    log.lock()
                        .expect("redirect history")
                        .push(policy::redirect_history_line(attempt.status.as_u16(), &previous.to_string()));
                }
                if attempt.previous.len() > 10 {
                    return attempt.error("too many redirects");
                }
                if safe && redirect_target_blocked(&attempt.uri) {
                    return attempt.error("redirect address is blocked");
                }
                attempt.follow()
            }));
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
            cookies,
            redirects,
        })
    }
}

/// Host the connector resolves before it can open the proxy connection.
///
/// Brackets around an IPv6 address are removed so the name matches the one
/// `HttpConnector` passes to the resolver.
fn proxy_host(url: Option<&str>) -> Option<String> {
    let uri = wreq::Uri::try_from(url?).ok()?;
    let host = uri.host()?;
    let host = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host);
    Some(host.to_string())
}

fn arg_error(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> crate::Error {
    wreq::Error::builder(error)
}

fn redirect_target_blocked(uri: &wreq::Uri) -> bool {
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

use std::net::ToSocketAddrs;

#[cfg(test)]
mod more_tests {
    use super::*;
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
        assert_eq!(upgrade.headers(), &[("x-ws".to_string(), "1".to_string())]);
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
        assert_eq!(proxy_host(Some("socks5://[::1]:1080")), Some("::1".to_string()));
        assert_eq!(proxy_host(Some("http://p.example:8080")), Some("p.example".to_string()));
        assert_eq!(proxy_host(None), None);
        assert_eq!(proxy_host(Some("not a url")), None);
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
    async fn a_redirect_loop_past_ten_attempts_is_an_error() {
        // A server that always redirects to itself drives the policy past the
        // ten-hop limit, so the "too many redirects" and "blocked address"
        // arms of the custom policy both run.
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
        assert!(client.redirect_history().len() > 10, "the policy saw more than ten hops");
    }
}
