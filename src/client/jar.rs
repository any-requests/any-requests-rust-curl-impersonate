//! The cookie accessors on a client handle: what wreq asks for the
//! `Cookie` header, and what `CURLINFO_COOKIELIST`/`COOKIECHANGES` read.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use wreq::cookie::CookieStore;

use crate::cookies::{OverlayCookies, StoredCookie};

use super::Client;

impl Client {
    /// Cookie store installed on this client. wreq calls [`CookieStore::cookies`]
    /// with the request's HTTP version when it builds the `Cookie` header.
    pub fn cookie_store(&self) -> &dyn CookieStore {
        self.cookies.as_ref()
    }

    /// A per-request cookie store: this handle's jar with `cookies` laid over
    /// it (a same-named jar cookie takes the request's value).
    ///
    /// Install it with `RequestBuilder::cookie_provider`; the transport asks
    /// it for the `Cookie` header after the connection negotiated a version,
    /// so the preset's split applies to the merged set, and `Set-Cookie`
    /// still reaches this handle's jar and change log.
    pub fn request_cookie_store(&self, cookies: Vec<(String, String)>) -> Arc<dyn CookieStore> {
        Arc::new(OverlayCookies::new(Arc::clone(&self.cookies), cookies))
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

    /// The cookies this handle holds, with attributes: the replacement for
    /// `CURLINFO_COOKIELIST`, keeping what the change lines do not.
    pub fn cookie_jar(&self) -> Vec<StoredCookie> {
        self.cookies.jar()
    }

    /// The `Cookie` field values an HTTP/3 request should send: the jar
    /// filtered for `uri`, with `extra` laid over it, split the way the preset
    /// asks.
    ///
    /// The HTTP/3 path builds its own request, so wreq never asks the cookie
    /// store here; this applies the same RFC 6265 scoping before the header is
    /// written.
    pub fn http3_cookie_headers(&self, url: &str, extra: &[(String, String)]) -> Result<Vec<String>, String> {
        use wreq::cookie::Cookies;
        let uri: wreq::Uri = url.parse().map_err(|error| format!("invalid url for cookies: {error}"))?;
        Ok(match self.cookies.cookies_with(&uri, wreq::Version::HTTP_3, extra) {
            Cookies::Compressed(value) => value.to_str().ok().map(str::to_string).into_iter().collect(),
            Cookies::Uncompressed(values) => values.iter().filter_map(|value| value.to_str().ok().map(str::to_string)).collect(),
            Cookies::Empty => Vec::new(),
            _ => Vec::new(),
        })
    }

    /// The `Cookie` header values curl_cffi would send for `url`: the jar
    /// scoped the RFC 6265 way, the request's own cookies laid over it, and
    /// the set in the last-in-first-out order libcurl's cookie engine reads
    /// its jar back in. `version` picks the HTTP/2 split; one value means one
    /// combined header.
    ///
    /// A binding that shows `Cookie` bytes uses this (via
    /// `rci_cookie_header`) instead of deriving the order itself; the
    /// transport's own header path keeps the jar's oldest-first order, which
    /// is a different byte sequence than curl_cffi's.
    pub fn cookie_header_values(&self, url: &str, extra: &[(String, String)], version: wreq::Version) -> Result<Vec<String>, String> {
        let uri: wreq::Uri = url.parse().map_err(|error| format!("invalid url for cookies: {error}"))?;
        Ok(self.cookies.wire_cookie_values(&uri, version, extra))
    }

    /// Put a name/value cookie in the jar before the first request.
    pub fn seed_cookie(&self, name: &str, value: &str) {
        self.cookies.seed(name, value);
    }

    /// Add or replace one cookie (curl's `CURLINFO_COOKIELIST` write form).
    pub fn set_cookie(&self, cookie: StoredCookie) {
        self.cookies.set(cookie);
    }

    /// Remove a cookie by name, domain and path; returns whether it was there.
    pub fn delete_cookie(&self, name: &str, domain: &str, path: &str) -> bool {
        self.cookies.delete(name, domain, path)
    }

    /// Drop every cookie the handle holds; returns how many were removed.
    pub fn clear_cookies(&self) -> usize {
        self.cookies.clear()
    }
}
