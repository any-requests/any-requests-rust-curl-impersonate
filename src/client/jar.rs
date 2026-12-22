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

#[cfg(test)]
mod tests {
    use super::*;

    use crate::client::Client;
    use crate::profile::Profile;

    fn client() -> Client {
        Client::new(Profile::find("chrome150").unwrap()).unwrap()
    }

    #[test]
    fn a_set_delete_and_clear_round_trip_the_jar() {
        let client = client();
        client.set_cookie(StoredCookie {
            name: "a".into(),
            value: "1".into(),
            domain: "example.com".into(),
            path: "/".into(),
            secure: false,
            http_only: false,
            expires: 0,
            host_only: false,
        });
        assert!(client.cookie_jar().iter().any(|cookie| cookie.name == "a"));
        assert!(client.delete_cookie("a", "example.com", "/"));
        assert!(!client.delete_cookie("missing", "example.com", "/"));
        assert!(client.cookie_jar().iter().all(|cookie| cookie.name != "a"));
        assert_eq!(client.clear_cookies(), 0);
    }

    #[test]
    fn http3_cookie_headers_are_empty_for_no_cookie() {
        let client = client();
        assert!(client.http3_cookie_headers("https://example.com/", &[]).unwrap().is_empty());
        let error = client.http3_cookie_headers("not a url", &[]).expect_err("bad url");
        assert!(error.contains("invalid url"), "{error}");
        // `split_cookies(false)` combines into one header; `true` splits one
        // value per cookie over HTTP/3. Both arm shapes are exercised.
        let combined = crate::Client::builder(Profile::find("chrome150").unwrap()).split_cookies(false).build().unwrap();
        combined.seed_cookie("a", "1");
        combined.seed_cookie("b", "2");
        let values = combined.http3_cookie_headers("https://example.com/", &[]).unwrap();
        assert_eq!(values.len(), 1, "the combined preset returns one header");
        assert!(values[0].contains("a=1") && values[0].contains("b=2"), "{values:?}");

        let split = crate::Client::builder(Profile::find("chrome150").unwrap()).split_cookies(true).build().unwrap();
        split.seed_cookie("a", "1");
        split.seed_cookie("b", "2");
        let values = split.http3_cookie_headers("https://example.com/", &[]).unwrap();
        assert_eq!(values.len(), 2, "a split preset returns one value per cookie");
    }

    #[test]
    fn a_request_cookie_store_lays_the_requests_cookies_over_the_jar() {
        let client = client();
        client.seed_cookie("a", "1");
        let store = client.request_cookie_store(vec![("b".to_string(), "2".to_string())]);
        let uri: wreq::Uri = "https://example.com/".parse().unwrap();
        let text = match store.cookies(&uri, wreq::Version::HTTP_11) {
            wreq::cookie::Cookies::Compressed(value) => value.to_str().ok().map(str::to_string).unwrap_or_default(),
            wreq::cookie::Cookies::Uncompressed(values) => {
                values.iter().filter_map(|value| value.to_str().ok()).collect::<Vec<_>>().join("; ")
            }
            _ => String::new(),
        };
        assert!(text.contains("b=2"), "{text}");
    }

    #[test]
    fn cookie_header_values_reject_a_bad_url_and_surface_the_jar() {
        let client = client();
        client.seed_cookie("a", "1");
        let values = client.cookie_header_values("https://example.com/", &[], wreq::Version::HTTP_11).unwrap();
        assert_eq!(values, vec!["a=1".to_string()]);
        assert!(client.cookie_header_values("http://[::1", &[], wreq::Version::HTTP_11).is_err());
    }
}
