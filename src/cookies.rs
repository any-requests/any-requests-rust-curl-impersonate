//! Cookie header splitting and the change log the client records.
//!
//! curl-impersonate's `split_cookies` sends one `Cookie` header per cookie when
//! the request is HTTP/2 or HTTP/3. A combined `Cookie` header is split on
//! `;`, which is how those cookies were joined. HTTP/1.1 keeps one header.
//!
//! [`ChangeLog`] is the cookie store installed on the shipped client. `SET` and
//! `DELETE` lines are what [`crate::Client::cookie_changes`] returns.

use std::sync::Mutex;

use wreq::cookie::{CookieStore, Cookies};
use wreq::header::HeaderValue;
use wreq::{Uri, Version};

use crate::policy::{self, CookieProtocol};

/// Header values for one `Cookie` line.
///
/// When `split` is false the input is one header. When it is true, each
/// semicolon-separated cookie is its own header. Empty pieces are dropped.
pub fn cookie_headers(raw: &str, split: bool) -> Vec<String> {
    if !split {
        return vec![raw.to_string()];
    }
    raw.split(';').map(str::trim).filter(|part| !part.is_empty()).map(str::to_string).collect()
}

/// One cookie the client holds, with the attributes a binding shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    /// Unix time; `0` means a session cookie.
    pub expires: i64,
    /// Whether `Domain=` was sent, i.e. subdomain matching applies.
    pub host_only: bool,
}

/// The cookie a `Set-Cookie` field describes, parsed the way the jar stores it.
///
/// `uri` is the URL the response came from: it supplies the default path and
/// the origin a `Domain=` must domain-match. Returns `None` for a field with
/// no name (which RFC 6265 §5.3 says to ignore) or a `Domain=` the origin does
/// not match (a site planting a cookie for another host).
///
/// `host_only` is `true` when no `Domain=` was sent, so only the exact origin
/// host may receive it. `expires` is a Unix time; `0` is a session cookie. An
/// empty value with `Max-Age<=0` or an already-passed `Expires` is a deletion,
/// which the jar records as a `Set-Cookie` with an empty value and a past time.
///
/// A binding that wants to show `response.cookies` without a jar (a one-shot
/// `rci_get`, or a `Set-Cookie` on a response the caller merged itself) parses
/// the field here instead of re-implementing RFC 6265 in its own language.
pub fn parse_set_cookie(uri: &Uri, set_cookie: &str) -> Option<StoredCookie> {
    netscape_change(uri, set_cookie).map(|(_, _, cookie)| cookie)
}

/// Cookie store the shipped client installs.
///
/// `set_cookies` records `CURLINFO_COOKIECHANGES` lines and keeps the parsed
/// attributes. `cookies` applies the same HTTP-version split as
/// [`cookie_headers`].
pub struct ChangeLog {
    changes: Mutex<Vec<String>>,
    jar: Mutex<Vec<StoredCookie>>,
    /// Preset or caller `split_cookies`. HTTP/2 and HTTP/3 split only when set.
    split_cookies: bool,
    /// When set, `Set-Cookie` is recorded in the change log but not kept in the
    /// jar (curl_cffi's `discard_cookies`), so a later request on the handle
    /// carries nothing.
    discard: bool,
}

impl ChangeLog {
    /// A store that records `Set-Cookie` and sends the jar back, unless
    /// `discard` is set (curl_cffi's `discard_cookies`), in which case the
    /// change is logged and nothing is kept.
    pub(crate) fn with_discard(split_cookies: bool, discard: bool) -> Self {
        Self {
            changes: Mutex::new(Vec::new()),
            jar: Mutex::new(Vec::new()),
            split_cookies,
            discard,
        }
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        self.changes.lock().expect("cookie changes").clone()
    }

    /// The whole jar, newest first-set order preserved.
    pub fn jar(&self) -> Vec<StoredCookie> {
        self.jar.lock().expect("cookie jar").clone()
    }

    /// Add or replace one cookie by its full key (name + domain + path), the
    /// way `CURLINFO_COOKIELIST` with a `Set-Cookie` line does. An empty
    /// domain and the path `/` make it a handle-wide cookie, which is what a
    /// binding's `cookies.set(name, value)` means.
    pub fn set(&self, cookie: StoredCookie) {
        let mut jar = self.jar.lock().expect("cookie jar");
        jar.retain(|existing| !same_cookie(existing, &cookie));
        jar.push(cookie);
    }

    /// Remove a cookie by its key. Returns whether one was there.
    pub fn delete(&self, name: &str, domain: &str, path: &str) -> bool {
        let key = StoredCookie {
            name: name.to_string(),
            value: String::new(),
            domain: domain.to_string(),
            path: path.to_string(),
            secure: false,
            http_only: false,
            expires: 0,
            host_only: false,
        };
        let mut jar = self.jar.lock().expect("cookie jar");
        let before = jar.len();
        jar.retain(|existing| !same_cookie(existing, &key));
        before != jar.len()
    }

    /// Drop every cookie the handle holds. Returns how many were removed.
    pub fn clear(&self) -> usize {
        let mut jar = self.jar.lock().expect("cookie jar");
        let removed = jar.len();
        jar.clear();
        removed
    }

    /// Put a cookie in the jar before the first request, without a domain or
    /// path (curl_cffi's `Session(cookies=...)` takes name/value pairs). It
    /// applies to every host the handle talks to, which is what that form does.
    pub fn seed(&self, name: &str, value: &str) {
        let cookie = StoredCookie {
            name: name.to_string(),
            value: value.to_string(),
            domain: String::new(),
            path: "/".to_string(),
            secure: false,
            http_only: false,
            expires: 0,
            host_only: false,
        };
        let mut jar = self.jar.lock().expect("cookie jar");
        jar.retain(|existing| !same_cookie(existing, &cookie));
        jar.push(cookie);
    }
}

impl CookieStore for ChangeLog {
    fn set_cookies(&self, cookie_headers: &mut dyn Iterator<Item = &HeaderValue>, uri: &Uri) {
        for header in cookie_headers {
            let Ok(text) = header.to_str() else {
                continue;
            };
            let Some((action, line, cookie)) = netscape_change(uri, text) else {
                continue;
            };
            self.changes.lock().expect("cookie changes").push(policy::cookie_change_line(&action, &line));
            if self.discard {
                continue;
            }
            let mut jar = self.jar.lock().expect("cookie jar");
            jar.retain(|existing| !same_cookie(existing, &cookie));
            if action == "SET" {
                jar.push(cookie);
            }
        }
    }

    fn cookies(&self, uri: &Uri, version: Version) -> Cookies {
        self.cookies_with(uri, version, &[])
    }
}

impl ChangeLog {
    /// The `Cookie` headers the jar plus `extra` produce for `version`.
    ///
    /// The jar is filtered the way RFC 6265 requires: a cookie only goes to a
    /// host it domain-matches, a path it path-matches, and (when `Secure`)
    /// only over a secure scheme; expired entries are dropped from the jar at
    /// the same time. `extra` are per-request cookies with no scope
    /// attributes, so they apply to every request: a same-named jar cookie
    /// takes the new value in place, the rest follow the jar. The split is
    /// chosen here from the version the connection actually negotiated, so
    /// an https request that ends up on HTTP/1.1 still gets one header.
    ///
    /// The order is the jar's own (longer-path-first, first-set for equal
    /// paths), which is what RFC 6265 §5.4 asks for. The curl_cffi byte
    /// sequence (last-in first-out) is [`ChangeLog::wire_cookie_values`].
    pub(crate) fn cookies_with(&self, uri: &Uri, version: Version, extra: &[(String, String)]) -> Cookies {
        self.cookies_for(uri, version, extra)
    }

    /// The domain/path/secure filtering `Cookies::cookies` does, with the
    /// enum's own oldest-first collection order kept for callers that build a
    /// header of their own.
    pub(crate) fn cookies_for(&self, uri: &Uri, version: Version, extra: &[(String, String)]) -> Cookies {
        let now = unix_now();
        let pairs = {
            let mut jar = self.jar.lock().expect("cookie jar");
            // A cookie whose expiry has passed is gone, not merely hidden; drop
            // it so `jar()` and `COOKIELIST` agree with what goes on the wire.
            jar.retain(|cookie| cookie.expires == 0 || cookie.expires > now);
            request_pairs(&jar, uri, now, extra)
        };
        if pairs.is_empty() {
            return Cookies::Empty;
        }
        let protocol = match version {
            Version::HTTP_2 | Version::HTTP_3 => CookieProtocol::Http2,
            _ => CookieProtocol::Http1,
        };
        let combined = pairs.into_iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("; ");
        let split = policy::split_for(protocol, self.split_cookies);
        let values = cookie_headers(&combined, split);
        if split {
            Cookies::Uncompressed(values.into_iter().filter_map(|value| HeaderValue::from_str(&value).ok()).collect())
        } else {
            values.first().and_then(|value| HeaderValue::from_str(value).ok()).map(Cookies::Compressed).unwrap_or(Cookies::Empty)
        }
    }

    /// The `Cookie` header values curl_cffi would send for `uri` at `version`:
    /// the jar scoped the RFC 6265 way, the request's own cookies laid over
    /// it, and the whole set in the last-in-first-out order libcurl's cookie
    /// engine reads its jar back in.
    ///
    /// A binding that shows `Cookie` bytes must use this rather than
    /// re-deriving the order; the transport's own header path keeps the
    /// jar's oldest-first order, which is what RFC 6265 asks for and is a
    /// different byte sequence than curl_cffi's.
    pub(crate) fn wire_cookie_values(&self, uri: &Uri, version: Version, extra: &[(String, String)]) -> Vec<String> {
        let now = unix_now();
        let pairs = {
            let mut jar = self.jar.lock().expect("cookie jar");
            jar.retain(|cookie| cookie.expires == 0 || cookie.expires > now);
            wire_pairs(request_pairs(&jar, uri, now, extra))
        };
        if pairs.is_empty() {
            return Vec::new();
        }
        let protocol = match version {
            Version::HTTP_2 | Version::HTTP_3 => CookieProtocol::Http2,
            _ => CookieProtocol::Http1,
        };
        let combined = pairs.into_iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("; ");
        let split = policy::split_for(protocol, self.split_cookies);
        cookie_headers(&combined, split)
    }
}

/// A request-scoped cookie store: the handle's jar with a request's own
/// cookies laid over it.
///
/// wreq asks its cookie store for the `Cookie` header *after* the connection
/// negotiated a version, and reports `Set-Cookie` back to the same store, so
/// this overlay both keeps the split correct and lets the handle's jar and
/// change log see the response.
pub struct OverlayCookies {
    shared: std::sync::Arc<ChangeLog>,
    extra: Vec<(String, String)>,
}

impl OverlayCookies {
    pub(crate) fn new(shared: std::sync::Arc<ChangeLog>, extra: Vec<(String, String)>) -> Self {
        Self { shared, extra }
    }
}

impl CookieStore for OverlayCookies {
    fn set_cookies(&self, cookie_headers: &mut dyn Iterator<Item = &HeaderValue>, uri: &Uri) {
        self.shared.set_cookies(cookie_headers, uri);
    }

    fn cookies(&self, uri: &Uri, version: Version) -> Cookies {
        self.shared.cookies_with(uri, version, &self.extra)
    }
}

/// The `Cookie` pairs a request carries: the jar's cookies scoped and filtered
/// the RFC 6265 way, with the request's own cookies laid over them.
///
/// The order is the jar's own (longer-path-first, first-set for equal paths),
/// which is what RFC 6265 asks for; the wire spelling curl_cffi uses is
/// [`wire_pairs`].
pub(crate) fn request_pairs(jar: &[StoredCookie], uri: &Uri, now: i64, extra: &[(String, String)]) -> Vec<(String, String)> {
    let host = uri.host().unwrap_or("").trim_start_matches('.').trim_end_matches('.');
    let path = request_path(uri);
    let secure = matches!(uri.scheme_str(), Some("https" | "wss"));
    let mut matched: Vec<&StoredCookie> = jar
        .iter()
        .filter(|cookie| {
            (cookie.expires == 0 || cookie.expires > now)
                && (cookie.domain.is_empty() || host_matches(host, &cookie.domain, cookie.host_only))
                && path_matches(&path, &cookie.path)
                && (!cookie.secure || secure)
        })
        .collect();
    // RFC 6265 §5.4: longer paths first; the jar keeps first-set order for
    // equal paths because the sort is stable.
    matched.sort_by_key(|cookie| std::cmp::Reverse(cookie.path.len()));
    let mut pairs: Vec<(String, String)> = matched.iter().map(|cookie| (cookie.name.clone(), cookie.value.clone())).collect();
    for (name, value) in extra {
        match pairs.iter_mut().find(|(existing, _)| existing == name) {
            Some(slot) => slot.1 = value.clone(),
            None => pairs.push((name.clone(), value.clone())),
        }
    }
    pairs
}

/// Put pairs in curl_cffi's `Cookie` wire order.
///
/// libcurl's cookie engine reads its jar back last-in first-out, so a binding
/// that adds `a`, then `b`, then `c` sends `c=3; b=2; a=1` — a byte sequence a
/// fingerprint can see. `requests-python` re-implemented that reversal in
/// Python (`encode_cookie_header`), because the transport here sends the
/// jar's older-first order. This is the one shared spelling: a binding hands
/// a channel its jar plus the request's own cookies, and gets the values
/// curl_cffi would put on the wire.
pub fn wire_pairs(mut pairs: Vec<(String, String)>) -> Vec<(String, String)> {
    pairs.reverse();
    pairs
}

/// The request path RFC 6265 matches cookie paths against.
fn request_path(uri: &Uri) -> String {
    match uri.path() {
        "" => "/".to_string(),
        path => path.to_string(),
    }
}

/// The default cookie path for a response with no `Path` attribute: the
/// directory of the request URI (RFC 6265 §5.1.4).
fn default_path(uri: &Uri) -> String {
    let path = request_path(uri);
    if !path.starts_with('/') {
        return "/".to_string();
    }
    match path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(at) => path[..at].to_string(),
    }
}

/// Whether `host` is `domain` or a subdomain of it. IP addresses only match
/// exactly; a `Domain` attribute never widens them.
fn host_matches(host: &str, domain: &str, host_only: bool) -> bool {
    let host = host.to_ascii_lowercase();
    let domain = domain.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return true;
    }
    if host == domain {
        return true;
    }
    if host_only || host.parse::<std::net::IpAddr>().is_ok() || domain.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    host.strip_suffix(&domain).is_some_and(|prefix| prefix.ends_with('.'))
}

/// RFC 6265 §5.1.4 path-match.
fn path_matches(request: &str, cookie_path: &str) -> bool {
    if cookie_path.is_empty() || cookie_path == "/" {
        return true;
    }
    if request == cookie_path {
        return true;
    }
    request.strip_prefix(cookie_path).is_some_and(|rest| cookie_path.ends_with('/') || rest.starts_with('/'))
}

fn netscape_change(uri: &Uri, set_cookie: &str) -> Option<(String, String, StoredCookie)> {
    let (pair, rest) = match set_cookie.split_once(';') {
        Some((pair, rest)) => (pair.trim(), Some(rest)),
        None => (set_cookie.trim(), None),
    };
    let (name, value) = pair.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut value = value.trim().to_string();
    let mut path = default_path(uri);
    let origin = uri.host().unwrap_or("").trim_start_matches('.').trim_end_matches('.').to_string();
    let mut domain = origin.clone();
    let mut host_only = true;
    let mut secure = false;
    let mut http_only = false;
    let mut expires = 0i64;
    let mut delete = value.is_empty();
    if let Some(rest) = rest {
        for attribute in rest.split(';') {
            let attribute = attribute.trim();
            if attribute.eq_ignore_ascii_case("secure") {
                secure = true;
                continue;
            }
            if attribute.eq_ignore_ascii_case("httponly") {
                http_only = true;
                continue;
            }
            let Some((key, raw)) = attribute.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let raw = raw.trim();
            if key.eq_ignore_ascii_case("path") {
                // An invalid Path attribute is ignored; the default applies.
                if raw.starts_with('/') {
                    path = raw.to_string();
                }
            } else if key.eq_ignore_ascii_case("domain") && !raw.is_empty() {
                let requested = raw.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
                // RFC 6265 §5.3: a Domain that does not domain-match the
                // origin is rejected outright, so one site cannot plant a
                // cookie for another.
                if origin.is_empty() || !host_matches(&origin, &requested, false) {
                    return None;
                }
                domain = requested;
                host_only = false;
            } else if key.eq_ignore_ascii_case("max-age") {
                if let Ok(seconds) = raw.parse::<i64>() {
                    if seconds <= 0 {
                        delete = true;
                        value.clear();
                    } else {
                        expires = unix_now().saturating_add(seconds);
                    }
                }
            } else if key.eq_ignore_ascii_case("expires") && expires == 0 && !raw.is_empty() {
                if let Some(at) = parse_http_date(raw) {
                    expires = at;
                }
            }
        }
    }
    let secure_flag = if secure { "TRUE" } else { "FALSE" };
    let line = format!("{domain}\tFALSE\t{path}\t{secure_flag}\t{expires}\t{name}\t{value}");
    let action = if delete { "DELETE" } else { "SET" };
    let cookie = StoredCookie {
        name: name.to_string(),
        value,
        domain,
        path,
        secure,
        http_only,
        expires,
        host_only,
    };
    Some((action.to_string(), line, cookie))
}

/// Two cookies are the same entry when the name, domain and path match.
fn same_cookie(existing: &StoredCookie, cookie: &StoredCookie) -> bool {
    // An unscoped cookie (domain ""), which is what a binding's
    // `cookies.set(name, value)` creates, stands for the same cookie as one a
    // server later scopes: either replaces the other instead of both being
    // sent. Two scoped cookies only collide when their domains and paths agree.
    let same_domain = existing.domain.eq_ignore_ascii_case(&cookie.domain) || existing.domain.is_empty() || cookie.domain.is_empty();
    existing.name.eq_ignore_ascii_case(&cookie.name) && same_domain && existing.path == cookie.path
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs() as i64).unwrap_or(0)
}

/// RFC 6265 `Expires=` date, e.g. `Wed, 09 Jun 2021 10:18:14 GMT`.
fn parse_http_date(raw: &str) -> Option<i64> {
    let mut rest = raw.trim();
    let (_, rest2) = rest.split_once(',')?;
    rest = rest2.trim();
    let parts: Vec<&str> = rest.split_whitespace().collect();
    let [day, month, year, time, _zone] = parts.as_slice() else {
        return None;
    };
    let month = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
        .iter()
        .position(|name| month.to_ascii_lowercase().starts_with(name))? as i64;
    let (hour, minute, second) = {
        let mut clock = time.split(':');
        (
            clock.next()?.parse::<i64>().ok()?,
            clock.next()?.parse::<i64>().ok()?,
            clock.next()?.parse::<i64>().ok()?,
        )
    };
    let days = days_from_civil(year.parse().ok()?, month + 1, day.parse().ok()?);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_keeps_each_cookie() {
        assert_eq!(
            cookie_headers("a=1; b=2; c=3", true),
            vec!["a=1".to_string(), "b=2".to_string(), "c=3".to_string()]
        );
    }

    #[test]
    fn unsplit_keeps_one_header() {
        assert_eq!(cookie_headers("a=1; b=2", false), vec!["a=1; b=2".to_string()]);
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;

    #[test]
    fn split_drops_empty_pieces() {
        assert_eq!(cookie_headers("a=1;;  ; b=2", true), vec!["a=1".to_string(), "b=2".to_string()]);
        assert_eq!(cookie_headers("", true), Vec::<String>::new(), "nothing to send");
    }

    #[test]
    fn a_non_utf8_header_is_skipped() {
        // A non-UTF-8 `Set-Cookie` cannot be parsed into a Netscape line, so it
        // must not be recorded and must not reach the jar.
        let log = ChangeLog::with_discard(true, false);
        let uri = Uri::from_static("https://example.com/");
        let invalid = HeaderValue::from_bytes(b"bad=\xff").unwrap();
        let valid = HeaderValue::from_static("good=1");
        let header = [&invalid, &valid];
        CookieStore::set_cookies(&log, &mut header.into_iter(), &uri);
        let lines = log.lines();
        assert_eq!(lines.len(), 1, "only the UTF-8 header is recorded");
        assert!(lines[0].contains("good"));
    }

    #[test]
    fn a_netscape_line_records_the_origin_host_without_the_leading_dot() {
        let uri = Uri::from_static("https://.EXAMPLE.com/some/path");
        let line = |cookie: &str| netscape_change(&uri, cookie).map(|change| change.1);
        // An expired cookie is a DELETE line with an empty value.
        let deleted = netscape_change(&uri, "gone=; Max-Age=0; Path=/x").unwrap();
        assert_eq!(deleted.0, "DELETE");
        assert_eq!(deleted.2.value, "");
        assert!(deleted.1.contains("/x"));
        // A cookie with no Path attribute defaults to the request directory.
        assert!(line("plain=1").unwrap().contains("\t/some\tFALSE\t0\tplain\t1"));
        // A Secure cookie flips the flag column.
        assert!(line("s=1; Secure").unwrap().contains("\tTRUE\t"));
        // A cookie without an `=` is ignored.
        assert_eq!(netscape_change(&uri, "novalue"), None);
        // A leading dot on the domain is stripped.
        let dotted = netscape_change(&uri, "d=1; Domain=.example.com").unwrap();
        assert!(dotted.1.starts_with("example.com\t"));
        // A Domain that does not domain-match the origin is rejected.
        assert_eq!(netscape_change(&uri, "d=1; Domain=other.example"), None);
        assert_eq!(dotted.2.name, "d");
    }

    #[test]
    fn set_cookies_records_lines_and_the_jar_survives_both_actions() {
        let log = ChangeLog::with_discard(true, false);
        let uri = Uri::from_static("https://example.com/");
        let keep = HeaderValue::from_static("id=1; Path=/");
        let drop = HeaderValue::from_static("id=; Max-Age=0");
        let header = [&keep, &drop];
        CookieStore::set_cookies(&log, &mut header.into_iter(), &uri);
        let lines = log.lines();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("SET\t"));
        assert!(lines[1].starts_with("DELETE\t"));
        // The DELETE removed the cookie, so no Cookie header is produced.
        assert!(
            matches!(CookieStore::cookies(&log, &uri, Version::HTTP_2), Cookies::Empty),
            "a deleted cookie leaves an empty jar"
        );

        let log = ChangeLog::with_discard(false, false);
        let header = [&HeaderValue::from_static("a=1")];
        CookieStore::set_cookies(&log, &mut header.into_iter(), &uri);
        // An unsplit jar produces a single compressed header.
        let cookies = CookieStore::cookies(&log, &uri, Version::HTTP_11);
        assert!(matches!(cookies, Cookies::Compressed(_)), "the header is compressed");
        if let Cookies::Compressed(value) = cookies {
            assert_eq!(value.to_str().unwrap(), "a=1");
        }
    }
}

#[cfg(test)]
mod branch_tests {
    use super::*;

    #[test]
    fn parse_set_cookie_reports_the_stored_shape() {
        let uri = Uri::from_static("https://www.example.com/a/b/page");
        let cookie = parse_set_cookie(&uri, "sid=abc; Path=/a; Secure; HttpOnly; Max-Age=60").unwrap();
        assert_eq!(cookie.name, "sid");
        assert_eq!(cookie.value, "abc");
        assert_eq!(cookie.domain, "www.example.com");
        assert!(cookie.host_only, "no Domain= means only the origin host");
        assert_eq!(cookie.path, "/a");
        assert!(cookie.secure && cookie.http_only);
        assert!(cookie.expires > 0, "Max-Age set a future time");
        // No Path attribute: the request directory, not the request path.
        assert_eq!(parse_set_cookie(&uri, "plain=1").unwrap().path, "/a/b");
        // A Domain= the origin does not match is rejected outright.
        assert!(parse_set_cookie(&uri, "x=1; Domain=other.example").is_none());
        // A field with no name is ignored.
        assert!(parse_set_cookie(&uri, "novalue").is_none());
    }

    #[test]
    fn a_header_that_is_not_a_cookie_line_is_skipped() {
        // `netscape_change` returns `None` for these, so `set_cookies` records
        // nothing and leaves the jar empty.
        let log = ChangeLog::with_discard(true, false);
        let uri = Uri::from_static("https://example.com/");
        let no_equals = HeaderValue::from_static("novalue");
        let empty_name = HeaderValue::from_static("=value");
        let headers = [&no_equals, &empty_name];
        CookieStore::set_cookies(&log, &mut headers.into_iter(), &uri);
        assert!(log.lines().is_empty(), "neither line is a cookie");
    }

    #[test]
    fn attributes_without_a_value_do_not_change_the_line() {
        // `Secure` and `HttpOnly` have no `=`, and `Path=/` carries its own
        // value; the parser keeps the source defaults for the rest.
        let uri = Uri::from_static("https://example.com/");
        let change = netscape_change(&uri, "id=1; HttpOnly; Secure; Path=/home").unwrap();
        assert_eq!(change.0, "SET");
        assert!(change.1.contains("/home"));
        assert!(change.1.contains("\tTRUE\t"), "Secure set");
    }

    #[test]
    fn the_jar_carries_every_attribute_a_binding_shows() {
        let log = ChangeLog::with_discard(true, false);
        let uri = Uri::from_static("https://www.example.com/a/b");
        let headers = [
            &HeaderValue::from_static("id=1; Path=/a; Secure; HttpOnly; Max-Age=60"),
            &HeaderValue::from_static("k=2; Domain=.example.com; Path=/"),
        ];
        CookieStore::set_cookies(&log, &mut headers.into_iter(), &uri);
        let jar = log.jar();
        assert_eq!(jar.len(), 2, "{jar:?}");
        let first = &jar[0];
        assert_eq!((first.name.as_str(), first.value.as_str()), ("id", "1"));
        assert_eq!(first.path, "/a");
        assert!(first.secure && first.http_only);
        assert!(first.host_only, "no Domain attribute: host-only");
        assert!(first.expires > unix_now(), "Max-Age moved the expiry into the future");
        let second = &jar[1];
        assert_eq!(second.domain, "example.com");
        assert!(!second.host_only, "a Domain attribute widens the match");
        assert_eq!(second.expires, 0, "no Max-Age or Expires: a session cookie");
        // Deleting the same name/domain/path removes it.
        let deleted = [&HeaderValue::from_static("id=; Path=/a; Max-Age=0")];
        CookieStore::set_cookies(&log, &mut deleted.into_iter(), &uri);
        assert_eq!(log.jar().len(), 1, "only the other cookie remains");
    }

    #[test]
    fn request_cookies_merge_into_one_header_over_http1() {
        let log = ChangeLog::with_discard(true, false);
        log.seed("session", "abc");
        let uri = Uri::from_static("https://example.com/");
        let Cookies::Compressed(value) = log.cookies_with(
            &uri,
            Version::HTTP_11,
            &[("session".to_string(), "xyz".to_string()), ("extra".to_string(), "1".to_string())],
        ) else {
            panic!("HTTP/1.1 keeps one combined header");
        };
        assert_eq!(value, "session=xyz; extra=1");
    }

    #[test]
    fn request_cookies_split_after_negotiation_over_http2() {
        let log = ChangeLog::with_discard(true, false);
        log.seed("a", "1");
        let uri = Uri::from_static("https://example.com/");
        let Cookies::Uncompressed(values) = log.cookies_with(&uri, Version::HTTP_2, &[("b".to_string(), "2".to_string())]) else {
            panic!("HTTP/2 splits when the preset does");
        };
        let values: Vec<&str> = values.iter().map(|value| value.to_str().unwrap()).collect();
        assert_eq!(values, ["a=1", "b=2"]);
    }

    #[test]
    fn the_wire_cookie_values_are_curl_cffi_s_lifo_order() {
        // curl_cffi reads libcurl's jar back last-in first-out, so `a`, `b`,
        // `c` added in that order go out reversed. The transport's own header
        // path keeps the jar's order; the wire spelling is this function.
        let log = ChangeLog::with_discard(true, false);
        for (name, value) in [("a", "1"), ("b", "2"), ("c", "3")] {
            log.seed(name, value);
        }
        let uri = Uri::from_static("https://example.com/");
        assert_eq!(log.wire_cookie_values(&uri, Version::HTTP_11, &[]), vec!["c=3; b=2; a=1"]);
        // A request's own cookie goes first, because curl_cffi adds it to the
        // jar last and reads it back first.
        assert_eq!(
            log.wire_cookie_values(&uri, Version::HTTP_11, &[("x".to_string(), "9".to_string())]),
            vec!["x=9; c=3; b=2; a=1"]
        );
    }

    #[test]
    fn a_discarding_store_logs_the_change_but_keeps_no_jar() {
        let log = ChangeLog::with_discard(true, true);
        let uri = Uri::from_static("https://example.com/");
        let header = [&HeaderValue::from_static("id=1; Path=/")];
        CookieStore::set_cookies(&log, &mut header.into_iter(), &uri);
        assert_eq!(log.lines().len(), 1, "the change is still logged");
        assert!(log.jar().is_empty(), "nothing is kept");
        assert!(
            matches!(CookieStore::cookies(&log, &uri, Version::HTTP_11), Cookies::Empty),
            "a later request carries nothing"
        );
    }

    #[test]
    fn an_expires_date_is_parsed_to_a_unix_time() {
        // The RFC 6265 cookie date format, with the day-of-week ignored.
        assert_eq!(parse_http_date("Wed, 09 Jun 2021 10:18:14 GMT"), Some(1623233894));
        assert_eq!(parse_http_date("not a date"), None);
        assert_eq!(parse_http_date("Wed, 09 Foo 2021 10:18:14 GMT"), None);
    }

    #[test]
    fn a_max_age_other_than_zero_keeps_the_cookie() {
        let uri = Uri::from_static("https://example.com/");
        let change = netscape_change(&uri, "id=1; Max-Age=60").unwrap();
        assert_eq!(change.0, "SET", "a positive max-age is not a delete");
        assert_eq!(change.2.value, "1");
    }

    #[test]
    fn a_domain_attribute_can_be_empty_and_falls_back_to_the_origin() {
        let uri = Uri::from_static("https://example.com/");
        let change = netscape_change(&uri, "id=1; Domain=").unwrap();
        assert!(change.1.starts_with("example.com\t"));
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    /// The one compressed `Cookie` header for `uri`, or `""` when none is sent.
    fn sent(log: &ChangeLog, uri: &'static str) -> String {
        let uri = Uri::from_static(uri);
        match CookieStore::cookies(log, &uri, Version::HTTP_11) {
            Cookies::Compressed(value) => value.to_str().unwrap().to_string(),
            Cookies::Empty => String::new(),
            Cookies::Uncompressed(values) => values.iter().map(|value| value.to_str().unwrap()).collect::<Vec<_>>().join("; "),
            _ => String::new(),
        }
    }

    fn jar_with(headers: &[&'static str], origin: &'static str) -> ChangeLog {
        let log = ChangeLog::with_discard(false, false);
        let uri = Uri::from_static(origin);
        let values: Vec<HeaderValue> = headers.iter().map(|header| HeaderValue::from_static(header)).collect();
        CookieStore::set_cookies(&log, &mut values.iter(), &uri);
        log
    }

    #[test]
    fn domain_path_and_secure_are_enforced_when_sending() {
        let log = jar_with(
            &[
                "plain=1; Path=/",
                "subonly=2; Path=/sub",
                "secureonly=4; Secure; Path=/",
                "hostonly=5; Path=/",
                "wide=6; Domain=.example.com; Path=/",
            ],
            "https://example.com/app/set",
        );

        // Plain HTTP on the origin host: no Secure cookie, no /sub cookie.
        assert_eq!(sent(&log, "http://example.com/app"), "plain=1; hostonly=5; wide=6");
        // HTTPS and a path under /sub: all five match; the longer path first.
        assert_eq!(
            sent(&log, "https://example.com/sub/x"),
            "subonly=2; plain=1; secureonly=4; hostonly=5; wide=6"
        );
        // A subdomain gets only the Domain cookie, never the host-only ones
        // (including the host-only cookie whose Path would match).
        assert_eq!(sent(&log, "https://sub.example.com/sub/x"), "wide=6");
        assert_eq!(
            sent(&log, "https://other.example/"),
            "",
            "Domain=example.com does not cover sibling domains"
        );
    }

    #[test]
    fn a_path_cookie_only_matches_its_subtree() {
        assert!(path_matches("/foo", "/foo"));
        assert!(path_matches("/foo/bar", "/foo"));
        assert!(path_matches("/foo/bar", "/foo/"));
        assert!(!path_matches("/foobar", "/foo"), "no match at a non-slash boundary");
        assert!(!path_matches("/foo", "/foo/"), "a trailing slash needs the slash");
        assert!(path_matches("/anything", "/"));
    }

    #[test]
    fn host_matching_respects_host_only_and_ip_addresses() {
        assert!(host_matches("example.com", "example.com", true));
        assert!(host_matches("a.example.com", "example.com", false));
        assert!(!host_matches("a.example.com", "example.com", true));
        assert!(!host_matches("badexample.com", "example.com", false));
        assert!(host_matches("127.0.0.1", "127.0.0.1", false));
        assert!(!host_matches("127.0.0.1", "0.0.1", false), "an IP Domain never suffix-matches");
    }

    #[test]
    fn the_default_path_is_the_request_directory() {
        assert_eq!(default_path(&Uri::from_static("https://example.com/a/b/c")), "/a/b");
        assert_eq!(default_path(&Uri::from_static("https://example.com/a")), "/");
        assert_eq!(default_path(&Uri::from_static("https://example.com/")), "/");
        assert_eq!(default_path(&Uri::from_static("https://example.com")), "/");
    }

    #[test]
    fn expired_cookies_are_dropped_from_the_jar_before_sending() {
        let log = ChangeLog::with_discard(false, false);
        log.jar.lock().unwrap().push(StoredCookie {
            name: "old".to_string(),
            value: "1".to_string(),
            domain: "example.com".to_string(),
            path: "/".to_string(),
            secure: false,
            http_only: false,
            expires: unix_now() - 1,
            host_only: true,
        });
        assert_eq!(sent(&log, "https://example.com/"), "");
        assert!(log.jar().is_empty(), "the expired entry is removed, not just hidden");
    }

    #[test]
    fn a_domain_for_another_site_is_rejected() {
        let uri = Uri::from_static("https://example.com/");
        assert!(netscape_change(&uri, "x=1; Domain=attacker.test").is_none());
        assert!(
            netscape_change(&uri, "x=1; Domain=sub.example.com").is_none(),
            "the origin may not claim a child domain"
        );
        assert!(netscape_change(&uri, "x=1; Domain=example.com").is_some());
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;

    #[test]
    fn a_cookie_line_for_a_uri_without_a_host_starts_empty() {
        // A relative URI has no host; the origin that the domain column would
        // name is then empty, and the line still parses.
        let uri = Uri::from_static("/relative/path");
        let change = netscape_change(&uri, "id=1").unwrap();
        assert!(change.1.starts_with("\tFALSE\t/"), "{:?}", change.1);
    }
}

#[cfg(test)]
mod jar_mutation_tests {
    use super::*;

    fn cookie(name: &str, value: &str, domain: &str, path: &str) -> StoredCookie {
        StoredCookie {
            name: name.to_string(),
            value: value.to_string(),
            domain: domain.to_string(),
            path: path.to_string(),
            secure: false,
            http_only: false,
            expires: 0,
            host_only: false,
        }
    }

    #[test]
    fn set_replaces_a_same_named_cookie_and_delete_removes_it() {
        let log = ChangeLog::with_discard(false, false);
        log.set(cookie("a", "1", "example.com", "/"));
        log.set(cookie("a", "2", "example.com", "/"));
        let jar = log.jar();
        assert_eq!(jar.len(), 1, "a same-key set replaces the old one");
        assert_eq!(jar[0].value, "2");
        log.set(cookie("b", "3", "example.com", "/"));
        assert_eq!(log.jar().len(), 2);
        assert!(log.delete("a", "example.com", "/"));
        assert!(!log.delete("a", "example.com", "/"), "the second delete is a miss");
        assert_eq!(log.jar().len(), 1);
        assert_eq!(log.clear(), 1);
        assert_eq!(log.clear(), 0);
        assert!(log.jar().is_empty());
    }

    #[test]
    fn wire_cookie_values_are_empty_without_a_match_and_split_by_version() {
        let log = ChangeLog::with_discard(false, false);
        log.set(cookie("a", "1", "example.com", "/"));
        let uri = Uri::from_static("https://example.com/");
        // No cookies for another origin.
        assert!(log.wire_cookie_values(&Uri::from_static("https://other.example/"), Version::HTTP_11, &[]).is_empty());
        // HTTP/2 and HTTP/3 split; HTTP/1.1 combines.
        let h2 = log.wire_cookie_values(&uri, Version::HTTP_2, &[]);
        assert_eq!(h2.len(), 1);
        let h11 = log.wire_cookie_values(&uri, Version::HTTP_11, &[]);
        assert_eq!(h11.len(), 1);
        // An extra request cookie joins the jar's set.
        let extra = vec![("b".to_string(), "2".to_string())];
        let combined = log.wire_cookie_values(&uri, Version::HTTP_11, &extra);
        assert!(combined[0].contains("b=2"), "{combined:?}");
    }

    #[test]
    fn an_overlay_store_layers_request_cookies_over_the_jar() {
        let log = std::sync::Arc::new(ChangeLog::with_discard(false, false));
        log.seed("a", "1");
        let overlay = OverlayCookies::new(std::sync::Arc::clone(&log), vec![("a".to_string(), "9".to_string())]);
        let uri = Uri::from_static("https://example.com/");
        let cookies = CookieStore::cookies(&overlay, &uri, Version::HTTP_11);
        let text = match &cookies {
            Cookies::Compressed(value) => value.to_str().ok().map(str::to_string),
            Cookies::Uncompressed(values) => Some(values.iter().filter_map(|value| value.to_str().ok()).collect::<Vec<_>>().join("; ")),
            Cookies::Empty => None,
            _ => None,
        };
        assert!(text.is_some_and(|text| text.contains("a=9")), "the request value wins");
        // A Set-Cookie through the overlay reaches the shared jar.
        let header = [&HeaderValue::from_static("b=2")];
        CookieStore::set_cookies(&overlay, &mut header.into_iter(), &uri);
        assert!(log.jar().iter().any(|cookie| cookie.name == "b"));
    }

    #[test]
    fn a_request_path_and_default_path_fall_back_to_root() {
        // An empty path is the root, and a path with no directory is the root.
        assert_eq!(request_path(&Uri::from_static("https://example.com")), "/");
        assert_eq!(default_path(&Uri::from_static("https://example.com")), "/");
        assert_eq!(default_path(&Uri::from_static("https://example.com/a/b/c")), "/a/b");
        // A URI whose path is a single segment has no directory either.
        assert_eq!(default_path(&Uri::from_static("https://example.com/only")), "/");
        // An origin-form URI with no path is the root; the empty-path arm is
        // unreachable from a parsed absolute URI.
        let origin: Uri = "https://example.com".parse().unwrap();
        assert_eq!(request_path(&origin), "/");
    }

    #[test]
    fn host_matches_whether_it_is_a_subdomain_or_an_ip() {
        assert!(host_matches("example.com", "", false), "an empty domain matches");
        assert!(host_matches("a.example.com", ".example.com", false));
        assert!(!host_matches("a.example.com", "example.com", true), "host-only is exact");
        assert!(!host_matches("1.2.3.4", "example.com", false), "an IP only matches exactly");
        assert!(host_matches("example.com", "example.com", true));
    }

    #[test]
    fn a_netscape_line_with_an_expires_date_records_the_time() {
        let uri = Uri::from_static("https://example.com/");
        let fed = netscape_change(&uri, "id=1; Expires=Wed, 21 Oct 2037 07:28:00 GMT; Path=/");
        let Some((action, _line, cookie)) = fed else { panic!("a valid Set-Cookie is recorded") };
        assert_eq!(action, "SET");
        assert!(cookie.expires > 0);
    }
}
