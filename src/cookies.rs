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

    fn cookies(&self, _uri: &Uri, version: Version) -> Cookies {
        let jar = self.jar.lock().expect("cookie jar");
        if jar.is_empty() {
            return Cookies::Empty;
        }
        let protocol = match version {
            Version::HTTP_2 | Version::HTTP_3 => CookieProtocol::Http2,
            _ => CookieProtocol::Http1,
        };
        let combined = jar.iter().map(|cookie| format!("{}={}", cookie.name, cookie.value)).collect::<Vec<_>>().join("; ");
        let split = policy::split_for(protocol, self.split_cookies);
        let values = cookie_headers(&combined, split);
        if split {
            Cookies::Uncompressed(values.into_iter().filter_map(|value| HeaderValue::from_str(&value).ok()).collect())
        } else {
            values.first().and_then(|value| HeaderValue::from_str(value).ok()).map(Cookies::Compressed).unwrap_or(Cookies::Empty)
        }
    }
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
    let mut path = "/".to_string();
    let origin = uri.host().unwrap_or("").trim_start_matches('.').to_string();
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
                path = raw.to_string();
            } else if key.eq_ignore_ascii_case("domain") && !raw.is_empty() {
                domain = raw.trim_start_matches('.').to_string();
                host_only = false;
            } else if key.eq_ignore_ascii_case("max-age") {
                if raw == "0" {
                    delete = true;
                    value.clear();
                } else if let Ok(seconds) = raw.parse::<i64>() {
                    expires = unix_now().saturating_add(seconds);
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
    existing.name.eq_ignore_ascii_case(&cookie.name) && existing.domain.eq_ignore_ascii_case(&cookie.domain) && existing.path == cookie.path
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
        // A cookie with no semicolon has no attributes and defaults to path /.
        assert!(line("plain=1").unwrap().contains("\t/\tFALSE\t0\tplain\t1"));
        // A Secure cookie flips the flag column.
        assert!(line("s=1; Secure").unwrap().contains("\tTRUE\t"));
        // A cookie without an `=` is ignored.
        assert_eq!(netscape_change(&uri, "novalue"), None);
        // A leading dot on the domain is stripped.
        let dotted = netscape_change(&uri, "d=1; Domain=.other.example").unwrap();
        assert!(dotted.1.starts_with("other.example\t"));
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
        let uri = Uri::from_static("https://example.com/a/b");
        let headers = [
            &HeaderValue::from_static("id=1; Path=/a; Secure; HttpOnly; Max-Age=60"),
            &HeaderValue::from_static("k=2; Domain=.other.example; Path=/"),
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
        assert_eq!(second.domain, "other.example");
        assert!(!second.host_only, "a Domain attribute widens the match");
        assert_eq!(second.expires, 0, "no Max-Age or Expires: a session cookie");
        // Deleting the same name/domain/path removes it.
        let deleted = [&HeaderValue::from_static("id=; Path=/a; Max-Age=0")];
        CookieStore::set_cookies(&log, &mut deleted.into_iter(), &uri);
        assert_eq!(log.jar().len(), 1, "only the other cookie remains");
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
