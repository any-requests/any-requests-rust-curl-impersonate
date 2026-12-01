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

/// Cookie store the shipped client installs.
///
/// `set_cookies` records `CURLINFO_COOKIECHANGES` lines. `cookies` applies the
/// same HTTP-version split as [`cookie_headers`].
pub struct ChangeLog {
    changes: Mutex<Vec<String>>,
    jar: Mutex<Vec<(String, String)>>,
    /// Preset or caller `split_cookies`. HTTP/2 and HTTP/3 split only when set.
    split_cookies: bool,
}

impl ChangeLog {
    pub(crate) fn new(split_cookies: bool) -> Self {
        Self {
            changes: Mutex::new(Vec::new()),
            jar: Mutex::new(Vec::new()),
            split_cookies,
        }
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        self.changes.lock().expect("cookie changes").clone()
    }
}

impl CookieStore for ChangeLog {
    fn set_cookies(&self, cookie_headers: &mut dyn Iterator<Item = &HeaderValue>, uri: &Uri) {
        for header in cookie_headers {
            let Ok(text) = header.to_str() else {
                continue;
            };
            let Some((action, line, name, value)) = netscape_change(uri, text) else {
                continue;
            };
            self.changes.lock().expect("cookie changes").push(policy::cookie_change_line(&action, &line));
            let mut jar = self.jar.lock().expect("cookie jar");
            jar.retain(|(existing, _)| !existing.eq_ignore_ascii_case(&name));
            if action == "SET" {
                jar.push((name, value));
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
        let combined = jar.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("; ");
        let split = policy::split_for(protocol, self.split_cookies);
        let values = cookie_headers(&combined, split);
        if split {
            Cookies::Uncompressed(values.into_iter().filter_map(|value| HeaderValue::from_str(&value).ok()).collect())
        } else {
            values.first().and_then(|value| HeaderValue::from_str(value).ok()).map(Cookies::Compressed).unwrap_or(Cookies::Empty)
        }
    }
}

fn netscape_change(uri: &Uri, set_cookie: &str) -> Option<(String, String, String, String)> {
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
    let mut domain = uri.host().unwrap_or("").trim_start_matches('.').to_string();
    let mut secure = false;
    let mut delete = value.is_empty();
    if let Some(rest) = rest {
        for attribute in rest.split(';') {
            let attribute = attribute.trim();
            if attribute.eq_ignore_ascii_case("secure") {
                secure = true;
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
            } else if key.eq_ignore_ascii_case("max-age") && raw == "0" {
                delete = true;
                value.clear();
            }
        }
    }
    let tail = "FALSE";
    let secure_flag = if secure { "TRUE" } else { "FALSE" };
    let line = format!("{domain}\t{tail}\t{path}\t{secure_flag}\t0\t{name}\t{value}");
    let action = if delete { "DELETE" } else { "SET" };
    Some((action.to_string(), line, name.to_string(), value))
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
        let log = ChangeLog::new(true);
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
        assert_eq!(deleted.3, "");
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
        assert_eq!(dotted.2, "d");
    }

    #[test]
    fn set_cookies_records_lines_and_the_jar_survives_both_actions() {
        let log = ChangeLog::new(true);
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

        let log = ChangeLog::new(false);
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
        let log = ChangeLog::new(true);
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
    fn a_max_age_other_than_zero_keeps_the_cookie() {
        let uri = Uri::from_static("https://example.com/");
        let change = netscape_change(&uri, "id=1; Max-Age=60").unwrap();
        assert_eq!(change.0, "SET", "a positive max-age is not a delete");
        assert_eq!(change.3, "1");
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
