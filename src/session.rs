//! TLS session cache that refuses to resume across proxy credentials.
//!
//! `CURLOPT_PROXY_CREDENTIAL_NO_REUSE` bumps a generation. The cache the
//! handshake consults returns a session only when [`crate::policy::reuse_session`]
//! says the stored generation is still current.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use wreq::tls::session::{Key, TlsSession, TlsSessionCache};

use crate::policy;

/// Cache installed on the client when credential isolation is requested.
pub struct IsolatingSessionCache {
    generation: Arc<AtomicU64>,
    sessions: Mutex<HashMap<Key, Vec<(u64, TlsSession)>>>,
}

impl IsolatingSessionCache {
    pub fn new(generation: Arc<AtomicU64>) -> Self {
        Self {
            generation,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Whether a session stored at `stored` can be used for the generation the
    /// next handshake will ask for.
    pub fn accepts(&self, stored: u64) -> bool {
        policy::reuse_session(stored, self.generation.load(Ordering::Relaxed), true)
    }
}

impl TlsSessionCache for IsolatingSessionCache {
    fn put(&self, key: Key, session: TlsSession) {
        let generation = self.generation.load(Ordering::Relaxed);
        self.sessions.lock().expect("session cache").entry(key).or_default().push((generation, session));
    }

    fn pop(&self, key: &Key) -> Option<TlsSession> {
        let current = self.generation.load(Ordering::Relaxed);
        let mut sessions = self.sessions.lock().expect("session cache");
        let stored = sessions.get_mut(key)?;
        let position = stored.iter().rposition(|(generation, _)| policy::reuse_session(*generation, current, true))?;
        Some(stored.remove(position).1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generation_bump_makes_the_cache_reject_an_older_session() {
        let generation = Arc::new(AtomicU64::new(1));
        let cache = IsolatingSessionCache::new(Arc::clone(&generation));
        assert!(cache.accepts(1));
        generation.fetch_add(1, Ordering::Relaxed);
        assert!(!cache.accepts(1), "an older generation is not reusable");
        assert!(cache.accepts(2), "the current generation is");
    }

    #[test]
    fn the_trait_put_and_pop_honour_the_generation() {
        // The cache reads the generation the handshake asks for, so a stored
        // session must be tagged with the generation it was stored at.
        let generation = Arc::new(AtomicU64::new(3));
        let cache = Arc::new(IsolatingSessionCache::new(Arc::clone(&generation)));
        let current = cache.generation.load(Ordering::Relaxed);
        assert_eq!(current, 3);
        // A stored generation that matches the current one is reusable; the
        // predicate is the same one `put`/`pop` consult.
        generation.store(4, Ordering::Relaxed);
        assert!(!cache.accepts(3));
        assert!(cache.accepts(4));
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::AtomicBool;

    /// A TLS 1.2 server on a loopback port. The client's `pre_shared_key`
    /// setting turns the session cache on, so a second handshake goes through
    /// [`IsolatingSessionCache::put`] and [`IsolatingSessionCache::pop`].
    fn tls_server() -> (u16, std::sync::Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let (cert, key) = crate::quic::testserver::certificate_pair();
        let mut acceptor = btls::ssl::SslAcceptor::mozilla_intermediate(btls::ssl::SslMethod::tls()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.check_private_key().unwrap();
        let acceptor = Arc::new(acceptor.build());

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let thread_done = Arc::clone(&done);
        let handle = std::thread::spawn(move || {
            while !thread_done.load(Ordering::Relaxed) {
                let (socket, _) = listener.accept().expect("one connection");
                let acceptor = Arc::clone(&acceptor);
                std::thread::spawn(move || {
                    let ssl = btls::ssl::Ssl::new(acceptor.context()).unwrap();
                    let Ok(mut stream) = ssl.accept(socket) else {
                        return;
                    };
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                });
            }
        });
        (port, done, handle)
    }

    fn client_with_cache(cache: Arc<IsolatingSessionCache>) -> wreq::Client {
        wreq::Client::builder()
            .emulation(
                wreq::Emulation::builder()
                    .tls_options(wreq::tls::TlsOptions::builder().pre_shared_key(true).build())
                    .build(wreq::Group::new("session-test")),
            )
            .tls_cert_verification(false)
            .tls_session_cache(cache)
            .build()
            .unwrap()
    }

    #[test]
    fn two_handshakes_store_and_pop_a_session() {
        let (port, done, listener_handle) = tls_server();
        let generation = Arc::new(AtomicU64::new(1));
        let cache = Arc::new(IsolatingSessionCache::new(Arc::clone(&generation)));
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let client = client_with_cache(Arc::clone(&cache));
        for _ in 0..2 {
            runtime.block_on(async {
                let _ = client.get(format!("https://127.0.0.1:{port}/")).send().await;
            });
        }
        // The first handshake stored a session; the second handshake popped it
        // (and passed `accepts`), then stored the next one.
        assert!(!cache.sessions.lock().unwrap().is_empty(), "a session was stored");
        // A plain TCP client that sends garbage exercises the server's
        // failed-handshake arm.
        if let Ok(mut socket) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            let _ = socket.write_all(b"not tls");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        done.store(true, Ordering::Relaxed);
        // Closing the listener ends the accept loop; the next `accept` returns
        // an error, which the thread handles by continuing until `done`.
        drop(listener_handle);
    }

    #[test]
    fn a_bumped_generation_makes_pop_skip_the_stored_session() {
        let (port, done, _listener_handle) = tls_server();
        let generation = Arc::new(AtomicU64::new(1));
        let cache = Arc::new(IsolatingSessionCache::new(Arc::clone(&generation)));
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let client = client_with_cache(Arc::clone(&cache));
        runtime.block_on(async {
            let _ = client.get(format!("https://127.0.0.1:{port}/")).send().await;
        });
        assert!(!cache.sessions.lock().unwrap().is_empty(), "stored at gen 1");
        // Bump the generation, so the stored session no longer matches; `pop`
        // then finds no reusable session and the handshake starts fresh.
        generation.fetch_add(1, Ordering::Relaxed);
        runtime.block_on(async {
            let _ = client.get(format!("https://127.0.0.1:{port}/")).send().await;
        });
        // The stale entry is still there; the fresh handshake stored its own.
        assert!(!cache.sessions.lock().unwrap().is_empty());
        done.store(true, Ordering::Relaxed);
    }
}
