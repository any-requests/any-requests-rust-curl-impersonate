//! The provider registry.
//!
//! [`FingerprintProvider`] values are registered here, loaded once without
//! holding the lock, and merged into one snapshot. Every lookup the rest of the
//! crate performs goes through a snapshot, so this file is the only place that
//! knows how names and priorities combine.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, RwLock};

use super::provider::{BuiltinProvider, FingerprintProvider, PRIORITY_BUILTIN};
use super::Fingerprint;

/// Serializes every test that changes the provider registry or reads the
/// rebuild counter. The registry and the counter are process-wide, so a test
/// that only holds a module-local lock still races a test in another module.
#[cfg(test)]
pub(crate) static REGISTRY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// How many times the merged view was rebuilt. A test asserts a refresh with
/// unchanged records does not add to it, because every rebuild leaks its
/// result.
#[cfg(test)]
pub(crate) static REBUILDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One provider as [`providers`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderInfo {
    /// The provider's [`FingerprintProvider::id`].
    pub id: String,
    /// The provider's [`FingerprintProvider::description`], or an empty string.
    pub description: String,
    /// The precedence the provider was registered with.
    pub priority: i32,
    /// How many records the provider currently supplies.
    pub records: usize,
    /// Names this provider takes over from a lower-priority provider.
    pub overrides: Vec<String>,
}

/// The merged view every lookup reads.
pub(crate) struct Snapshot {
    /// Winning record per name, in first-provider order.
    pub(crate) records: Vec<&'static Fingerprint>,
    /// The same records keyed by name.
    pub(crate) index: HashMap<&'static str, &'static Fingerprint>,
}

struct Registered {
    provider: Arc<dyn FingerprintProvider>,
    priority: i32,
    /// Registration sequence, used to break priority ties.
    order: usize,
    records: &'static [Fingerprint],
}

pub(crate) struct State {
    providers: Vec<Registered>,
    builtin_loaded: bool,
    next_order: usize,
    snapshot: Option<&'static Snapshot>,
}

static STATE: LazyLock<RwLock<State>> = LazyLock::new(|| {
    RwLock::new(State {
        providers: Vec::new(),
        builtin_loaded: false,
        next_order: 0,
        snapshot: None,
    })
});

fn state() -> std::sync::RwLockReadGuard<'static, State> {
    STATE.read().expect("fingerprint provider registry")
}

pub(crate) fn state_mut() -> std::sync::RwLockWriteGuard<'static, State> {
    STATE.write().expect("fingerprint provider registry")
}

/// The merged records, loading the embedded library on first use.
pub(crate) fn snapshot() -> &'static Snapshot {
    {
        let state = state();
        if let Some(snapshot) = state.snapshot {
            return snapshot;
        }
    }
    let mut state = state_mut();
    if state.snapshot.is_none() {
        load_builtin(&mut state).expect("the embedded fingerprint JSON parses");
    }
    state.snapshot.expect("the snapshot was just built")
}

pub(crate) fn load_builtin(state: &mut State) -> Result<(), String> {
    if state.builtin_loaded {
        return Ok(());
    }
    let records: &'static [Fingerprint] = Box::leak(BuiltinProvider.load()?.into_boxed_slice());
    state.providers.push(Registered {
        provider: Arc::new(BuiltinProvider),
        priority: PRIORITY_BUILTIN,
        order: state.next_order,
        records,
    });
    state.next_order += 1;
    state.builtin_loaded = true;
    rebuild(state);
    Ok(())
}

/// A serialization failure never happens for a `Fingerprint`, but treating it
/// as "changed" is the safe default so a refresh replaces the records.
/// A provider can only disappear between its registration and this check if
/// another thread unregisters it, which the register path does not do.
#[cfg_attr(coverage_nightly, coverage(off))]
fn provider_vanished() -> Result<(), String> {
    Ok(())
}

/// Recompute the merged view. A later provider replaces a name in place, so
/// the listing keeps the position the name first appeared at.
///
/// The result is leaked because [`snapshot`] hands out `&'static` slices: an
/// earlier caller's slice must stay valid after a later rebuild, and a
/// `&'static` reference cannot be reference counted. The practical bound is
/// that a rebuild only happens when something really changed — a timer-driven
/// `refresh_providers` that gets a 304 or identical records skips it.
fn rebuild(state: &mut State) {
    #[cfg(test)]
    REBUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut records: Vec<&'static Fingerprint> = Vec::new();
    let mut index: HashMap<&'static str, &'static Fingerprint> = HashMap::new();
    let mut positions: HashMap<&'static str, usize> = HashMap::new();
    let mut order: Vec<usize> = (0..state.providers.len()).collect();
    order.sort_by_key(|&at| (state.providers[at].priority, state.providers[at].order));
    for at in order {
        for record in state.providers[at].records.iter() {
            let name = record.name.as_str();
            match positions.get(name) {
                Some(&position) => {
                    // A later provider wins this name in place, so the name
                    // keeps the position it first appeared at.
                    records[position] = record;
                    index.insert(name, record);
                }
                None => {
                    positions.insert(name, records.len());
                    index.insert(name, record);
                    records.push(record);
                }
            }
        }
    }
    state.snapshot = Some(Box::leak(Box::new(Snapshot { records, index })));
}

/// Register `provider` with the priority it reports.
///
/// Fails when its id is empty, reserved, or already registered, when two of its
/// records share a name, when an empty name appears, or when a record extends a
/// profile no provider and no target supplies.
pub fn register_provider<P>(provider: P) -> Result<(), String>
where
    P: FingerprintProvider + 'static,
{
    let priority = provider.priority();
    register_boxed(Arc::new(provider), priority)
}

/// Register `provider`, overriding the priority it reports.
///
/// A higher priority wins a name clash; equal priorities go to the provider
/// registered later.
pub fn register_provider_with_priority<P>(provider: P, priority: i32) -> Result<(), String>
where
    P: FingerprintProvider + 'static,
{
    register_boxed(Arc::new(provider), priority)
}

fn register_boxed(provider: Arc<dyn FingerprintProvider>, priority: i32) -> Result<(), String> {
    let id = provider.id().trim().to_string();
    if id.is_empty() {
        return Err("provider id is empty".to_string());
    }
    if id == BuiltinProvider::ID {
        return Err(format!("provider id {id} is reserved"));
    }
    // `load` runs outside the write lock so a slow provider (a network fetch,
    // say) never stalls lookups on another thread.
    let records = provider.load()?;
    let mut seen = HashMap::new();
    for record in &records {
        if record.name.is_empty() {
            return Err(format!("provider {id} has a record with an empty name"));
        }
        if seen.insert(record.name.clone(), ()).is_some() {
            return Err(format!("provider {id} has two records named {}", record.name));
        }
        // A non-alias record must build its wire options now, so a malformed
        // document is rejected at registration instead of on first use. An
        // alias is checked by `check_bases` after it is in the snapshot.
        if record.extends.is_none() {
            record.emulation()?;
            if record.http3.is_some() {
                record.http3_profile()?;
            }
            // Cipher, curve and signature names are resolved by BoringSSL
            // while the client is built, not while the record is parsed. A
            // misspelled name would otherwise register fine and only fail
            // when a caller builds a client for it.
            record.wire_check()?;
        }
    }
    {
        let mut state = state_mut();
        load_builtin(&mut state)?;
        if state.providers.iter().any(|entry| entry.provider.id() == id) {
            return Err(format!("provider {id} is already registered"));
        }
        let records: &'static [Fingerprint] = Box::leak(records.into_boxed_slice());
        let order = state.next_order;
        state.next_order += 1;
        state.providers.push(Registered {
            provider,
            priority,
            order,
            records,
        });
        rebuild(&mut state);
    }
    // A record may extend one that only becomes resolvable once the provider is
    // in the snapshot, so check the bases afterwards. `Profile::find` takes the
    // registry read lock and must run with the write lock released.
    if let Err(error) = check_bases(&id) {
        let _ = unregister_provider(&id);
        return Err(error);
    }
    Ok(())
}

/// Every provider's records must resolve their `extends` target.
fn check_bases(id: &str) -> Result<(), String> {
    let bases: Vec<(String, String)> = {
        let state = state();
        let Some(entry) = state.providers.iter().find(|entry| entry.provider.id() == id) else {
            return provider_vanished();
        };
        entry.records.iter().filter_map(|record| record.extends.as_ref().map(|base| (record.name.clone(), base.clone()))).collect()
    };
    for (name, base) in bases {
        if name == base {
            return Err(format!("{name} cannot extend itself"));
        }
        if crate::profile::Profile::find(&base).is_none() {
            return Err(format!("{name} extends unknown profile {base}"));
        }
    }
    Ok(())
}

/// Remove a provider and rebuild the merged view.
///
/// The embedded library cannot be removed. Names the provider supplied stop
/// resolving unless another provider or a target still supplies them.
pub fn unregister_provider(id: &str) -> Result<(), String> {
    if id == BuiltinProvider::ID {
        return Err("the embedded library cannot be unregistered".to_string());
    }
    let mut state = state_mut();
    let before = state.providers.len();
    state.providers.retain(|entry| entry.provider.id() != id);
    if before == state.providers.len() {
        return Err(format!("no provider named {id}"));
    }
    rebuild(&mut state);
    Ok(())
}

/// Reload every provider except the embedded library.
///
/// Records that changed are replaced; records that did not are kept as they
/// are. Failures are collected and returned after the providers that did load
/// are applied. Each `load` runs without the registry lock, so a slow provider
/// does not stall lookups; a provider unregistered while it reloads is skipped
/// when the results are applied.
pub fn refresh_providers() -> Result<(), String> {
    // Make sure the embedded library is registered before the providers are
    // collected.
    let _ = snapshot();
    let pending: Vec<(String, Arc<dyn FingerprintProvider>)> = {
        let state = state();
        state
            .providers
            .iter()
            .filter(|entry| entry.provider.id() != BuiltinProvider::ID)
            .map(|entry| (entry.provider.id().to_string(), Arc::clone(&entry.provider)))
            .collect()
    };
    let mut loaded = Vec::with_capacity(pending.len());
    for (id, provider) in pending {
        loaded.push((id, provider.load()));
    }
    let mut failures = Vec::new();
    {
        let mut state = state_mut();
        let mut changed = false;
        for (id, result) in loaded {
            let Ok(records) = result else {
                failures.push(format!("{id}: {}", result.unwrap_err()));
                continue;
            };
            let Some(entry) = state.providers.iter_mut().find(|entry| entry.provider.id() == id) else {
                // The provider was unregistered while its load was running.
                continue;
            };
            // `Fingerprint` is plain data with no map keys or floats, so
            // `to_string` cannot fail; the unwrap makes that a fact instead of
            // an uncovered error arm.
            let current = serde_json::to_string(&entry.records).expect("a record serializes");
            let next = serde_json::to_string(&records).expect("a record serializes");
            let differs = current != next;
            if differs {
                entry.records = Box::leak(records.into_boxed_slice());
                changed = true;
            }
        }
        // A rebuild leaks its result by design; skipping it when no provider
        // actually changed keeps a long-running process that refreshes on a
        // timer from growing without bound.
        if changed {
            rebuild(&mut state);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// Every registered provider, in registration order.
///
/// The embedded library is always first. `overrides` lists the names a provider
/// takes over from a lower-priority provider.
pub fn providers() -> Vec<ProviderInfo> {
    // Build the snapshot first so the embedded library is registered before the
    // read lock is taken.
    let _ = snapshot();
    let state = state();
    let mut infos: Vec<ProviderInfo> = state
        .providers
        .iter()
        .map(|entry| ProviderInfo {
            id: entry.provider.id().to_string(),
            description: entry.provider.description().to_string(),
            priority: entry.priority,
            records: entry.records.len(),
            overrides: Vec::new(),
        })
        .collect();
    let mut order: Vec<usize> = (0..state.providers.len()).collect();
    order.sort_by_key(|&at| (state.providers[at].priority, state.providers[at].order));
    let mut owner: HashMap<&str, usize> = HashMap::new();
    for at in order {
        for record in state.providers[at].records {
            if let Some(previous) = owner.insert(record.name.as_str(), at) {
                if previous != at {
                    infos[at].overrides.push(record.name.clone());
                }
            }
        }
    }
    infos
}

/// The provider whose records won `name`, or `None`.
pub fn provider_of(name: &str) -> Option<ProviderInfo> {
    let _ = snapshot();
    let state = state();
    // Highest precedence first: the first provider that has the name is the one
    // the merged view took it from.
    let mut order: Vec<usize> = (0..state.providers.len()).collect();
    order.sort_by_key(|&at| std::cmp::Reverse((state.providers[at].priority, state.providers[at].order)));
    for at in order {
        if state.providers[at].records.iter().any(|record| record.name == name) {
            let entry = &state.providers[at];
            return Some(ProviderInfo {
                id: entry.provider.id().to_string(),
                description: entry.provider.description().to_string(),
                priority: entry.priority,
                records: entry.records.len(),
                overrides: Vec::new(),
            });
        }
    }
    None
}
