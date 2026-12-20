//! Bounded per-module KV store backing `$persistentStore` and `$prefs`.
//!
//! Strictly avoids opening SQLite inside the iOS extension or App Group directory.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// Trait abstracting script persistent key-value storage.
pub trait XoScriptStore: Send + Sync {
    fn get(&self, namespace: &str, key: &str) -> Option<String>;
    fn set(&self, namespace: &str, key: &str, value: String) -> bool;
    fn remove(&self, namespace: &str, key: &str) -> bool;
}

/// Bounded in-memory KV store (default `128 KiB` per module namespace).
pub struct XoMemoryScriptStore {
    max_bytes_per_module: usize,
    data: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
}

impl Default for XoMemoryScriptStore {
    fn default() -> Self {
        Self::new(128 * 1024)
    }
}

impl XoMemoryScriptStore {
    #[must_use]
    pub fn new(max_bytes_per_module: usize) -> Self {
        Self {
            max_bytes_per_module,
            data: Mutex::new(BTreeMap::new()),
        }
    }
}

impl XoScriptStore for XoMemoryScriptStore {
    fn get(&self, namespace: &str, key: &str) -> Option<String> {
        self.data
            .lock()
            .ok()?
            .get(namespace)
            .and_then(|ns| ns.get(key))
            .cloned()
    }

    fn set(&self, namespace: &str, key: &str, value: String) -> bool {
        let Ok(mut root) = self.data.lock() else {
            return false;
        };
        let ns = root.entry(namespace.to_owned()).or_default();
        let existing_bytes: usize = ns
            .iter()
            .filter(|(k, _)| k.as_str() != key)
            .map(|(k, v)| k.len().saturating_add(v.len()))
            .sum();
        let needed = existing_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        if needed > self.max_bytes_per_module {
            return false;
        }
        ns.insert(key.to_owned(), value);
        true
    }

    fn remove(&self, namespace: &str, key: &str) -> bool {
        let Ok(mut root) = self.data.lock() else {
            return false;
        };
        root.get_mut(namespace)
            .is_some_and(|ns| ns.remove(key).is_some())
    }
}
