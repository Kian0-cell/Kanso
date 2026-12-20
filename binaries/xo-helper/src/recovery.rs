//! Crash-resilient `RecoveryJournal` persisted atomically in the helper's private
//! directory BEFORE mutating any OS network setting (NRPT, SMHNR, routes, DNS).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use xo_core::XoError;
use xo_ipc::write_atomic_file;

/// Journal filename stored inside `helper_data_dir` (SYSTEM / Admins only).
pub const XO_RECOVERY_JOURNAL_FILE: &str = "xo-recovery-journal.json";

/// Saved OS route added for the TUN adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoSavedRoute {
    pub destination_prefix: String,
    pub interface_luid: u64,
}

/// Snapshot of original system configuration prior to tunnel activation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XoRecoveryJournal {
    /// `true` while any OS mutation made by `XoHelperService` is live.
    pub dirty: bool,
    /// Original value of `DisableSmartNameResolution` (`None` = value did not exist).
    pub orig_disable_smart_name_res: Option<u32>,
    /// Original value of `DisableParallelAandAAAA` (`None` = value did not exist).
    pub orig_disable_parallel_a_aaaa: Option<u32>,
    /// Names of NRPT subkeys created by us (strictly `Xo-*` prefix).
    pub created_nrpt_rule_names: Vec<String>,
    /// Routes installed by us.
    pub added_routes: Vec<XoSavedRoute>,
    /// Active Wintun adapter LUID if created.
    pub adapter_luid: Option<u64>,
}

/// Concrete restoration plan derived from a dirty journal (testable cross-platform).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XoRecoveryPlan {
    /// Only `Xo-*` NRPT subkeys are ever deleted.
    pub delete_nrpt_keys: Vec<String>,
    /// Restore or delete `DisableSmartNameResolution`.
    pub restore_smhnr: XoRegRestoreAction,
    /// Restore or delete `DisableParallelAandAAAA`.
    pub restore_parallel_aaaa: XoRegRestoreAction,
    /// Routes to remove.
    pub remove_routes: Vec<XoSavedRoute>,
}

/// Explicit registry value restoration intent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum XoRegRestoreAction {
    /// No mutation was recorded; leave untouched.
    #[default]
    Untouched,
    /// Value did not exist originally -> delete it.
    DeleteValue,
    /// Value existed originally -> restore exact DWORD.
    SetDword(u32),
}

impl XoRecoveryJournal {
    /// Load journal from `dir/xo-recovery-journal.json`, or return clean default if absent.
    pub fn load(dir: &Path) -> Result<Self, XoError> {
        let path = dir.join(XO_RECOVERY_JOURNAL_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = fs::read(&path)?;
        let journal: Self = serde_json::from_slice(&bytes)
            .map_err(|e| XoError::SystemPolicy(format!("parse recovery journal: {e}")))?;
        Ok(journal)
    }

    /// Persist atomically (`tmp -> sync_all -> rename`) **before** touching the OS.
    pub fn save_atomic(&self, dir: &Path) -> Result<PathBuf, XoError> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| XoError::SystemPolicy(format!("serialize recovery journal: {e}")))?;
        write_atomic_file(dir, XO_RECOVERY_JOURNAL_FILE, &bytes)
    }

    /// Build a strictly scoped restoration plan (filters out any non-`Xo-` NRPT key!).
    #[must_use]
    pub fn build_restore_plan(&self, smhnr_was_modified: bool, parallel_was_modified: bool) -> XoRecoveryPlan {
        if !self.dirty {
            return XoRecoveryPlan::default();
        }
        let delete_nrpt_keys = self
            .created_nrpt_rule_names
            .iter()
            .filter(|name| name.starts_with("Xo-"))
            .cloned()
            .collect();
        let restore_smhnr = if smhnr_was_modified {
            match self.orig_disable_smart_name_res {
                Some(v) => XoRegRestoreAction::SetDword(v),
                None => XoRegRestoreAction::DeleteValue,
            }
        } else {
            XoRegRestoreAction::Untouched
        };
        let restore_parallel_aaaa = if parallel_was_modified {
            match self.orig_disable_parallel_a_aaaa {
                Some(v) => XoRegRestoreAction::SetDword(v),
                None => XoRegRestoreAction::DeleteValue,
            }
        } else {
            XoRegRestoreAction::Untouched
        };
        XoRecoveryPlan {
            delete_nrpt_keys,
            restore_smhnr,
            restore_parallel_aaaa,
            remove_routes: self.added_routes.clone(),
        }
    }

    /// Clear journal dirty flag and save atomically after successful restoration.
    pub fn mark_clean_and_save(&mut self, dir: &Path) -> Result<(), XoError> {
        *self = Self::default();
        let _ = self.save_atomic(dir)?;
        Ok(())
    }
}

/// Best-effort DNS resolver cache flush via `System32\dnsapi.dll!DnsFlushResolverCache`.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn flush_dns_resolver_cache() -> bool {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    let dll: Vec<u16> = "dnsapi.dll".encode_utf16().chain(Some(0)).collect();
    // SAFETY: Loads a standard Windows system library by filename.
    let module = unsafe { LoadLibraryW(dll.as_ptr()) };
    if module.is_null() {
        return false;
    }
    // SAFETY: `DnsFlushResolverCache` takes zero arguments and returns BOOL.
    let sym = unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) };
    if let Some(func) = sym {
        let flush_fn: unsafe extern "system" fn() -> i32 = unsafe { std::mem::transmute(func) };
        unsafe { flush_fn() != 0 }
    } else {
        false
    }
}

#[cfg(not(windows))]
pub fn flush_dns_resolver_cache() -> bool {
    false
}
