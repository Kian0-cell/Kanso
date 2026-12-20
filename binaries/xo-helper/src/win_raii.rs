//! Minimal RAII guards for Win32 handles, `LocalFree`, `FwpmEngineClose0`, and `FwpmFreeMemory0`.

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod win {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmFreeMemory0,
    };

    /// Owned Win32 `HANDLE` released via `CloseHandle`.
    pub struct XoWinHandle(pub HANDLE);

    impl XoWinHandle {
        /// Wrap a non-null Win32 handle; returns `None` if null or `INVALID_HANDLE_VALUE`.
        #[must_use]
        pub fn new(raw: HANDLE) -> Option<Self> {
            if raw.is_null() || raw == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(raw))
            }
        }
    }

    impl Drop for XoWinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Handle ownership is unique to `XoWinHandle` and closed once here.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    /// Owned pointer allocated by Win32 `LocalAlloc` / `ConvertSidToStringSidW` (`LocalFree`).
    pub struct XoLocalMem(pub *mut core::ffi::c_void);

    impl Drop for XoLocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Allocated by Win32 LocalAlloc; freed exactly once.
                unsafe {
                    let _ = LocalFree(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    /// Owned WFP engine session handle closed via `FwpmEngineClose0`.
    pub struct XoFwpmEngine(pub HANDLE);

    impl Drop for XoFwpmEngine {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Valid handle returned by `FwpmEngineOpen0`; closed once here.
                unsafe {
                    let _ = FwpmEngineClose0(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    /// Owned WFP memory buffer allocated by `FwpmGetAppIdFromFileName0` (`FwpmFreeMemory0`).
    pub struct XoFwpmMem(pub *mut core::ffi::c_void);

    impl Drop for XoFwpmMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Pointer allocated by WFP API; `FwpmFreeMemory0` expects `*mut *mut c_void`.
                unsafe {
                    FwpmFreeMemory0(&mut self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }
}
