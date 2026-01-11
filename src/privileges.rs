//! Privilege management for Windows token manipulation

use anyhow::{Context, Result};
use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

/// Attempt to enable SeDebugPrivilege on the current process token.
/// This allows the process to access objects owned by other users/System.
pub fn enable_debug_privilege() -> Result<()> {
    unsafe {
        let mut token_handle: HANDLE = HANDLE::default();

        // Open the current process token
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token_handle,
        )
        .context("Failed to open process token")?;

        // Ensure we close the handle when done
        let _guard = HandleGuard(token_handle);

        // Look up the LUID for SeDebugPrivilege
        let privilege_name: Vec<u16> = "SeDebugPrivilege\0".encode_utf16().collect();
        let mut luid = LUID::default();

        LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(privilege_name.as_ptr()), &mut luid)
            .context("Failed to lookup SeDebugPrivilege LUID")?;

        // Set up the TOKEN_PRIVILEGES structure
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        // Adjust the token privileges
        AdjustTokenPrivileges(token_handle, false, Some(&tp), 0, None, None)
            .context("Failed to adjust token privileges")?;

        Ok(())
    }
}

/// Check if the current process is running with elevated privileges
#[allow(dead_code)]
pub fn is_elevated() -> bool {
    use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TokenElevation};

    unsafe {
        let mut token_handle: HANDLE = HANDLE::default();

        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle).is_err() {
            return false;
        }

        let _guard = HandleGuard(token_handle);

        let mut elevation = TOKEN_ELEVATION::default();
        let mut return_length: u32 = 0;

        if GetTokenInformation(
            token_handle,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_length,
        )
        .is_err()
        {
            return false;
        }

        elevation.TokenIsElevated != 0
    }
}

/// RAII guard for Windows HANDLEs
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}
