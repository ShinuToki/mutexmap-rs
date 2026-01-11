//! Allowlist module for filtering known safe objects
//!
//! Supports three modes:
//! 1. Default: Built-in filters for common noise (NVIDIA, Steam, etc.)
//! 2. Custom: User's external JSON extends the defaults
//! 3. No-defaults: Disable all internal filters

use serde::Deserialize;
use std::fs;

/// Allowlist configuration for filtering safe mutex/semaphore names
#[derive(Debug, Deserialize, Default, Clone)]
pub struct Allowlist {
    #[serde(default)]
    pub exact_matches: Vec<String>,
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub suffixes: Vec<String>,
    #[serde(default)]
    pub contains: Vec<String>,
}

impl Allowlist {
    /// Create allowlist with built-in defaults (hardcoded)
    /// These filter common Windows/third-party noise
    pub fn with_defaults() -> Self {
        Allowlist {
            exact_matches: vec![
                "AccessibilitySoundAgentRunning".to_string(),
                "Global\\AccessBridge-32".to_string(),
                "Global\\AccessBridge-64".to_string(),
                "DefaultSpoolerMutex".to_string(),
                "ZonesCounterMutex".to_string(),
                "ZonesLockedCacheCounterMutex".to_string(),
                "RasDialEventMutex".to_string(),
                "ShimCacheMutex".to_string(),
                "DBWinMutex".to_string(),
                "FontCachePort".to_string(),
                "Global\\I3EXEC".to_string(),
                "ZoneAttributeCacheCounterMutex".to_string(),
            ],
            prefixes: vec![
                // Windows internal
                "SM0:".to_string(),
                "Local\\SM0:".to_string(),
                "Local\\MSCTF.".to_string(),
                "Local\\WER".to_string(),
                "WER".to_string(),
                "Global\\CLR_".to_string(),
                "Global\\Cor_".to_string(),
                "Microsoft.".to_string(),
                "ShellZoneSemaphore_".to_string(),
                "_SHuassist.".to_string(),
                "_SHELL_".to_string(),
                "DXGIMemoryBitmapMutex_".to_string(),
                "DirectInput.".to_string(),
                // Common third-party
                "NvAppNvXDSync-".to_string(),
                "NVAppSync".to_string(),
                "SteamChrome_".to_string(),
                "SteamController_".to_string(),
                "PowerToys_".to_string(),
                "Citrix".to_string(),
                "TeamViewer".to_string(),
            ],
            suffixes: vec!["!dfMaintainer".to_string(), "!Connected".to_string()],
            contains: vec![
                // Windows internal patterns
                "Perf_Library".to_string(),
                "WilStaging".to_string(),
                "WilError".to_string(),
            ],
        }
    }

    /// Load allowlist from external JSON file
    pub fn load_from_file(path: &str) -> Result<Self, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read '{}': {}", path, e))?;
        serde_json::from_str(&content).map_err(|e| format!("Failed to parse '{}': {}", path, e))
    }

    /// Extend this allowlist with entries from another
    pub fn extend(&mut self, other: Allowlist) {
        self.exact_matches.extend(other.exact_matches);
        self.prefixes.extend(other.prefixes);
        self.suffixes.extend(other.suffixes);
        self.contains.extend(other.contains);
    }

    /// Check if a mutex/semaphore name is in the allowlist
    pub fn is_allowed(&self, name: &str) -> bool {
        if self.exact_matches.iter().any(|m| m == name) {
            return true;
        }
        if self.prefixes.iter().any(|p| name.starts_with(p)) {
            return true;
        }
        if self.suffixes.iter().any(|s| name.ends_with(s)) {
            return true;
        }
        if self.contains.iter().any(|c| name.contains(c)) {
            return true;
        }
        false
    }

    /// Get the total number of allowlist entries
    pub fn entry_count(&self) -> usize {
        self.exact_matches.len() + self.prefixes.len() + self.suffixes.len() + self.contains.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ==================== is_allowed() tests ====================

    #[test]
    fn test_exact_match() {
        let allowlist = Allowlist {
            exact_matches: vec!["TestMutex".to_string()],
            ..Default::default()
        };
        assert!(allowlist.is_allowed("TestMutex"));
        assert!(!allowlist.is_allowed("TestMutex2"));
        assert!(!allowlist.is_allowed("OtherMutex"));
    }

    #[test]
    fn test_prefix_match() {
        let allowlist = Allowlist {
            prefixes: vec!["Steam_".to_string()],
            ..Default::default()
        };
        assert!(allowlist.is_allowed("Steam_123"));
        assert!(allowlist.is_allowed("Steam_Controller"));
        assert!(!allowlist.is_allowed("NotSteam_123"));
    }

    #[test]
    fn test_suffix_match() {
        let allowlist = Allowlist {
            suffixes: vec!["_Mutex".to_string()],
            ..Default::default()
        };
        assert!(allowlist.is_allowed("App_Mutex"));
        assert!(allowlist.is_allowed("Global_Mutex"));
        assert!(!allowlist.is_allowed("Mutex_App"));
    }

    #[test]
    fn test_contains_match() {
        let allowlist = Allowlist {
            contains: vec!["Chrome".to_string()],
            ..Default::default()
        };
        assert!(allowlist.is_allowed("GoogleChromeUpdate"));
        assert!(allowlist.is_allowed("Chrome_Session"));
        assert!(!allowlist.is_allowed("Firefox_Session"));
    }

    #[test]
    fn test_no_match() {
        let allowlist = Allowlist {
            exact_matches: vec!["Exact".to_string()],
            prefixes: vec!["Pre_".to_string()],
            suffixes: vec!["_Suf".to_string()],
            contains: vec!["Mid".to_string()],
        };
        assert!(!allowlist.is_allowed("NoMatchHere"));
        assert!(!allowlist.is_allowed(""));
    }

    #[test]
    fn test_empty_input() {
        let allowlist = Allowlist::with_defaults();
        assert!(!allowlist.is_allowed(""));
    }

    #[test]
    fn test_case_sensitivity_exact() {
        // Windows kernel objects are case-insensitive
        // This test documents current behavior (case-sensitive)
        let allowlist = Allowlist {
            exact_matches: vec!["TestMutex".to_string()],
            ..Default::default()
        };
        // Current implementation is case-sensitive
        // If this fails after a fix, that's expected!
        assert!(!allowlist.is_allowed("testmutex"));
        assert!(!allowlist.is_allowed("TESTMUTEX"));
    }

    #[test]
    fn test_case_sensitivity_prefix() {
        let allowlist = Allowlist {
            prefixes: vec!["Steam".to_string()],
            ..Default::default()
        };
        // Current implementation is case-sensitive
        assert!(!allowlist.is_allowed("steam_controller"));
        assert!(!allowlist.is_allowed("STEAM_CONTROLLER"));
    }

    // ==================== extend() tests ====================

    #[test]
    fn test_extend_merges_entries() {
        let mut base = Allowlist {
            exact_matches: vec!["Base1".to_string()],
            prefixes: vec!["BaseP_".to_string()],
            ..Default::default()
        };
        let other = Allowlist {
            exact_matches: vec!["Other1".to_string()],
            prefixes: vec!["OtherP_".to_string()],
            suffixes: vec!["_OtherS".to_string()],
            contains: vec!["OtherC".to_string()],
        };

        base.extend(other);

        assert_eq!(base.exact_matches.len(), 2);
        assert_eq!(base.prefixes.len(), 2);
        assert_eq!(base.suffixes.len(), 1);
        assert_eq!(base.contains.len(), 1);
        assert!(base.is_allowed("Base1"));
        assert!(base.is_allowed("Other1"));
    }

    // ==================== entry_count() tests ====================

    #[test]
    fn test_entry_count() {
        let allowlist = Allowlist {
            exact_matches: vec!["A".to_string(), "B".to_string()],
            prefixes: vec!["C".to_string()],
            suffixes: vec!["D".to_string(), "E".to_string(), "F".to_string()],
            contains: vec![],
        };
        assert_eq!(allowlist.entry_count(), 6);
    }

    #[test]
    fn test_entry_count_empty() {
        let allowlist = Allowlist::default();
        assert_eq!(allowlist.entry_count(), 0);
    }

    // ==================== with_defaults() tests ====================

    #[test]
    fn test_with_defaults_not_empty() {
        let allowlist = Allowlist::with_defaults();
        assert!(allowlist.entry_count() > 0);
        // Verify some known defaults exist
        assert!(allowlist.is_allowed("DefaultSpoolerMutex"));
        assert!(allowlist.is_allowed("NvAppNvXDSync-12345"));
    }

    // ==================== load_from_file() tests ====================

    #[test]
    fn test_load_valid_json() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("allowlist.json");

        let json = r#"{
            "exact_matches": ["TestExact"],
            "prefixes": ["TestP_"],
            "suffixes": ["_TestS"],
            "contains": ["TestC"]
        }"#;

        std::fs::write(&file_path, json).expect("Failed to write temp file");

        let result = Allowlist::load_from_file(file_path.to_str().expect("Invalid path"));
        assert!(result.is_ok());
        let allowlist = result.expect("Should have loaded");
        assert!(allowlist.is_allowed("TestExact"));
        assert!(allowlist.is_allowed("TestP_Something"));
    }

    #[test]
    fn test_load_invalid_json() {
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("invalid.json");

        std::fs::write(&file_path, "{ not valid json }").expect("Failed to write");

        let result = Allowlist::load_from_file(file_path.to_str().expect("Invalid path"));
        assert!(result.is_err());
        assert!(
            result
                .expect_err("Should error")
                .contains("Failed to parse")
        );
    }

    #[test]
    fn test_load_missing_file() {
        let result = Allowlist::load_from_file("/nonexistent/path/file.json");
        assert!(result.is_err());
        assert!(result.expect_err("Should error").contains("Failed to read"));
    }

    #[test]
    fn test_load_partial_json() {
        // JSON with only some fields (others default to empty)
        let dir = tempfile::tempdir().expect("Failed to create temp dir");
        let file_path = dir.path().join("partial.json");

        let json = r#"{ "prefixes": ["Only_Prefix"] }"#;
        std::fs::write(&file_path, json).expect("Failed to write");

        let result = Allowlist::load_from_file(file_path.to_str().expect("Invalid path"));
        assert!(result.is_ok());
        let allowlist = result.expect("Should load");
        assert_eq!(allowlist.prefixes.len(), 1);
        assert_eq!(allowlist.exact_matches.len(), 0);
    }
}
