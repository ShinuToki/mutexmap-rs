//! Detection engine using yara-x for pattern matching

use crate::collector::{KernelObject, ObjectType};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;

/// Default YARA rules embedded in the binary
const DEFAULT_RULES: &str = include_str!("rules.yar");

/// Verdict levels for scan results
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Verdict {
    Clean,
    Suspicious,
    Critical,
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Verdict::Clean => write!(f, "CLEAN"),
            Verdict::Suspicious => write!(f, "SUSPICIOUS"),
            Verdict::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Result of scanning a single object
#[derive(Debug, Clone, Serialize)]
pub struct ScanResult {
    pub timestamp: DateTime<Utc>,
    pub object_type: ObjectType,
    pub name: String,
    pub path: String,
    pub verdict: Verdict,
    pub matched_rule: Option<String>,
}

impl ScanResult {
    pub fn is_clean(&self) -> bool {
        self.verdict == Verdict::Clean
    }

    pub fn is_critical(&self) -> bool {
        self.verdict == Verdict::Critical
    }
}

/// YARA-based threat detector
pub struct Detector {
    rules: yara_x::Rules,
    rule_count: usize,
}

impl Detector {
    /// Create a detector with the default embedded rules
    pub fn with_default_rules() -> Result<Self> {
        Self::from_source(DEFAULT_RULES)
    }

    /// Create a detector from a YARA rules file
    pub fn from_file(path: &str) -> Result<Self> {
        let source = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read rules file: {}", path))?;
        Self::from_source(&source)
    }

    /// Create a detector from YARA source code
    fn from_source(source: &str) -> Result<Self> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(source)
            .context("Failed to compile YARA rules")?;

        let rules = compiler.build();
        let rule_count = rules.iter().count();

        Ok(Self { rules, rule_count })
    }

    /// Get the number of loaded rules
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Scan a kernel object and return the result
    pub fn scan(&self, object: &KernelObject) -> ScanResult {
        let result = self.scan_string(&object.name);
        ScanResult {
            timestamp: Utc::now(),
            object_type: object.object_type.clone(),
            name: object.name.clone(),
            path: object.path.clone(),
            verdict: result.verdict,
            matched_rule: result.matched_rule,
        }
    }

    /// Scan a string (for lookup command)
    pub fn scan_string(&self, name: &str) -> ScanResult {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let scan_results = scanner.scan(name.as_bytes());

        match scan_results {
            Ok(results) => {
                let matching: Vec<_> = results.matching_rules().collect();
                if matching.is_empty() {
                    ScanResult {
                        timestamp: Utc::now(),
                        object_type: ObjectType::Mutant,
                        name: name.to_string(),
                        path: String::new(),
                        verdict: Verdict::Clean,
                        matched_rule: None,
                    }
                } else if let Some(rule) = matching.first() {
                    // Get the first matching rule
                    let rule_name = rule.identifier().to_string();

                    // Determine severity based on rule metadata or name
                    let verdict = if rule_name.contains("Ransomware")
                        || rule_name.contains("RAT")
                        || rule_name.contains("Trojan")
                        || rule_name.contains("Critical")
                    {
                        Verdict::Critical
                    } else {
                        Verdict::Suspicious
                    };

                    ScanResult {
                        timestamp: Utc::now(),
                        object_type: ObjectType::Mutant,
                        name: name.to_string(),
                        path: String::new(),
                        verdict,
                        matched_rule: Some(rule_name),
                    }
                } else {
                    // This branch is unreachable since we checked !is_empty()
                    unreachable!("matching is non-empty")
                }
            }
            Err(_) => ScanResult {
                timestamp: Utc::now(),
                object_type: ObjectType::Mutant,
                name: name.to_string(),
                path: String::new(),
                verdict: Verdict::Clean,
                matched_rule: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ==================== Verdict Display tests ====================

    #[test]
    fn test_verdict_display() {
        assert_eq!(format!("{}", Verdict::Clean), "CLEAN");
        assert_eq!(format!("{}", Verdict::Suspicious), "SUSPICIOUS");
        assert_eq!(format!("{}", Verdict::Critical), "CRITICAL");
    }

    #[test]
    fn test_verdict_equality() {
        assert_eq!(Verdict::Clean, Verdict::Clean);
        assert_ne!(Verdict::Clean, Verdict::Suspicious);
        assert_ne!(Verdict::Suspicious, Verdict::Critical);
    }

    // ==================== ScanResult tests ====================

    #[test]
    fn test_scan_result_is_clean() {
        let result = ScanResult {
            timestamp: Utc::now(),
            object_type: ObjectType::Mutant,
            name: "test".to_string(),
            path: String::new(),
            verdict: Verdict::Clean,
            matched_rule: None,
        };
        assert!(result.is_clean());
        assert!(!result.is_critical());
    }

    #[test]
    fn test_scan_result_is_critical() {
        let result = ScanResult {
            timestamp: Utc::now(),
            object_type: ObjectType::Mutant,
            name: "test".to_string(),
            path: String::new(),
            verdict: Verdict::Critical,
            matched_rule: Some("TestRule".to_string()),
        };
        assert!(!result.is_clean());
        assert!(result.is_critical());
    }

    // ==================== Detector creation tests ====================

    #[test]
    fn test_with_default_rules_loads() {
        let detector = Detector::with_default_rules();
        assert!(detector.is_ok());
        let detector = detector.expect("Should load default rules");
        assert!(detector.rule_count() > 0);
    }

    #[test]
    fn test_from_source_valid_rule() {
        let rule = r#"
            rule TestRule {
                strings:
                    $a = "malware"
                condition:
                    $a
            }
        "#;
        let detector = Detector::from_source(rule);
        assert!(detector.is_ok());
        assert_eq!(detector.expect("Should compile").rule_count(), 1);
    }

    #[test]
    fn test_from_source_multiple_rules() {
        let rules = r#"
            rule Rule1 { strings: $a = "evil" condition: $a }
            rule Rule2 { strings: $b = "bad" condition: $b }
        "#;
        let detector = Detector::from_source(rules);
        assert!(detector.is_ok());
        assert_eq!(detector.expect("Should compile").rule_count(), 2);
    }

    #[test]
    fn test_from_source_invalid_rule() {
        let invalid = "this is not valid yara syntax";
        let detector = Detector::from_source(invalid);
        assert!(detector.is_err());
    }

    // ==================== scan_string() tests with inline rules ====================

    #[test]
    fn test_scan_string_clean() {
        let rule = r#"rule Test { strings: $a = "malware" condition: $a }"#;
        let detector = Detector::from_source(rule).expect("Should compile");

        let result = detector.scan_string("innocent_mutex_name");
        assert!(result.is_clean());
        assert!(result.matched_rule.is_none());
    }

    #[test]
    fn test_scan_string_suspicious_match() {
        // Rule without Critical keywords = Suspicious verdict
        let rule = r#"rule Generic_Malware { strings: $a = "evil" condition: $a }"#;
        let detector = Detector::from_source(rule).expect("Should compile");

        let result = detector.scan_string("evil_mutex");
        assert!(!result.is_clean());
        assert_eq!(result.verdict, Verdict::Suspicious);
        assert_eq!(result.matched_rule, Some("Generic_Malware".to_string()));
    }

    #[test]
    fn test_scan_string_critical_ransomware() {
        // Rule with "Ransomware" in name = Critical verdict
        let rule = r#"rule Test_Ransomware { strings: $a = "locker" condition: $a }"#;
        let detector = Detector::from_source(rule).expect("Should compile");

        let result = detector.scan_string("file_locker_mutex");
        assert!(result.is_critical());
        assert_eq!(result.matched_rule, Some("Test_Ransomware".to_string()));
    }

    #[test]
    fn test_scan_string_critical_rat() {
        let rule = r#"rule Evil_RAT { strings: $a = "backdoor" condition: $a }"#;
        let detector = Detector::from_source(rule).expect("Should compile");

        let result = detector.scan_string("backdoor_mutex");
        assert!(result.is_critical());
    }

    #[test]
    fn test_scan_string_critical_trojan() {
        let rule = r#"rule Banking_Trojan { strings: $a = "stealer" condition: $a }"#;
        let detector = Detector::from_source(rule).expect("Should compile");

        let result = detector.scan_string("stealer_session");
        assert!(result.is_critical());
    }

    #[test]
    fn test_scan_string_case_insensitive_yara() {
        // YARA nocase modifier
        let rule = r#"rule Test { strings: $a = "MALWARE" nocase condition: $a }"#;
        let detector = Detector::from_source(rule).expect("Should compile");

        let result = detector.scan_string("malware_mutex");
        assert!(!result.is_clean());
    }

    #[test]
    fn test_scan_string_empty_input() {
        let rule = r#"rule Test { strings: $a = "evil" condition: $a }"#;
        let detector = Detector::from_source(rule).expect("Should compile");

        let result = detector.scan_string("");
        assert!(result.is_clean());
    }

    // ==================== First match priority test ====================

    #[test]
    fn test_scan_string_first_match_priority() {
        // If multiple rules match, we use the first one
        let rules = r#"
            rule Alpha { strings: $a = "test" condition: $a }
            rule Beta { strings: $b = "test" condition: $b }
        "#;
        let detector = Detector::from_source(rules).expect("Should compile");

        let result = detector.scan_string("test_mutex");
        // Should match one of them (order depends on YARA internal order)
        assert!(result.matched_rule.is_some());
    }
}
