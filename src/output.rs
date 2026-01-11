//! Output formatting for terminal and file export

use crate::detector::ScanResult;
use anyhow::Result;
use tabled::{Table, Tabled};

/// Display-friendly representation for table output
#[derive(Tabled)]
struct TableRow {
    #[tabled(rename = "TYPE")]
    object_type: String,
    #[tabled(rename = "NAME")]
    name: String,
    #[tabled(rename = "STATUS")]
    status: String,
    #[tabled(rename = "RULE MATCHED")]
    rule_matched: String,
}

impl From<&ScanResult> for TableRow {
    fn from(result: &ScanResult) -> Self {
        Self {
            object_type: result.object_type.to_string(),
            name: truncate_string(&result.name, 40),
            status: result.verdict.to_string(),
            rule_matched: result
                .matched_rule
                .clone()
                .unwrap_or_else(|| "-".to_string()),
        }
    }
}

/// Print results as an ASCII table to stdout
pub fn format_table(results: &[ScanResult]) {
    if results.is_empty() {
        println!("No results to display.");
        return;
    }

    let rows: Vec<TableRow> = results.iter().map(TableRow::from).collect();
    let table = Table::new(rows).to_string();
    println!("{}", table);
}

/// Format results as JSON
pub fn format_json(results: &[ScanResult]) -> Result<String> {
    Ok(serde_json::to_string_pretty(results)?)
}

/// Format results as CSV
pub fn format_csv(results: &[ScanResult]) -> Result<String> {
    let mut output = String::from("timestamp,object_type,name,path,verdict,matched_rule\n");

    for result in results {
        output.push_str(&format!(
            "{},{},{},{},{},{}\n",
            result.timestamp.to_rfc3339(),
            result.object_type,
            escape_csv(&result.name),
            escape_csv(&result.path),
            result.verdict,
            result.matched_rule.as_deref().unwrap_or("")
        ));
    }

    Ok(output)
}

/// Escape a string for CSV output
fn escape_csv(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Truncate a string to a maximum length with ellipsis
fn truncate_string(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        // Use char_indices to safely handle UTF-8 boundaries
        let mut end = 0;
        for (idx, _) in s.char_indices() {
            if idx + 3 > max_len {
                break;
            }
            end = idx;
        }
        if end == 0 && max_len >= 3 {
            // Edge case: first char is multi-byte but we have room for "..."
            "...".to_string()
        } else if end == 0 {
            s.chars().take(max_len).collect()
        } else {
            format!("{}...", &s[..end])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::ObjectType;
    use chrono::Utc;

    // ==================== escape_csv() tests ====================

    #[test]
    fn test_escape_csv_no_special_chars() {
        assert_eq!(escape_csv("simple"), "simple");
        assert_eq!(escape_csv("hello_world"), "hello_world");
    }

    #[test]
    fn test_escape_csv_with_comma() {
        assert_eq!(escape_csv("hello,world"), "\"hello,world\"");
    }

    #[test]
    fn test_escape_csv_with_quotes() {
        assert_eq!(escape_csv("say \"hello\""), "\"say \"\"hello\"\"\"");
    }

    #[test]
    fn test_escape_csv_with_newline() {
        assert_eq!(escape_csv("line1\nline2"), "\"line1\nline2\"");
    }

    #[test]
    fn test_escape_csv_empty() {
        assert_eq!(escape_csv(""), "");
    }

    #[test]
    fn test_escape_csv_injection_equals() {
        // CSV injection: strings starting with = could be formulas
        // Current behavior: no special handling (documents current state)
        let result = escape_csv("=CMD|' /C calc'!A0");
        // If this contains comma/quote/newline, it gets quoted
        // Otherwise it passes through - this test documents behavior
        assert!(!result.is_empty());
    }

    #[test]
    fn test_escape_csv_injection_plus() {
        let result = escape_csv("+1+2");
        assert_eq!(result, "+1+2"); // No special chars, passes through
    }

    #[test]
    fn test_escape_csv_injection_minus() {
        let result = escape_csv("-1-2");
        assert_eq!(result, "-1-2");
    }

    #[test]
    fn test_escape_csv_injection_at() {
        let result = escape_csv("@SUM(1+1)");
        assert_eq!(result, "@SUM(1+1)");
    }

    // ==================== truncate_string() tests ====================

    #[test]
    fn test_truncate_short_string() {
        assert_eq!(truncate_string("hello", 10), "hello");
    }

    #[test]
    fn test_truncate_exact_length() {
        assert_eq!(truncate_string("hello", 5), "hello");
    }

    #[test]
    fn test_truncate_long_string() {
        let result = truncate_string("hello world", 8);
        assert!(result.ends_with("..."));
        assert!(result.len() <= 8);
    }

    #[test]
    fn test_truncate_empty() {
        assert_eq!(truncate_string("", 10), "");
    }

    #[test]
    fn test_truncate_utf8_emoji() {
        // Emoji is 4 bytes, should not be cut in half
        let emoji_string = "🎉hello";
        let result = truncate_string(emoji_string, 10);
        // Should not panic and should be valid UTF-8
        assert!(result.is_ascii() || result.chars().count() > 0);
    }

    #[test]
    fn test_truncate_utf8_multibyte() {
        // Japanese characters (3 bytes each)
        let japanese = "日本語テスト";
        let result = truncate_string(japanese, 10);
        // Should not panic and should be valid UTF-8
        for c in result.chars() {
            assert!(c.len_utf8() > 0);
        }
    }

    #[test]
    fn test_truncate_very_short_limit() {
        let result = truncate_string("hello world", 3);
        assert!(result.len() <= 3);
    }

    // ==================== format_json() tests ====================

    #[test]
    fn test_format_json_empty() {
        let results: Vec<ScanResult> = vec![];
        let json = format_json(&results);
        assert!(json.is_ok());
        assert_eq!(json.expect("Should format"), "[]");
    }

    #[test]
    fn test_format_json_with_results() {
        let results = vec![ScanResult {
            timestamp: Utc::now(),
            object_type: ObjectType::Mutant,
            name: "TestMutex".to_string(),
            path: "\\BaseNamedObjects\\TestMutex".to_string(),
            verdict: crate::detector::Verdict::Clean,
            matched_rule: None,
        }];
        let json = format_json(&results);
        assert!(json.is_ok());
        let output = json.expect("Should format");
        assert!(output.contains("TestMutex"));
        assert!(output.contains("Mutant"));
        assert!(output.contains("Clean"));
    }

    // ==================== format_csv() tests ====================

    #[test]
    fn test_format_csv_header() {
        let results: Vec<ScanResult> = vec![];
        let csv = format_csv(&results);
        assert!(csv.is_ok());
        let output = csv.expect("Should format");
        assert!(output.starts_with("timestamp,object_type,name,path,verdict,matched_rule\n"));
    }

    #[test]
    fn test_format_csv_with_results() {
        let results = vec![ScanResult {
            timestamp: Utc::now(),
            object_type: ObjectType::Semaphore,
            name: "TestSem".to_string(),
            path: "\\Test\\Path".to_string(),
            verdict: crate::detector::Verdict::Suspicious,
            matched_rule: Some("TestRule".to_string()),
        }];
        let csv = format_csv(&results);
        assert!(csv.is_ok());
        let output = csv.expect("Should format");
        assert!(output.contains("Semaphore"));
        assert!(output.contains("TestSem"));
        assert!(output.contains("SUSPICIOUS"));
        assert!(output.contains("TestRule"));
    }

    #[test]
    fn test_format_csv_escapes_special_chars() {
        let results = vec![ScanResult {
            timestamp: Utc::now(),
            object_type: ObjectType::Mutant,
            name: "Name,With,Commas".to_string(),
            path: "Path\"With\"Quotes".to_string(),
            verdict: crate::detector::Verdict::Clean,
            matched_rule: None,
        }];
        let csv = format_csv(&results);
        assert!(csv.is_ok());
        let output = csv.expect("Should format");
        // Commas should be quoted
        assert!(output.contains("\"Name,With,Commas\""));
    }
}
