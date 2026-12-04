//! Secrets in content that leaves the VM become `<redacted>`.

use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde_json::Value;

pub const MASK: &str = "<redacted>";

struct Rules {
    /// Replaced whole.
    whole: Vec<Regex>,
    /// `prefix` group kept, the value replaced.
    keyed: Vec<Regex>,
}

fn rules() -> &'static Rules {
    static R: OnceLock<Rules> = OnceLock::new();
    R.get_or_init(|| {
        let re = |s: &str| Regex::new(s).expect("redaction pattern");
        Rules {
            whole: [
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----|$)",
                r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
                r"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
                r"\bgithub_pat_[A-Za-z0-9_]{30,}\b",
                r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
                r"\b[sr]k_(live|test)_[A-Za-z0-9]{16,}\b",
                r"\bsk-[A-Za-z0-9_-]{20,}\b",
                r"\btskey-[A-Za-z0-9-]{10,}\b",
                r"\bnpm_[A-Za-z0-9]{30,}\b",
                r"\bglpat-[A-Za-z0-9_-]{20,}\b",
                r"\bnyr_live_[a-z2-7]{26}\b",
                r"\bnyr_api_[a-z2-7]{32}\b",
                r"\bAIza[0-9A-Za-z_-]{35}\b",
                r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            ]
            .iter()
            .map(|s| re(s))
            .collect(),
            keyed: [
                // scheme://user:password@host
                r"(?P<prefix>[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(?P<suffix>@)",
                r"(?i)(?P<prefix>\bauthorization\s*[:=]\s*(bearer|basic|token)\s+)[^\s'\x22]+",
                // --password value, --token=value
                r"(?i)(?P<prefix>--?[a-z0-9_-]*(password|passwd|secret|token|api[_-]?key|auth[_-]?key|access[_-]?key|private[_-]?key|credentials?)[a-z0-9_-]*(=|\s+))[^\s'\x22]+",
                // key = value, key: value, "key": "value", KEY=value
                r#"(?i)(?P<prefix>\b[a-z0-9_.-]*(password|passwd|pwd|secret|token|api[_-]?key|apikey|auth[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credentials?|dsn)[a-z0-9_.-]*['"]?\s*[:=]\s*['"]?)[^\s'",;}]+"#,
            ]
            .iter()
            .map(|s| re(s))
            .collect(),
        }
    })
}

/// Redacts secrets in `s`; returns how many were replaced.
pub fn redact(s: &mut String) -> u32 {
    let r = rules();
    let mut n = 0;
    for re in &r.whole {
        if re.is_match(s) {
            let out = re.replace_all(s, |_: &Captures| {
                n += 1;
                MASK
            });
            *s = out.into_owned();
        }
    }
    for re in &r.keyed {
        if re.is_match(s) {
            let out = re.replace_all(s, |c: &Captures| {
                let value = c.get(0).map_or("", |m| m.as_str());
                let prefix = c.name("prefix").map_or("", |m| m.as_str());
                let suffix = c.name("suffix").map_or("", |m| m.as_str());
                let secret = &value[prefix.len()..value.len() - suffix.len()];
                if secret == MASK || secret.is_empty() {
                    return value.to_owned();
                }
                n += 1;
                format!("{prefix}{MASK}{suffix}")
            });
            *s = out.into_owned();
        }
    }
    n
}

/// Redacts every string in `v`, object keys excepted.
pub fn redact_value(v: &mut Value) -> u32 {
    match v {
        Value::String(s) => redact(s),
        Value::Array(a) => a.iter_mut().map(redact_value).sum(),
        Value::Object(o) => o.values_mut().map(redact_value).sum(),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> (String, u32) {
        let mut s = s.to_owned();
        let n = redact(&mut s);
        (s, n)
    }

    #[test]
    fn each_pattern() {
        for (input, gone) in [
            (
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----",
                "b3BlbnNzaC1rZXk",
            ),
            ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow", "MIIEow"),
            ("key AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE"),
            (
                "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "wJalrXUtnFEMI",
            ),
            ("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abc"),
            (
                "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz",
                "github_pat_11",
            ),
            ("xoxb-123456789012-abcdefghij", "xoxb-1234"),
            (
                "{\"token\": \"nyr_api_abcdefghijklmnopqrstuvwxyz234567\"}",
                "abcdefghijklmnop",
            ),
            (
                "echo nyr_api_abcdefghijklmnopqrstuvwxyz234567 | nyren login",
                "nyr_api_abc",
            ),
            ("sk_live_abcdefghijklmnop1234", "sk_live_abc"),
            ("OPENAI=sk-proj-abcdefghijklmnopqrstuvwxyz", "sk-proj"),
            ("tskey-auth-kAbCdEf1CNTRL-xyz123456", "tskey-auth"),
            (
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk",
                "eyJhbGci",
            ),
            ("Authorization: Bearer abc.def.ghi", "abc.def.ghi"),
            ("postgres://app:hunter2@db:5432/app", "hunter2"),
            ("mysql --password=hunter2 -u root", "hunter2"),
            ("curl --token hunter2 x", "hunter2"),
            ("DB_PASSWORD=hunter2", "hunter2"),
            ("\"api_key\": \"abc123def\"", "abc123def"),
            ("client_secret: s3cr3t", "s3cr3t"),
            ("export GITHUB_TOKEN=abcdef", "abcdef"),
            (
                "nyren install nyr_live_abcdefghijklmnopqrstuvwx27",
                "abcdefghijklmnopqrstuvwx27",
            ),
        ] {
            let (out, n) = r(input);
            assert!(n >= 1, "{input}: nothing redacted");
            assert!(!out.contains(gone), "{input} -> {out}");
            assert!(out.contains(MASK), "{out}");
        }
    }

    #[test]
    fn benign_text_is_untouched() {
        for s in [
            "server { listen 80; root /srv/app; }",
            "\"dependencies\": { \"ejs\": \"3.1.6\" }",
            "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "ExecStart=/usr/bin/node /srv/app/index.js",
        ] {
            let (out, n) = r(s);
            assert_eq!((out.as_str(), n), (s, 0), "{s}");
        }
    }

    #[test]
    fn redaction_is_idempotent_and_counted_in_values() {
        let mut v =
            serde_json::json!({"a": ["DB_PASSWORD=x1", {"b": "AKIAIOSFODNN7EXAMPLE"}], "n": 3});
        assert_eq!(redact_value(&mut v), 2);
        assert_eq!(redact_value(&mut v), 0);
    }
}
