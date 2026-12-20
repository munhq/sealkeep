//! Redaction of secret values from a byte stream.
//!
//! A command that gets a secret in its environment can print it: `env`, a debug log, an
//! error that echoes a request. The agent reads that output, so each value is replaced
//! before the output leaves sealkeep. A value is also matched in the encoded forms that
//! tools commonly print: JSON-escaped, percent-encoded and base64.
//!
//! The stream comes in chunks, and a value can cross a chunk boundary. The redactor
//! holds back the last `longest pattern - 1` bytes of each chunk, so a match that starts
//! in one chunk and ends in the next is still found.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

/// Values shorter than this are not redacted: a 1-3 byte pattern would replace common
/// text in the output, and such a value is not a credential.
pub const MIN_REDACT_LEN: usize = 4;

const SECRET_WORDS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "PWD",
    "DSN",
    "PRIVATE",
    "CREDENTIAL",
    "AUTH",
    "SALT",
    "COOKIE",
    "SESSION",
    "WEBHOOK",
    "SIGNING",
    "MNEMONIC",
    "SEED",
    "CERT",
    "BEARER",
];

/// Words of keys that name configuration: their values stay readable in the output.
const CONFIG_WORDS: &[&str] = &[
    "PORT", "HOST", "URL", "URI", "ENDPOINT", "DOMAIN", "ORIGIN", "ENV", "LEVEL", "MODE", "NAME",
    "USER", "USERNAME", "EMAIL", "ID", "REGION", "ZONE", "MODEL", "PROVIDER", "ENABLED", "PATH",
    "DIR", "PREFIX", "TIMEOUT", "VERSION", "DB", "DATABASE", "SCHEMA", "LOCALE", "LANG", "TZ",
];

/// Whether a key names a secret.
pub fn secret_key_name(key: &str) -> bool {
    if crate::dotenv::is_login_key(key) {
        return true;
    }
    let k = key.to_ascii_uppercase();
    SECRET_WORDS.iter().any(|w| k.contains(w))
}

/// Whether a key names configuration: one of its `_` parts is a config word, and no
/// part of it names a secret.
pub fn config_key_name(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    !secret_key_name(key) && k.split(['_', '-', '.']).any(|p| CONFIG_WORDS.contains(&p))
}

/// `scheme://user:password@host`
pub fn url_with_password(value: &str) -> bool {
    value
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once('@'))
        .is_some_and(|(userinfo, _)| userinfo.contains(':'))
}

/// Whether a value looks like configuration: a URL with no password and no credential
/// in its query, or a short word, number, host or address (15 characters or less).
pub fn config_value(value: &str) -> bool {
    if value.contains("://") {
        let v = value.to_ascii_lowercase();
        return !url_with_password(value)
            && !["token=", "key=", "secret=", "password=", "sig="]
                .iter()
                .any(|q| v.contains(q));
    }
    value.len() <= 15
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/@-".contains(c))
}

/// Values that are settings and never credentials: a flag, a log level, an environment name.
/// The store of an app holds `DEBUG=true` and `RUST_LOG=info` next to its secrets. Matched as
/// plain text, such a value rewrites ordinary words in the output of a command and in the text
/// of a file that a tool reads: on 2026-11-08, 33 of the 434 values that a store of 615 hid were
/// these words, so a coding agent read code in which `true` was a placeholder.
const PLAIN_LITERALS: &[&str] = &[
    "true",
    "false",
    "none",
    "null",
    "nil",
    "yes",
    "no",
    "on",
    "off",
    "info",
    "debug",
    "warn",
    "warning",
    "error",
    "trace",
    "local",
    "dev",
    "development",
    "test",
    "testing",
    "staging",
    "prod",
    "production",
    "default",
    "enabled",
    "disabled",
    "auto",
    "always",
    "never",
];

/// Whether a value is a plain setting: one of `PLAIN_LITERALS`, in any case.
pub fn plain_literal(value: &str) -> bool {
    PLAIN_LITERALS.iter().any(|w| value.eq_ignore_ascii_case(w))
}

/// Words of keys whose digits are a credential: a PIN, a one-time code.
const NUMERIC_SECRET_WORDS: &[&str] = &["PIN", "OTP", "CODE"];

/// Whether a key names a secret that can be a number.
fn numeric_secret_key(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    secret_key_name(key) || NUMERIC_SECRET_WORDS.iter().any(|w| k.contains(w))
}

/// Whether a value is a plain number: digits with an optional sign and at most one
/// decimal point (`3600`, `0.05`, `-1.5`).
fn plain_number(value: &str) -> bool {
    let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
    let mut parts = digits.splitn(2, '.');
    let whole = parts.next().unwrap_or("");
    let frac = parts.next();
    let all_digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    match frac {
        None => !whole.is_empty() && all_digits(whole),
        Some(f) => !(whole.is_empty() && f.is_empty()) && all_digits(whole) && all_digits(f),
    }
}

/// Whether a value is redacted: every value of 4 characters or more, except
/// - a plain setting under any key (`DEBUG=true`, `RUST_LOG=info`);
/// - a number under a key that names no secret (`CACHE_TTL=3600`, `CHANNEL_ID=1234567890123456`,
///   `MAX_PORTFOLIO_RISK=0.05`). A decimal value under a risk limit replaced the digits of
///   every timestamp that held them in the output of a tool (2026-11-16);
/// - the value of a config key that also looks like config (`PORT=3000`, `NODE_ENV=production`,
///   `REDIS_URL=redis://cache:6379`).
pub fn should_redact(name: &str, value: &str) -> bool {
    let key = crate::names::key_of(name);
    if value.len() < MIN_REDACT_LEN || plain_literal(value) {
        return false;
    }
    if plain_number(value) && !numeric_secret_key(key) {
        return false;
    }
    !(config_key_name(key) && config_value(value))
}

#[derive(Debug, Clone)]
pub struct Redactor {
    ac: Option<AhoCorasick>,
    labels: Vec<Vec<u8>>,
    holdback: usize,
    /// No form of a secret holds a newline, so a match lies inside one line: the bytes up to the last newline of a
    /// stream are complete, and they leave at once. A log line under `sealkeep run` waited for the next output before.
    lines: bool,
}

impl Redactor {
    /// `secrets` is `(name, value)`. Names label the replacement, values are matched.
    pub fn new<'a>(secrets: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut labels: Vec<Vec<u8>> = Vec::new();
        for (name, value) in secrets {
            if !should_redact(name, value) {
                continue;
            }
            let label = format!("[sealkeep:{name}]").into_bytes();
            for form in forms(value) {
                if !patterns.contains(&form) {
                    patterns.push(form);
                    labels.push(label.clone());
                }
            }
        }
        if patterns.is_empty() {
            return Self {
                ac: None,
                labels,
                holdback: 0,
                lines: true,
            };
        }
        let longest = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let lines = !patterns.iter().any(|p| p.contains(&b'\n'));
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&patterns)
            .expect("literal patterns always build");
        Self {
            ac: Some(ac),
            labels,
            holdback: longest.saturating_sub(1),
            lines,
        }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.ac.is_none()
    }

    /// Redact a complete buffer.
    pub fn redact_all(&self, input: &[u8]) -> Vec<u8> {
        let mut s = self.stream();
        let mut out = s.push(input);
        out.extend(s.finish());
        out
    }

    /// The names of the secrets whose value is in `input`, in the order of first match.
    pub fn names_in(&self, input: &[u8]) -> Vec<String> {
        let Some(ac) = &self.ac else {
            return Vec::new();
        };
        let mut out: Vec<String> = Vec::new();
        for m in ac.find_iter(input) {
            let label = &self.labels[m.pattern().as_usize()];
            let name =
                String::from_utf8_lossy(&label[b"[sealkeep:".len()..label.len() - 1]).into_owned();
            if !out.contains(&name) {
                out.push(name);
            }
        }
        out
    }

    pub fn redact_str(&self, input: &str) -> String {
        String::from_utf8_lossy(&self.redact_all(input.as_bytes())).into_owned()
    }

    pub fn stream(&self) -> RedactStream<'_> {
        RedactStream {
            r: self,
            pending: Vec::new(),
        }
    }
}

/// The forms of one value that are matched.
fn forms(value: &str) -> Vec<Vec<u8>> {
    let mut out = vec![value.as_bytes().to_vec()];
    let json = serde_json::to_string(value).unwrap_or_default();
    let json = json.trim_matches('"');
    if json != value {
        out.push(json.as_bytes().to_vec());
    }
    let pct = percent_encode(value);
    if pct != value {
        out.push(pct.into_bytes());
    }
    out.push(STANDARD.encode(value).into_bytes());
    out.push(URL_SAFE_NO_PAD.encode(value).into_bytes());
    out.retain(|f| f.len() >= MIN_REDACT_LEN);
    out
}

/// RFC 3986 percent-encoding of everything outside the unreserved set.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub struct RedactStream<'a> {
    r: &'a Redactor,
    pending: Vec<u8>,
}

impl RedactStream<'_> {
    /// Add a chunk. Returns the bytes that are safe to write now.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let Some(ac) = &self.r.ac else {
            return chunk.to_vec();
        };
        self.pending.extend_from_slice(chunk);
        // A match that starts before `safe` is complete in the buffer: a longer
        // pattern that starts there would need more than `holdback` bytes after it.
        let mut safe = self.pending.len().saturating_sub(self.r.holdback);
        if self.r.lines
            && let Some(nl) = self.pending.iter().rposition(|&b| b == b'\n')
        {
            safe = safe.max(nl + 1);
        }
        let mut out = Vec::with_capacity(self.pending.len());
        let mut cursor = 0;
        for m in ac.find_iter(&self.pending) {
            if m.start() >= safe {
                break;
            }
            out.extend_from_slice(&self.pending[cursor..m.start()]);
            out.extend_from_slice(&self.r.labels[m.pattern().as_usize()]);
            cursor = m.end();
        }
        let emit_to = cursor.max(safe);
        out.extend_from_slice(&self.pending[cursor..emit_to]);
        self.pending.drain(..emit_to);
        out
    }

    /// The end of the stream. Returns the rest.
    pub fn finish(&mut self) -> Vec<u8> {
        let rest = std::mem::take(&mut self.pending);
        let Some(ac) = &self.r.ac else {
            return rest;
        };
        let mut out = Vec::with_capacity(rest.len());
        let mut cursor = 0;
        for m in ac.find_iter(&rest) {
            out.extend_from_slice(&rest[cursor..m.start()]);
            out.extend_from_slice(&self.r.labels[m.pattern().as_usize()]);
            cursor = m.end();
        }
        out.extend_from_slice(&rest[cursor..]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r() -> Redactor {
        Redactor::new([("API_KEY", "sk-live-abc123"), ("PASS", "p@ss w\"rd")])
    }

    #[test]
    fn a_complete_line_leaves_the_stream_at_once() {
        let r = r();
        let mut s = r.stream();
        assert_eq!(s.push(b"ready\n"), b"ready\n".to_vec());
        // The part after the last newline waits: a secret may start in it.
        assert_eq!(
            s.push(b"key=sk-live-abc123\nkey=sk-li"),
            b"key=[sealkeep:API_KEY]\n".to_vec()
        );
        assert_eq!(s.push(b"ve-abc123\n"), b"key=[sealkeep:API_KEY]\n".to_vec());
        // A secret with a newline keeps the hold-back of its length.
        let pem = Redactor::new([("PEM", "-----BEGIN KEY-----\nabcdefghijklmnop")]);
        let mut p = pem.stream();
        assert!(
            p.push(b"ok\n").is_empty(),
            "a line waits while a secret may cross it"
        );
    }

    #[test]
    fn raw_and_encoded_forms() {
        let r = r();
        assert_eq!(
            r.redact_str("key=sk-live-abc123 end"),
            "key=[sealkeep:API_KEY] end"
        );
        assert_eq!(r.redact_str("q=p%40ss%20w%22rd"), "q=[sealkeep:PASS]");
        assert_eq!(
            r.redact_str(r#"{"p":"p@ss w\"rd"}"#),
            r#"{"p":"[sealkeep:PASS]"}"#
        );
        let b64 = STANDARD.encode("sk-live-abc123");
        assert_eq!(
            r.redact_str(&format!("x {b64} y")),
            "x [sealkeep:API_KEY] y"
        );
    }

    #[test]
    fn match_across_every_chunk_boundary() {
        let r = r();
        let text = b"start sk-live-abc123 middle sk-live-abc123 end";
        let want = b"start [sealkeep:API_KEY] middle [sealkeep:API_KEY] end".to_vec();
        for size in 1..text.len() {
            let mut s = r.stream();
            let mut out = Vec::new();
            for chunk in text.chunks(size) {
                out.extend(s.push(chunk));
            }
            out.extend(s.finish());
            assert_eq!(out, want, "chunk size {size}");
        }
    }

    #[test]
    fn config_values_stay_readable() {
        let r = Redactor::new([
            ("app/dev/PORT", "3000"),
            ("app/dev/NODE_ENV", "production"),
            ("app/dev/DATABASE_URL", "postgres://u:pw@h/db"),
            ("app/dev/SIGNER", "0123456789abcdef0123"),
            ("app/dev/SMTP_SUPPORT", "short-pw"),
            ("app/dev/REDIS_URL", "redis://cache:6379"),
            ("app/dev/BACKUP_URL", "sk-test-0123456789abcdef"),
            ("app/dev/HOOK_URL", "https://h.example/x?token=abcd"),
        ]);
        assert_eq!(
            r.redact_str("sk-test-0123456789abcdef"),
            "[sealkeep:app/dev/BACKUP_URL]"
        );
        assert_eq!(
            r.redact_str("https://h.example/x?token=abcd"),
            "[sealkeep:app/dev/HOOK_URL]"
        );
        assert_eq!(
            r.redact_str("3000 production postgres://u:pw@h/db 0123456789abcdef0123 short-pw redis://cache:6379"),
            "3000 production [sealkeep:app/dev/DATABASE_URL] [sealkeep:app/dev/SIGNER] [sealkeep:app/dev/SMTP_SUPPORT] redis://cache:6379"
        );
    }

    #[test]
    fn short_values_pass_through() {
        let r = Redactor::new([("PIN", "123")]);
        assert!(r.is_empty());
        assert_eq!(r.redact_str("123"), "123");
    }

    #[test]
    fn plain_settings_and_numbers_stay_readable() {
        let r = Redactor::new([
            ("app/dev/FEATURE_ANALYTICS_DASHBOARD", "true"),
            ("app/dev/KEY_GEN", "false"),
            ("app/dev/AUTH_PROVIDER", "None"),
            ("app/dev/RUST_LOG", "info"),
            ("app/dev/CRITICAL_THRESHOLD_USD", "5000"),
            ("app/dev/API_RATE_LIMIT_WINDOW", "60000"),
            ("app/dev/DISCORD_CHANNEL_ID", "1234567890123456789"),
            ("app/dev/MAX_PORTFOLIO_RISK", "0.05"),
            ("app/dev/STOP_LOSS_PCT", "-1.25"),
        ]);
        assert!(r.is_empty());
        let text = "true false None info 5000 60000 timed out after 25000ms 1234567890123456789 time=1794844540.052765 -1.25";
        assert_eq!(r.redact_str(text), text);
    }

    #[test]
    fn a_number_under_a_secret_key_is_still_redacted() {
        let r = Redactor::new([
            ("app/dev/PIN", "482915"),
            ("app/dev/DB_PASSWORD", "12345678"),
            ("app/dev/RECOVERY_CODE", "99887766"),
            ("app/dev/API_TOKEN", "20241108"),
            ("app/dev/SIGNING_SALT", "0.123456"),
        ]);
        assert_eq!(
            r.redact_str("482915 12345678 99887766 20241108 0.123456"),
            "[sealkeep:app/dev/PIN] [sealkeep:app/dev/DB_PASSWORD] [sealkeep:app/dev/RECOVERY_CODE] [sealkeep:app/dev/API_TOKEN] [sealkeep:app/dev/SIGNING_SALT]"
        );
    }

    #[test]
    fn plain_number_accepts_only_numbers() {
        for v in ["3600", "0.05", "-1.25", "+7", ".5", "5."] {
            assert!(super::plain_number(v), "{v}");
        }
        for v in [
            "", ".", "-", "1.2.3", "1e5", "0x1f", "12a4", "1,000", "v1.2",
        ] {
            assert!(!super::plain_number(v), "{v}");
        }
    }

    #[test]
    fn a_secret_that_holds_a_setting_word_is_still_redacted() {
        let r = Redactor::new([
            ("app/dev/API_KEY", "true-story-4821"),
            ("app/dev/SIGNING_SECRET", "production-8842-xyz"),
        ]);
        assert_eq!(
            r.redact_str("true-story-4821 production-8842-xyz true production"),
            "[sealkeep:app/dev/API_KEY] [sealkeep:app/dev/SIGNING_SECRET] true production"
        );
    }

    #[test]
    fn plain_literal_ignores_case() {
        assert!(plain_literal("True"));
        assert!(plain_literal("FALSE"));
        assert!(plain_literal("None"));
        assert!(!plain_literal("truth"));
        assert!(!plain_literal("true "));
    }

    #[test]
    fn longest_match_wins() {
        let r = Redactor::new([("A_KEY", "abcd"), ("B_KEY", "abcdefgh")]);
        assert_eq!(
            r.redact_str("abcdefgh abcd"),
            "[sealkeep:B_KEY] [sealkeep:A_KEY]"
        );
    }
}
