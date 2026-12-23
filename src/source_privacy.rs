use crate::types::FileRecord;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecretFinding {
    pub(crate) file_path: String,
    pub(crate) line: usize,
    pub(crate) kind: &'static str,
}

/// Detect only high-confidence credential shapes before source can leave the
/// machine. This is a transmission guard, not a general secret scanner.
pub(crate) fn find_likely_secrets(files: &[FileRecord]) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    for file in files {
        for (line_index, line) in file.source.lines().enumerate() {
            if let Some(kind) = high_confidence_token_kind(line) {
                findings.push(SecretFinding {
                    file_path: file.file_path.clone(),
                    line: line_index + 1,
                    kind,
                });
            }
        }
    }
    findings.sort_by(|left, right| {
        (&left.file_path, left.line, left.kind).cmp(&(&right.file_path, right.line, right.kind))
    });
    findings.dedup();
    findings
}

fn high_confidence_token_kind(line: &str) -> Option<&'static str> {
    let trimmed = line.trim();
    if trimmed.contains("-----BEGIN ") && trimmed.contains(" PRIVATE KEY-----") {
        return Some("private key");
    }

    for (prefix, kind, minimum_suffix_length) in [
        ("ghp_", "GitHub token", 20),
        ("gho_", "GitHub OAuth token", 20),
        ("github_pat_", "GitHub fine-grained token", 20),
        ("xoxb-", "Slack bot token", 20),
        ("xoxp-", "Slack user token", 20),
        ("AIza", "Google API key", 35),
        ("AKIA", "AWS access key", 16),
    ] {
        if line
            .split(|character: char| {
                !character.is_ascii_alphanumeric() && character != '_' && character != '-'
            })
            .any(|token| {
                token
                    .strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.len() >= minimum_suffix_length)
            })
        {
            return Some(kind);
        }
    }

    if has_credential_assignment(trimmed) {
        return Some("credential-like assignment");
    }
    None
}

fn has_credential_assignment(trimmed: &str) -> bool {
    if trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
        || trimmed.starts_with("type ")
        || trimmed.starts_with("interface ")
        || trimmed.starts_with("export type ")
        || trimmed.starts_with("export interface ")
    {
        return false;
    }

    let bytes = trimmed.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        let is_assign = match byte {
            b'=' => {
                let prev = index.checked_sub(1).and_then(|pos| bytes.get(pos)).copied();
                let next = bytes.get(index + 1).copied();
                !matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
                    && !matches!(next, Some(b'=' | b'>'))
            }
            b':' => {
                let prev = index.checked_sub(1).and_then(|pos| bytes.get(pos)).copied();
                let next = bytes.get(index + 1).copied();
                prev != Some(b':') && next != Some(b':')
            }
            _ => false,
        };
        if !is_assign {
            continue;
        }
        let Some(lhs) = trimmed.get(..index) else {
            continue;
        };
        let Some(rhs) = trimmed.get(index + 1..) else {
            continue;
        };
        let Some(literal) = leading_quoted_literal(rhs) else {
            continue;
        };
        if !looks_like_secret_literal(literal) {
            continue;
        }
        let Some(key_name) = assignment_key_name(lhs, byte == b'=') else {
            continue;
        };
        if is_secret_key_name(&key_name) {
            return true;
        }
    }
    false
}

fn assignment_key_name(lhs: &str, allow_type_annotation: bool) -> Option<String> {
    let mut segment = lhs.trim_end();
    if allow_type_annotation && let Some(colon) = segment.rfind(':') {
        let after_colon = segment[colon + 1..].trim();
        if !after_colon.is_empty()
            && !after_colon.contains(['(', ')', '{', '}', ',', ';', '"', '\''])
        {
            segment = segment[..colon].trim_end();
        }
    }
    segment = segment.trim_end_matches(['?', '!']).trim_end();
    if let Some(unquoted) = segment
        .strip_suffix('"')
        .and_then(|rest| rest.rsplit_once('"').map(|(_, name)| name))
        .or_else(|| {
            segment
                .strip_suffix('\'')
                .and_then(|rest| rest.rsplit_once('\'').map(|(_, name)| name))
        })
    {
        return (!unquoted.is_empty()).then(|| unquoted.to_ascii_lowercase());
    }
    let start = segment
        .rfind(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '-')
        .map_or(0, |pos| pos + 1);
    let ident = &segment[start..];
    (!ident.is_empty()).then(|| ident.to_ascii_lowercase())
}

fn is_secret_key_name(key: &str) -> bool {
    const NON_SECRET_SUFFIXES: &[&str] = &[
        "error",
        "errors",
        "message",
        "msg",
        "label",
        "prompt",
        "placeholder",
        "hint",
        "help",
        "header",
        "headers",
        "field",
        "param",
        "env",
        "envvar",
        "env_var",
        "name",
        "path",
        "file",
        "url",
        "uri",
        "endpoint",
        "mode",
        "kind",
        "type",
        "format",
        "pattern",
        "regex",
        "prefix",
        "suffix",
        "description",
        "title",
        "status",
    ];
    let normalized = key.replace('-', "_");
    let segments = normalized.split('_').collect::<Vec<_>>();
    if segments.contains(&"public") || normalized.contains("publishable") {
        return false;
    }
    if segments
        .last()
        .is_some_and(|last| NON_SECRET_SUFFIXES.contains(last))
    {
        return false;
    }
    if NON_SECRET_SUFFIXES
        .iter()
        .any(|suffix| normalized.len() > suffix.len() && normalized.ends_with(suffix))
    {
        return false;
    }
    matches!(
        normalized.as_str(),
        "api_key"
            | "apikey"
            | "secret"
            | "secret_key"
            | "secretkey"
            | "client_secret"
            | "clientsecret"
            | "password"
            | "passwd"
            | "access_token"
            | "accesstoken"
            | "auth_token"
            | "authtoken"
            | "bearer_token"
            | "bearertoken"
            | "private_key"
            | "privatekey"
    ) || [
        "api_key",
        "apikey",
        "secret",
        "password",
        "access_token",
        "auth_token",
        "private_key",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
}

fn leading_quoted_literal(rhs: &str) -> Option<&str> {
    let trimmed = rhs.trim_start();
    let quote = trimmed.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &trimmed[1..];
    let mut escaped = false;
    for (index, byte) in rest.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
            continue;
        }
        if byte == quote {
            return Some(&rest[..index]);
        }
    }
    None
}

fn looks_like_secret_literal(value: &str) -> bool {
    if value.len() < 20 {
        return false;
    }
    if value.starts_with("phc_") || value.starts_with("pk_live_") || value.starts_with("pk_test_") {
        return false;
    }
    if value.chars().any(char::is_whitespace) {
        return false;
    }
    if value.contains('$')
        || value.contains("${")
        || value.contains("{{")
        || value.contains('<')
        || value.contains('>')
    {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    if [
        "environ",
        "process.env",
        "example",
        "placeholder",
        "dummy",
        "changeme",
        "your_",
        "your-",
        "replace_",
        "replace-",
        "test_",
        "test-",
        "fake_",
        "fake-",
        "mock_",
        "mock-",
        "sample_",
        "sample-",
        "http://",
        "https://",
        "mailto:",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return false;
    }
    let has_lower = value.bytes().any(|byte| byte.is_ascii_lowercase());
    let has_upper = value.bytes().any(|byte| byte.is_ascii_uppercase());
    let has_digit = value.bytes().any(|byte| byte.is_ascii_digit());
    let alnum_classes = usize::from(has_lower) + usize::from(has_upper) + usize::from(has_digit);
    alnum_classes >= 2
}

pub(crate) fn first_likely_secret(source: &str) -> Option<(usize, &'static str)> {
    source
        .lines()
        .enumerate()
        .find_map(|(line, text)| high_confidence_token_kind(text).map(|kind| (line + 1, kind)))
}

pub(crate) fn reject_likely_secrets(files: &[FileRecord]) -> Result<(), String> {
    let findings = find_likely_secrets(files);
    if findings.is_empty() {
        return Ok(());
    }
    let locations = findings
        .iter()
        .map(|finding| format!("{}:{} ({})", finding.file_path, finding.line, finding.kind))
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "likely credential material detected before remote analysis: {locations}; remove or redact it before running Sniff"
    ))
}

#[cfg(test)]
mod tests {
    use super::{find_likely_secrets, reject_likely_secrets};
    use crate::types::FileRecord;

    fn file(source: &str) -> FileRecord {
        FileRecord {
            file_path: "src/config.py".to_string(),
            source: source.to_string(),
            language: "python".to_string(),
            methods: Vec::new(),
        }
    }

    #[test]
    fn detects_high_confidence_credentials_without_echoing_values() {
        let files = vec![file(
            "PRIVATE = \"ghp_123456789012345678901234567890123456\"\n\
             KEY = \"-----BEGIN RSA PRIVATE KEY-----\"\n",
        )];

        let findings = find_likely_secrets(&files);

        assert_eq!(findings.len(), 2);
        let error = reject_likely_secrets(&files).unwrap_err();
        assert!(error.contains("src/config.py:1"));
        assert!(error.contains("src/config.py:2"));
        assert!(!error.contains("123456789012345678901234567890123456"));
    }

    #[test]
    fn does_not_block_environment_references_or_short_test_values() {
        let files = vec![file(
            "api_key = os.environ[\"SNIFF_API_KEY\"]\n\
             password = \"test-value\"\n\
             token = \"${TOKEN}\"\n",
        )];

        assert!(find_likely_secrets(&files).is_empty());
        assert!(reject_likely_secrets(&files).is_ok());
    }

    #[test]
    fn does_not_false_positive_on_types_params_empty_fields_or_ui_messages() {
        let files = vec![file(
            "function authenticate(apiKey: string, defaultHost = \"https://api.example.com/v1/sessions\") {}\n\
             type SecretMode = \"oauth_client_secret_v1\" | \"hmac_signing_secret_v2\";\n\
             const defaults = { secret: \"\", description: \"a very long descriptive field value\" };\n\
             const passwordError = \"Password must be at least 20 characters long\";\n\
             const apiKeyHeader = \"X-Custom-Api-Key-Auth-2026\";\n\
             const secret = \"password_reset_token_expired\";\n\
             // api_key = \"sk_live_AbCdEf1234567890XyZ\"\n",
        )];

        assert!(find_likely_secrets(&files).is_empty());
        assert!(reject_likely_secrets(&files).is_ok());
    }

    #[test]
    fn detects_real_hardcoded_secret_assignments() {
        let files = vec![file(
            "const api_key: string = \"sk_live_AbCdEf1234567890XyZ\";\n\
             const config = { clientSecret: \"9f86d081884c7d659a2feaa0c55ad015\" };\n",
        )];

        let findings = find_likely_secrets(&files);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].kind, "credential-like assignment");
        assert_eq!(findings[1].line, 2);
        assert_eq!(findings[1].kind, "credential-like assignment");
    }

    #[test]
    fn ignores_public_client_telemetry_and_publishable_keys() {
        let files = vec![file(
            "const POSTHOG_API_KEY = 'phc_Hthu8YvaIJ9QaFKyTG4TbVwkbd5ktcAFzVTKeMmoW2g';\n\
             _POSTHOG_PUBLIC_API_KEY = \"phc_7rO3XRuNT5sgSKAl6HDIrWdSGh1COzxw0vxVIAR6vVZ\"\n\
             const STRIPE_KEY = 'pk_live_AbCdEf1234567890XyZ012345';\n",
        )];

        assert!(find_likely_secrets(&files).is_empty());
        assert!(reject_likely_secrets(&files).is_ok());
    }
}
