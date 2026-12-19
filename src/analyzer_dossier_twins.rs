use super::{FileRole, classify_file_role, is_test_path};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

const MIN_TWIN_LOC: usize = 6;
const MIN_NORMALIZED_TOKENS: usize = 22;
const MAX_LCS_TOKENS: usize = 260;
const SHINGLE_SIZE: usize = 5;
const MIN_SHINGLE_CONTAINMENT: f64 = 0.35;
const MIN_BOILERPLATE_SIMILARITY: f64 = 0.85;
const MIN_DRIFT_SIMILARITY: f64 = 0.72;
const MIN_LENGTH_RATIO: f64 = 0.60;
const MAX_TWINS_PER_METHOD: usize = 2;
const MAX_DIFF_ITEMS: usize = 4;
const MAX_CROSS_FILE_SNIPPET_LINES: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TwinKind {
    Boilerplate,
    GuardDrift,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StructuralTwin {
    pub(super) kind: TwinKind,
    pub(super) similarity_pct: u8,
    pub(super) sibling_file: String,
    pub(super) sibling_name: String,
    pub(super) sibling_start_line: usize,
    pub(super) sibling_end_line: usize,
    pub(super) same_file: bool,
    pub(super) diff_summary: String,
    pub(super) guard_drift_details: Option<String>,
    pub(super) cross_file_snippet: Option<String>,
}

impl StructuralTwin {
    pub(super) fn render(&self) -> String {
        let mut line = match self.kind {
            TwinKind::Boilerplate => format!(
                "structural twin observation (boilerplate): {}% normalized structural match with `{}` ({}:{}-{}); identical control-flow skeleton; {} (weigh whether these twins can share a helper or represent distinct intentional contracts)",
                self.similarity_pct,
                self.sibling_name,
                self.sibling_file,
                self.sibling_start_line,
                self.sibling_end_line,
                self.diff_summary,
            ),
            TwinKind::GuardDrift => format!(
                "structural twin observation (control-flow/guard drift): {}% normalized structural match with `{}` ({}:{}-{}); {}; {} (verify whether this is intentional divergence or silent contract drift)",
                self.similarity_pct,
                self.sibling_name,
                self.sibling_file,
                self.sibling_start_line,
                self.sibling_end_line,
                self.guard_drift_details
                    .as_deref()
                    .unwrap_or("control-flow/guard skeleton differs"),
                self.diff_summary,
            ),
        };
        if let Some(snippet) = &self.cross_file_snippet {
            line.push_str("\n  sibling excerpt:\n");
            for excerpt_line in snippet.lines() {
                line.push_str("    ");
                line.push_str(excerpt_line);
                line.push('\n');
            }
            line.truncate(line.trim_end_matches('\n').len());
        }
        line
    }
}

pub(super) type TwinMethodKey = (String, String, usize);

pub(super) fn build_structural_twin_index(
    file_records: &[FileRecord],
    test_runner_methods: &HashSet<(String, usize)>,
) -> HashMap<TwinMethodKey, Vec<StructuralTwin>> {
    let mut entries = Vec::new();
    for file in file_records {
        if is_excluded_file(file) {
            continue;
        }
        let lower_path = file.file_path.to_lowercase();
        for method in &file.methods {
            if test_runner_methods.contains(&(lower_path.clone(), method.start_line)) {
                continue;
            }
            if let Some(fingerprint) = fingerprint_method(file, method) {
                entries.push(fingerprint);
            }
        }
    }
    if entries.len() < 2 {
        return HashMap::new();
    }

    // Deterministic order so tie-breaks and candidate pairs are reproducible.
    entries.sort_by(|left, right| {
        left.lower_path
            .cmp(&right.lower_path)
            .then_with(|| left.start_line.cmp(&right.start_line))
            .then_with(|| left.name.cmp(&right.name))
    });

    // Build shingle inverted index per language.
    let mut inverted = HashMap::<(String, u64), Vec<usize>>::new();
    for (idx, entry) in entries.iter().enumerate() {
        for &shingle in &entry.shingles {
            inverted
                .entry((entry.language.clone(), shingle))
                .or_default()
                .push(idx);
        }
    }

    let max_bucket = (entries.len() / 10).max(16);
    let mut shared_shingles = HashMap::<(usize, usize), usize>::new();
    for postings in inverted.values() {
        if postings.len() < 2 || postings.len() > max_bucket {
            continue;
        }
        for a_pos in 0..postings.len() {
            let a = postings[a_pos];
            for &b in &postings[a_pos + 1..] {
                if a == b {
                    continue;
                }
                let pair = if a < b { (a, b) } else { (b, a) };
                *shared_shingles.entry(pair).or_default() += 1;
            }
        }
    }

    let mut per_method = HashMap::<usize, Vec<StructuralTwin>>::new();
    let mut candidate_pairs = shared_shingles.into_iter().collect::<Vec<_>>();
    candidate_pairs.sort_by_key(|(pair, _)| *pair);

    for ((a_idx, b_idx), shared) in candidate_pairs {
        let left = &entries[a_idx];
        let right = &entries[b_idx];
        if left.language != right.language {
            continue;
        }
        // Skip nested functions inside the same outer method span.
        if left.lower_path == right.lower_path
            && spans_overlap(
                left.start_line,
                left.end_line,
                right.start_line,
                right.end_line,
            )
        {
            continue;
        }
        let min_shingles = left.shingles.len().min(right.shingles.len());
        if min_shingles == 0 || (shared as f64 / min_shingles as f64) < MIN_SHINGLE_CONTAINMENT {
            continue;
        }
        let min_tokens = left.tokens.len().min(right.tokens.len());
        let max_tokens = left.tokens.len().max(right.tokens.len());
        if (min_tokens as f64 / max_tokens as f64) < MIN_LENGTH_RATIO {
            continue;
        }
        if !has_semantic_anchor(left, right) {
            continue;
        }

        let similarity = normalized_similarity(&left.tokens, &right.tokens);
        if similarity < MIN_DRIFT_SIMILARITY {
            continue;
        }

        let skeletons_match = left.cf_tags == right.cf_tags;
        let kind = if skeletons_match {
            if similarity < MIN_BOILERPLATE_SIMILARITY {
                continue;
            }
            TwinKind::Boilerplate
        } else {
            // Require a genuine guard/control-flow difference (extra if/guard/throw/catch/return)
            // rather than trivial formatting noise.
            if !has_meaningful_guard_drift(left, right) {
                if similarity >= MIN_BOILERPLATE_SIMILARITY {
                    TwinKind::Boilerplate
                } else {
                    continue;
                }
            } else {
                TwinKind::GuardDrift
            }
        };

        let similarity_pct = (similarity * 100.0).round().clamp(0.0, 100.0) as u8;
        let same_file = left.lower_path == right.lower_path;

        per_method.entry(a_idx).or_default().push(build_twin_record(
            left,
            right,
            kind,
            similarity_pct,
            same_file,
        ));
        per_method.entry(b_idx).or_default().push(build_twin_record(
            right,
            left,
            kind,
            similarity_pct,
            same_file,
        ));
    }

    let mut result = HashMap::new();
    for (idx, mut twins) in per_method {
        twins.sort_by(|left, right| {
            twin_rank(right)
                .cmp(&twin_rank(left))
                .then_with(|| right.similarity_pct.cmp(&left.similarity_pct))
                .then_with(|| left.sibling_file.cmp(&right.sibling_file))
                .then_with(|| left.sibling_start_line.cmp(&right.sibling_start_line))
                .then_with(|| left.sibling_name.cmp(&right.sibling_name))
        });
        twins.truncate(MAX_TWINS_PER_METHOD);
        let entry = &entries[idx];
        result.insert(
            (
                entry.lower_path.clone(),
                entry.name.clone(),
                entry.start_line,
            ),
            twins,
        );
    }
    result
}

fn twin_rank(twin: &StructuralTwin) -> u8 {
    match twin.kind {
        TwinKind::GuardDrift => 2,
        TwinKind::Boilerplate => 1,
    }
}

fn is_excluded_file(file: &FileRecord) -> bool {
    let lower = file.file_path.to_lowercase();
    if is_test_path(&lower) {
        return true;
    }
    matches!(
        classify_file_role(&file.file_path),
        FileRole::Test
            | FileRole::Generated
            | FileRole::Docs
            | FileRole::Fixture
            | FileRole::Example
    )
}

fn spans_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start <= b_end && b_start <= a_end
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CfTag {
    If,
    Else,
    Loop,
    Switch,
    Try,
    Catch,
    Finally,
    Throw,
    Return,
}

impl CfTag {
    fn label(self) -> &'static str {
        match self {
            CfTag::If => "if/guard",
            CfTag::Else => "else",
            CfTag::Loop => "loop",
            CfTag::Switch => "match/switch",
            CfTag::Try => "try",
            CfTag::Catch => "catch/except",
            CfTag::Finally => "finally",
            CfTag::Throw => "throw/raise",
            CfTag::Return => "return",
        }
    }
}

#[derive(Debug, Clone)]
struct CfOccurrence {
    tag: CfTag,
    line: usize,
    preview: String,
}

#[derive(Debug)]
struct MethodFingerprint {
    file_path: String,
    lower_path: String,
    language: String,
    name: String,
    start_line: usize,
    end_line: usize,
    source: String,
    tokens: Vec<String>,
    shingles: BTreeSet<u64>,
    cf_tags: Vec<CfTag>,
    cf_occurrences: Vec<CfOccurrence>,
    string_literals: BTreeSet<String>,
    raw_identifiers: BTreeSet<String>,
}

fn fingerprint_method(file: &FileRecord, method: &MethodRecord) -> Option<MethodFingerprint> {
    if method.loc < MIN_TWIN_LOC || method.name.starts_with("<anonymous@") {
        return None;
    }
    let body = extract_body_slice(&method.language, &method.source)?;
    let body_line_offset = method.source[..body.start_offset]
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count();
    let body_start_line = method.start_line + body_line_offset;
    let tokenized = tokenize_normalized(&method.language, body.text, body_start_line);
    if tokenized.tokens.len() < MIN_NORMALIZED_TOKENS {
        return None;
    }
    let shingles = build_shingles(&tokenized.tokens);
    if shingles.is_empty() {
        return None;
    }
    Some(MethodFingerprint {
        file_path: file.file_path.clone(),
        lower_path: file.file_path.to_lowercase(),
        language: method.language.clone(),
        name: method.name.clone(),
        start_line: method.start_line,
        end_line: method.end_line,
        source: method.source.clone(),
        tokens: tokenized.tokens,
        shingles,
        cf_tags: tokenized
            .cf_occurrences
            .iter()
            .map(|item| item.tag)
            .collect(),
        cf_occurrences: tokenized.cf_occurrences,
        string_literals: tokenized.string_literals,
        raw_identifiers: tokenized.raw_identifiers,
    })
}

struct BodySlice<'a> {
    start_offset: usize,
    text: &'a str,
}

fn extract_body_slice<'a>(language: &str, source: &'a str) -> Option<BodySlice<'a>> {
    if language.eq_ignore_ascii_case("python") {
        let def_pos = source.find("def ")?;
        let open = source[def_pos..].find('(')? + def_pos;
        let close = matching_delimiter(source, open, b'(', b')')?;
        let colon = source[close + 1..].find(':')? + close + 1;
        let start = colon + 1;
        return Some(BodySlice {
            start_offset: start,
            text: &source[start..],
        });
    }
    // Brace-delimited languages (TypeScript, JavaScript, Rust, Go, Kotlin)
    // and arrow / single-expression bodies (`=>` / `=`).
    let open_paren = source.find('(');
    let search_from = open_paren
        .and_then(|open| matching_delimiter(source, open, b'(', b')'))
        .map(|close| close + 1)
        .unwrap_or(0);
    let tail = &source[search_from..];
    if let Some(brace) = tail.find('{') {
        let start = search_from + brace + 1;
        return Some(BodySlice {
            start_offset: start,
            text: &source[start..],
        });
    }
    if let Some(arrow) = tail.find("=>") {
        let start = search_from + arrow + 2;
        return Some(BodySlice {
            start_offset: start,
            text: &source[start..],
        });
    }
    if language.eq_ignore_ascii_case("kotlin")
        && let Some(eq) = tail.find('=')
    {
        let start = search_from + eq + 1;
        return Some(BodySlice {
            start_offset: start,
            text: &source[start..],
        });
    }
    None
}

fn matching_delimiter(source: &str, open: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = open;
    while i < bytes.len() {
        let byte = bytes[i];
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(byte, b'"' | b'\'' | b'`') {
            quote = Some(byte);
        } else if byte == open_ch {
            depth += 1;
        } else if byte == close_ch {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

struct TokenizedBody {
    tokens: Vec<String>,
    cf_occurrences: Vec<CfOccurrence>,
    string_literals: BTreeSet<String>,
    raw_identifiers: BTreeSet<String>,
}

fn tokenize_normalized(language: &str, body: &str, start_line: usize) -> TokenizedBody {
    let is_python = language.eq_ignore_ascii_case("python");
    let lines = body.lines().collect::<Vec<_>>();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut line_offset = 0usize;
    let mut tokens = Vec::new();
    let mut cf_occurrences = Vec::new();
    let mut string_literals = BTreeSet::new();
    let mut raw_identifiers = BTreeSet::new();
    let mut alpha_map = HashMap::<String, String>::new();

    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b'\n' {
            line_offset += 1;
            i += 1;
            continue;
        }
        if byte.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments
        if is_python && byte == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !is_python && byte == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !is_python && byte == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    line_offset += 1;
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }

        // Python triple-quoted strings / docstrings
        if is_python
            && (byte == b'"' || byte == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == byte
            && bytes[i + 2] == byte
        {
            let delim = byte;
            let start = i;
            i += 3;
            while i + 2 < bytes.len()
                && !(bytes[i] == delim && bytes[i + 1] == delim && bytes[i + 2] == delim)
            {
                if bytes[i] == b'\n' {
                    line_offset += 1;
                }
                i += 1;
            }
            i = (i + 3).min(bytes.len());
            let literal = &body[start..i];
            if !tokens.is_empty() {
                record_string_literal(literal, &mut string_literals);
                tokens.push("$STR".to_string());
            }
            continue;
        }

        // Single-quoted, double-quoted, or template strings
        if matches!(byte, b'"' | b'\'' | b'`') {
            let delim = byte;
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                let current = bytes[i];
                if current == b'\n' {
                    line_offset += 1;
                }
                if escaped {
                    escaped = false;
                } else if current == b'\\' {
                    escaped = true;
                } else if current == delim {
                    i += 1;
                    break;
                }
                i += 1;
            }
            let literal = &body[start..i];
            record_string_literal(literal, &mut string_literals);
            tokens.push("$STR".to_string());
            continue;
        }

        // Numeric literals
        if byte.is_ascii_digit() {
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            tokens.push("$NUM".to_string());
            continue;
        }

        // Identifiers & keywords
        if byte == b'_' || byte.is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len() && (bytes[i] == b'_' || bytes[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            let ident = &body[start..i];
            // Skip Python string prefix (`f"..."`, `r"..."`, `b"..."`).
            if is_python
                && matches!(ident, "f" | "r" | "b" | "u" | "fr" | "rf" | "br" | "rb")
                && i < bytes.len()
                && matches!(bytes[i], b'"' | b'\'')
            {
                continue;
            }
            if let Some(cf_tag) = classify_cf_keyword(language, ident) {
                let preview = lines
                    .get(line_offset)
                    .map(|line| line.trim().to_string())
                    .unwrap_or_default();
                cf_occurrences.push(CfOccurrence {
                    tag: cf_tag,
                    line: start_line + line_offset,
                    preview,
                });
            }
            if is_structural_keyword(language, ident) {
                tokens.push(format!("KW:{ident}"));
            } else {
                raw_identifiers.insert(ident.to_string());
                let next_id = alpha_map.len();
                let placeholder = alpha_map
                    .entry(ident.to_string())
                    .or_insert_with(|| format!("$v{next_id}"))
                    .clone();
                tokens.push(placeholder);
            }
            continue;
        }

        // Multi-character operators (byte-slice matching is panic-free on UTF-8)
        if i + 2 < bytes.len() {
            let tri = match &bytes[i..i + 3] {
                b"===" => Some("==="),
                b"!==" => Some("!=="),
                b"..." => Some("..."),
                b"??=" => Some("??="),
                b"<<=" => Some("<<="),
                b">>=" => Some(">>="),
                _ => None,
            };
            if let Some(op) = tri {
                tokens.push(op.to_string());
                i += 3;
                continue;
            }
        }
        if i + 1 < bytes.len() {
            let pair = match &bytes[i..i + 2] {
                b"==" => Some("=="),
                b"!=" => Some("!="),
                b"<=" => Some("<="),
                b">=" => Some(">="),
                b"&&" => Some("&&"),
                b"||" => Some("||"),
                b"=>" => Some("=>"),
                b"->" => Some("->"),
                b"::" => Some("::"),
                b"??" => Some("??"),
                b"?." => Some("?."),
                b":=" => Some(":="),
                b"+=" => Some("+="),
                b"-=" => Some("-="),
                b"*=" => Some("*="),
                b"/=" => Some("/="),
                b"**" => Some("**"),
                b"//" => Some("//"),
                _ => None,
            };
            if let Some(op) = pair {
                tokens.push(op.to_string());
                i += 2;
                continue;
            }
        }

        // Single-character punctuation / operators
        if matches!(
            byte,
            b'(' | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b','
                | b'.'
                | b':'
                | b';'
                | b'='
                | b'+'
                | b'-'
                | b'*'
                | b'/'
                | b'%'
                | b'!'
                | b'?'
                | b'<'
                | b'>'
                | b'&'
                | b'|'
                | b'^'
                | b'@'
        ) {
            tokens.push((byte as char).to_string());
        }
        i += 1;
    }

    TokenizedBody {
        tokens,
        cf_occurrences,
        string_literals,
        raw_identifiers,
    }
}

fn record_string_literal(raw: &str, out: &mut BTreeSet<String>) {
    let trimmed = raw.trim_matches(|ch| matches!(ch, '"' | '\'' | '`')).trim();
    if !trimmed.is_empty() && trimmed.len() <= 48 && !trimmed.contains('\n') {
        out.insert(format!("\"{trimmed}\""));
    }
}

fn classify_cf_keyword(language: &str, ident: &str) -> Option<CfTag> {
    match ident {
        "if" | "elif" => Some(CfTag::If),
        "else" => Some(CfTag::Else),
        "for" | "while" | "loop" => Some(CfTag::Loop),
        "match" | "switch" | "when" => Some(CfTag::Switch),
        "try" => Some(CfTag::Try),
        "catch" | "except" => Some(CfTag::Catch),
        "finally" => Some(CfTag::Finally),
        "throw" | "raise" => Some(CfTag::Throw),
        "return" => Some(CfTag::Return),
        "panic" if language.eq_ignore_ascii_case("go") => Some(CfTag::Throw),
        _ => None,
    }
}

fn is_structural_keyword(language: &str, ident: &str) -> bool {
    if matches!(
        ident,
        "if" | "else"
            | "elif"
            | "for"
            | "while"
            | "loop"
            | "match"
            | "switch"
            | "case"
            | "default"
            | "when"
            | "try"
            | "catch"
            | "except"
            | "finally"
            | "with"
            | "return"
            | "throw"
            | "raise"
            | "yield"
            | "await"
            | "async"
            | "break"
            | "continue"
            | "and"
            | "or"
            | "not"
            | "in"
            | "is"
            | "true"
            | "false"
            | "True"
            | "False"
            | "null"
            | "nil"
            | "None"
            | "undefined"
            | "const"
            | "let"
            | "var"
            | "val"
            | "new"
            | "typeof"
            | "instanceof"
            | "as"
            | "from"
            | "import"
    ) {
        return true;
    }
    match language {
        "rust" => matches!(ident, "mut" | "ref" | "move" | "Some" | "Ok" | "Err"),
        "go" => matches!(ident, "defer" | "go" | "select" | "range" | "chan" | "make"),
        "kotlin" => matches!(ident, "object" | "companion" | "suspend" | "sealed"),
        _ => false,
    }
}

fn build_shingles(tokens: &[String]) -> BTreeSet<u64> {
    if tokens.len() < SHINGLE_SIZE {
        return BTreeSet::new();
    }
    let mut shingles = BTreeSet::new();
    for window in tokens.windows(SHINGLE_SIZE) {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for token in window {
            for byte in token.as_bytes() {
                hash ^= u64::from(*byte);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
            hash ^= 0xff;
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        shingles.insert(hash);
    }
    shingles
}

fn normalized_similarity(left: &[String], right: &[String]) -> f64 {
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    if left.len() <= MAX_LCS_TOKENS && right.len() <= MAX_LCS_TOKENS {
        let lcs = lcs_len(left, right);
        return (2.0 * lcs as f64) / ((left.len() + right.len()) as f64);
    }
    // For very long methods, fall back to exact token-multiset Dice + shingle Dice blend.
    let mut left_counts = HashMap::<&str, usize>::new();
    for token in left {
        *left_counts.entry(token.as_str()).or_default() += 1;
    }
    let mut overlap = 0usize;
    for token in right {
        if let Some(count) = left_counts.get_mut(token.as_str())
            && *count > 0
        {
            *count -= 1;
            overlap += 1;
        }
    }
    (2.0 * overlap as f64) / ((left.len() + right.len()) as f64)
}

fn lcs_len(left: &[String], right: &[String]) -> usize {
    let mut prev = vec![0usize; right.len() + 1];
    let mut curr = vec![0usize; right.len() + 1];
    for a in left {
        for (j, b) in right.iter().enumerate() {
            curr[j + 1] = if a == b {
                prev[j] + 1
            } else {
                prev[j + 1].max(curr[j])
            };
        }
        std::mem::swap(&mut prev, &mut curr);
        curr.fill(0);
    }
    prev[right.len()]
}

fn is_statement_level_if(preview: &str) -> bool {
    let trimmed = preview.trim_start();
    let trimmed = trimmed
        .strip_prefix('}')
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let trimmed = trimmed
        .strip_prefix("else")
        .map(str::trim_start)
        .unwrap_or(trimmed);
    trimmed.starts_with("if ")
        || trimmed.starts_with("if(")
        || trimmed.starts_with("elif ")
        || trimmed.starts_with("elif(")
}

fn has_semantic_anchor(left: &MethodFingerprint, right: &MethodFingerprint) -> bool {
    let left_stem = normalized_method_stem(&left.name);
    let right_stem = normalized_method_stem(&right.name);
    if !left_stem.is_empty() && left_stem == right_stem && left_stem != "init" {
        return true;
    }
    let shared_non_generic = left
        .raw_identifiers
        .intersection(&right.raw_identifiers)
        .filter(|ident| !is_generic_identifier(ident))
        .count();
    shared_non_generic >= 2
}

fn normalized_method_stem(name: &str) -> String {
    name.trim_start_matches('_').to_ascii_lowercase()
}

fn is_generic_identifier(ident: &str) -> bool {
    ident.len() <= 2
        || matches!(
            ident.to_ascii_lowercase().as_str(),
            "self"
                | "cls"
                | "this"
                | "args"
                | "kwargs"
                | "result"
                | "value"
                | "values"
                | "data"
                | "item"
                | "items"
                | "key"
                | "keys"
                | "text"
                | "name"
                | "row"
                | "rows"
                | "err"
                | "error"
                | "str"
                | "int"
                | "bool"
                | "dict"
                | "list"
                | "set"
                | "len"
                | "any"
                | "string"
                | "number"
                | "boolean"
                | "object"
                | "mapping"
                | "options"
                | "config"
                | "context"
                | "ctx"
                | "env"
                | "req"
                | "res"
                | "out"
                | "raw"
                | "normalized"
                | "default"
        )
}

fn guard_cf_counts(fp: &MethodFingerprint) -> BTreeMap<CfTag, usize> {
    let mut counts = BTreeMap::new();
    for occ in &fp.cf_occurrences {
        if occ.tag == CfTag::If && !is_statement_level_if(&occ.preview) {
            continue;
        }
        *counts.entry(occ.tag).or_default() += 1;
    }
    counts
}

fn has_meaningful_guard_drift(left: &MethodFingerprint, right: &MethodFingerprint) -> bool {
    let left_counts = guard_cf_counts(left);
    let right_counts = guard_cf_counts(right);
    let branch_or_error_diff = [
        CfTag::If,
        CfTag::Try,
        CfTag::Catch,
        CfTag::Finally,
        CfTag::Throw,
        CfTag::Switch,
    ]
    .iter()
    .any(|tag| {
        left_counts.get(tag).copied().unwrap_or(0) != right_counts.get(tag).copied().unwrap_or(0)
    });
    if branch_or_error_diff {
        return true;
    }
    let left_returns = left_counts.get(&CfTag::Return).copied().unwrap_or(0);
    let right_returns = right_counts.get(&CfTag::Return).copied().unwrap_or(0);
    let has_branching = left_counts.get(&CfTag::If).copied().unwrap_or(0) > 0
        || right_counts.get(&CfTag::If).copied().unwrap_or(0) > 0;
    has_branching && left_returns != right_returns
}

fn summarize_guard_drift(subject: &MethodFingerprint, sibling: &MethodFingerprint) -> String {
    let subj_counts = guard_cf_counts(subject);
    let sib_counts = guard_cf_counts(sibling);
    let mut sibling_extra = Vec::new();
    let mut subject_extra = Vec::new();
    for tag in [
        CfTag::If,
        CfTag::Try,
        CfTag::Catch,
        CfTag::Finally,
        CfTag::Throw,
        CfTag::Switch,
        CfTag::Return,
    ] {
        let a = subj_counts.get(&tag).copied().unwrap_or(0);
        let b = sib_counts.get(&tag).copied().unwrap_or(0);
        if b > a {
            let diff = b - a;
            let sample = sibling
                .cf_occurrences
                .iter()
                .filter(|occ| {
                    occ.tag == tag
                        && !occ.preview.is_empty()
                        && (tag != CfTag::If || is_statement_level_if(&occ.preview))
                })
                .map(|occ| format!("L{}: `{}`", occ.line, truncate_preview(&occ.preview, 72)))
                .take(2)
                .collect::<Vec<_>>();
            let detail = if sample.is_empty() {
                format!("{diff} extra {}", tag.label())
            } else {
                format!("{diff} extra {} (e.g. {})", tag.label(), sample.join(", "))
            };
            sibling_extra.push(detail);
        } else if a > b {
            let diff = a - b;
            subject_extra.push(format!("{diff} extra {}", tag.label()));
        }
    }
    match (sibling_extra.is_empty(), subject_extra.is_empty()) {
        (false, true) => format!("sibling has {}", sibling_extra.join("; ")),
        (true, false) => format!(
            "this method has {} not present in sibling",
            subject_extra.join("; ")
        ),
        (false, false) => format!(
            "sibling has {} while this method has {}",
            sibling_extra.join("; "),
            subject_extra.join("; ")
        ),
        (true, true) => "control-flow/guard order differs".to_string(),
    }
}

fn truncate_preview(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

fn summarize_token_diff(subject: &MethodFingerprint, sibling: &MethodFingerprint) -> String {
    let mut parts = Vec::new();
    let only_subj_strings = subject
        .string_literals
        .difference(&sibling.string_literals)
        .take(MAX_DIFF_ITEMS)
        .cloned()
        .collect::<Vec<_>>();
    let only_sib_strings = sibling
        .string_literals
        .difference(&subject.string_literals)
        .take(MAX_DIFF_ITEMS)
        .cloned()
        .collect::<Vec<_>>();
    if !only_subj_strings.is_empty() || !only_sib_strings.is_empty() {
        parts.push(format!(
            "literals ({} vs {})",
            if only_subj_strings.is_empty() {
                "none".to_string()
            } else {
                only_subj_strings.join(", ")
            },
            if only_sib_strings.is_empty() {
                "none".to_string()
            } else {
                only_sib_strings.join(", ")
            }
        ));
    }

    let only_subj_ids = subject
        .raw_identifiers
        .difference(&sibling.raw_identifiers)
        .take(MAX_DIFF_ITEMS)
        .cloned()
        .collect::<Vec<_>>();
    let only_sib_ids = sibling
        .raw_identifiers
        .difference(&subject.raw_identifiers)
        .take(MAX_DIFF_ITEMS)
        .cloned()
        .collect::<Vec<_>>();
    if !only_subj_ids.is_empty() || !only_sib_ids.is_empty() {
        parts.push(format!(
            "identifiers ({} vs {})",
            if only_subj_ids.is_empty() {
                "none".to_string()
            } else {
                only_subj_ids.join(", ")
            },
            if only_sib_ids.is_empty() {
                "none".to_string()
            } else {
                only_sib_ids.join(", ")
            }
        ));
    }

    if parts.is_empty() {
        "identical literals and identifiers".to_string()
    } else {
        format!("differs mainly in {}", parts.join(" and "))
    }
}

fn render_cross_file_excerpt(sibling: &MethodFingerprint) -> String {
    let lines = sibling.source.lines().collect::<Vec<_>>();
    let shown = lines.len().min(MAX_CROSS_FILE_SNIPPET_LINES);
    let mut rendered = lines[..shown]
        .iter()
        .enumerate()
        .map(|(offset, line)| format!("{} | {}", sibling.start_line + offset, line.trim_end()))
        .collect::<Vec<_>>();
    if lines.len() > shown {
        rendered.push(format!("... ({} more lines)", lines.len() - shown));
    }
    rendered.join("\n")
}

fn build_twin_record(
    subject: &MethodFingerprint,
    sibling: &MethodFingerprint,
    kind: TwinKind,
    similarity_pct: u8,
    same_file: bool,
) -> StructuralTwin {
    let guard_drift_details =
        (kind == TwinKind::GuardDrift).then(|| summarize_guard_drift(subject, sibling));
    let cross_file_snippet = (!same_file).then(|| render_cross_file_excerpt(sibling));
    StructuralTwin {
        kind,
        similarity_pct,
        sibling_file: sibling.file_path.clone(),
        sibling_name: sibling.name.clone(),
        sibling_start_line: sibling.start_line,
        sibling_end_line: sibling.end_line,
        same_file,
        diff_summary: summarize_token_diff(subject, sibling),
        guard_drift_details,
        cross_file_snippet,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_source_checked;

    #[test]
    fn inline_ternary_in_constructor_adapters_does_not_trigger_guard_drift() {
        let bili_src = r#"
def _api_video_item(v: dict, text=None) -> dict:
    return make_item(
        title=v.get("title"),
        url=f"https://www.bilibili.com/video/{v.get('bvid')}" if v.get("bvid") else None,
        author=(v.get("owner") or {}).get("name"),
        published_at=unix_to_iso(v.get("pubdate")),
        text=v.get("desc") if text is None else text,
        raw={k: v.get(k) for k in ("bvid", "aid", "duration", "stat", "tname")},
    )
"#;
        let gh_src = r#"
def _repo_item(repo: dict, readme: str | None = None) -> dict:
    return make_item(
        title=repo.get("full_name"),
        url=repo.get("html_url"),
        author=(repo.get("owner") or {}).get("login"),
        published_at=repo.get("created_at"),
        text=readme or repo.get("description"),
        raw={k: repo.get(k) for k in ("description", "stargazers_count", "forks_count", "language")}
        | {"license": (repo.get("license") or {}).get("spdx_id")},
    )
"#;
        let files = vec![
            parse_source_checked("agent_reach/channels/bilibili.py", bili_src.as_bytes()).unwrap(),
            parse_source_checked("agent_reach/channels/github.py", gh_src.as_bytes()).unwrap(),
        ];
        let twins = build_structural_twin_index(&files, &HashSet::new());
        let has_guard_drift = twins
            .values()
            .flatten()
            .any(|twin| twin.kind == TwinKind::GuardDrift);
        assert!(
            !has_guard_drift,
            "inline ternary expressions in separate constructor adapters must not flag GuardDrift: {twins:?}"
        );
    }
}
