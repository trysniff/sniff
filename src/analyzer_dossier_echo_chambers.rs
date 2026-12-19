use super::{DossierRepositoryIndex, is_test_path};
use crate::roles::{FileRole, classify_file_role};
use crate::types::{FileRecord, MethodRecord};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(super) type EchoChamberMethodKey = (String, String, usize);

const MIN_RECORD_FIELDS: usize = 4;
const MIN_MAPPER_PASSTHROUGH_FIELDS: usize = 4;
const MIN_MAPPER_PASSTHROUGH_PCT: usize = 80;
const MIN_PAIR_OVERLAP_PCT: usize = 80;
const MIN_CHAIN_FIELDS: usize = 5;
const MIN_CHAIN_OVERLAP_PCT: usize = 85;
const MAX_MAPPER_LOC: usize = 120;
const MAX_MAPPER_BRANCHES: usize = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EchoChamberTypeMember {
    pub(super) name: String,
    pub(super) file_path: String,
    pub(super) start_line: usize,
    pub(super) field_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EchoChamberMapperMember {
    pub(super) file_path: String,
    pub(super) method_name: String,
    pub(super) start_line: usize,
    pub(super) src_type: Option<String>,
    pub(super) dst_type: Option<String>,
    pub(super) passthrough_fields: usize,
    pub(super) total_fields: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EchoChamberCluster {
    pub(super) cluster_key: String,
    pub(super) type_members: Vec<EchoChamberTypeMember>,
    pub(super) mappers: Vec<EchoChamberMapperMember>,
    pub(super) shared_fields: Vec<String>,
    pub(super) overlap_pct: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EchoChamberFinding {
    pub(super) cluster_key: String,
    pub(super) type_names: Vec<String>,
    pub(super) overlap_pct: usize,
    pub(super) shared_fields: Vec<String>,
    pub(super) local_passthrough_fields: usize,
    pub(super) local_total_fields: usize,
    pub(super) peer_mappers: Vec<String>,
}

impl EchoChamberFinding {
    pub(super) fn render(&self) -> String {
        let mut detail = format!(
            "DTO / translation echo chamber observation (layer tax): this method mechanically copies {}/{} fields 1:1 across near-identical internal types [{}] ({}% field overlap; shared fields: [{}])",
            self.local_passthrough_fields,
            self.local_total_fields,
            self.type_names.join(" <-> "),
            self.overlap_pct,
            self.shared_fields.join(", ")
        );
        if !self.peer_mappers.is_empty() {
            detail.push_str(&format!(
                "; peer mechanical mappers: {}",
                self.peer_mappers.join(", ")
            ));
        }
        detail.push_str(
            " (weigh whether collapsing redundant internal representations eliminates layer tax without eroding an external wire, storage, or security projection boundary)",
        );
        detail
    }
}

#[derive(Debug, Clone)]
struct RecordTypeDef {
    name: String,
    file_path: String,
    lower_path: String,
    start_line: usize,
    raw_fields: BTreeSet<String>,
    norm_fields: BTreeSet<String>,
    has_wire_boundary_attrs: bool,
}

#[derive(Debug, Clone)]
struct MechanicalMapper {
    method_key: EchoChamberMethodKey,
    file_path: String,
    method_name: String,
    start_line: usize,
    src_type: Option<String>,
    dst_type: Option<String>,
    copied_fields: BTreeSet<String>,
    passthrough_count: usize,
    total_assigned: usize,
}

#[derive(Debug, Default)]
pub(super) struct EchoChamberIndex {
    pub(super) by_method: HashMap<EchoChamberMethodKey, Vec<EchoChamberFinding>>,
    pub(super) clusters: Vec<EchoChamberCluster>,
}

pub(super) fn build_echo_chamber_index(
    file_records: &[FileRecord],
    test_runner_methods: &HashSet<(String, usize)>,
) -> EchoChamberIndex {
    let mut records = Vec::<RecordTypeDef>::new();
    let mut mappers = Vec::<MechanicalMapper>::new();

    for file in file_records {
        let lower_path = file.file_path.to_lowercase();
        if is_test_path(&lower_path) {
            continue;
        }
        if matches!(
            classify_file_role(&file.file_path),
            FileRole::Test
                | FileRole::Fixture
                | FileRole::Example
                | FileRole::Docs
                | FileRole::Generated
        ) {
            continue;
        }
        records.extend(extract_record_types(file, &lower_path));
        for method in &file.methods {
            if test_runner_methods.contains(&(lower_path.clone(), method.start_line)) {
                continue;
            }
            if let Some(mapper) = detect_mechanical_mapper(file, &lower_path, method) {
                mappers.push(mapper);
            }
        }
    }

    if records.len() < 2 {
        return EchoChamberIndex::default();
    }

    // Index records by type name (if duplicate names exist across files, keep all and match by fields).
    let mut by_name = HashMap::<String, Vec<usize>>::new();
    for (idx, rec) in records.iter().enumerate() {
        by_name.entry(rec.name.clone()).or_default().push(idx);
    }

    // Build connected components via union-find over twin record pairs that either:
    // (a) are directly connected by a 1:1 mechanical mapper, or
    // (b) have >= 5 fields with >= 85% exact-name overlap (candidate 3+ layer chain).
    let n = records.len();
    let mut parent: Vec<usize> = (0..n).collect();
    let mut mapper_links = Vec::<(usize, usize, usize)>::new(); // (rec_a, rec_b, mapper_idx)

    // 1. Connect pairs backed by a 1:1 mechanical mapper.
    for (m_idx, mapper) in mappers.iter().enumerate() {
        let matched = match_mapper_to_record_pair(mapper, &records, &by_name);
        if let Some((a, b)) = matched
            && can_link_mapped_pair(&records[a], &records[b])
        {
            union(&mut parent, a, b);
            mapper_links.push((a, b, m_idx));
        }
    }

    // 2. Connect strong schema-identical internal pairs (>= 5 fields, >= 85% exact overlap).
    for i in 0..n {
        if is_generic_container_type(&records[i].name)
            || records[i].raw_fields.len() < MIN_CHAIN_FIELDS
        {
            continue;
        }
        for j in (i + 1)..n {
            if is_generic_container_type(&records[j].name)
                || records[j].raw_fields.len() < MIN_CHAIN_FIELDS
            {
                continue;
            }
            if records[i].name == records[j].name {
                continue;
            }
            if records[i].has_wire_boundary_attrs != records[j].has_wire_boundary_attrs {
                continue;
            }
            if omits_sensitive_field(&records[i].norm_fields, &records[j].norm_fields) {
                continue;
            }
            let (shared, pct) = exact_field_overlap(&records[i].raw_fields, &records[j].raw_fields);
            if shared >= MIN_CHAIN_FIELDS && pct >= MIN_CHAIN_OVERLAP_PCT {
                union(&mut parent, i, j);
            }
        }
    }

    // Group connected components.
    let mut comp_records = BTreeMap::<usize, Vec<usize>>::new();
    for i in 0..n {
        comp_records
            .entry(find(&mut parent, i))
            .or_default()
            .push(i);
    }
    let mut comp_mappers = BTreeMap::<usize, Vec<usize>>::new();
    for (a, _b, m_idx) in &mapper_links {
        let root = find(&mut parent, *a);
        let list = comp_mappers.entry(root).or_default();
        if !list.contains(m_idx) {
            list.push(*m_idx);
        }
    }

    let mut index = EchoChamberIndex::default();
    for (root, rec_indices) in comp_records {
        let mut distinct_names = BTreeSet::new();
        let mut distinct_files = BTreeSet::new();
        for &idx in &rec_indices {
            distinct_names.insert(records[idx].name.clone());
            distinct_files.insert(records[idx].lower_path.clone());
        }
        if distinct_names.len() < 2 {
            continue;
        }
        let linked_mappers = comp_mappers.remove(&root).unwrap_or_default();

        // Qualification gate:
        // - Either >= 1 explicit 1:1 mechanical mapper links >= 2 distinct twin types
        //   (and if only 2 types exist, neither crosses an asymmetric wire boundary),
        // - OR >= 3 distinct twin types across >= 2 production files (pure 3-layer schema echo!).
        let has_mapper = !linked_mappers.is_empty();
        let is_three_layer_chain = distinct_names.len() >= 3 && distinct_files.len() >= 2;
        if !has_mapper && !is_three_layer_chain {
            continue;
        }
        if distinct_names.len() == 2 {
            let r0 = &records[rec_indices[0]];
            let r1 = &records[rec_indices[1]];
            if r0.has_wire_boundary_attrs != r1.has_wire_boundary_attrs {
                continue;
            }
        }

        // Compute shared fields across the component (fields present in >= 2 distinct types).
        let mut field_counts = BTreeMap::<String, usize>::new();
        for &idx in &rec_indices {
            for f in &records[idx].raw_fields {
                *field_counts.entry(f.clone()).or_default() += 1;
            }
        }
        let shared_fields: Vec<String> = field_counts
            .iter()
            .filter(|(_, count)| **count >= 2)
            .map(|(f, _)| f.clone())
            .take(10)
            .collect();
        if shared_fields.len() < MIN_RECORD_FIELDS {
            continue;
        }

        // Compute minimum pairwise overlap among the component's records (clamped cleanly).
        let mut total_pct = 0usize;
        let mut pair_count = 0usize;
        for a_pos in 0..rec_indices.len() {
            for b_pos in (a_pos + 1)..rec_indices.len() {
                let (_, pct) = exact_field_overlap(
                    &records[rec_indices[a_pos]].raw_fields,
                    &records[rec_indices[b_pos]].raw_fields,
                );
                total_pct += pct;
                pair_count += 1;
            }
        }
        let overlap_pct = total_pct.checked_div(pair_count).unwrap_or(0);
        if overlap_pct < MIN_PAIR_OVERLAP_PCT {
            continue;
        }

        let mut type_members: Vec<EchoChamberTypeMember> = rec_indices
            .iter()
            .map(|&idx| EchoChamberTypeMember {
                name: records[idx].name.clone(),
                file_path: records[idx].file_path.clone(),
                start_line: records[idx].start_line,
                field_count: records[idx].raw_fields.len(),
            })
            .collect();
        type_members.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.file_path.cmp(&b.file_path))
        });

        let type_names: Vec<String> = type_members.iter().map(|t| t.name.clone()).collect();
        let cluster_key = type_names.join("::");

        let mut mapper_members: Vec<EchoChamberMapperMember> = linked_mappers
            .iter()
            .map(|&m_idx| {
                let m = &mappers[m_idx];
                EchoChamberMapperMember {
                    file_path: m.file_path.clone(),
                    method_name: m.method_name.clone(),
                    start_line: m.start_line,
                    src_type: m.src_type.clone(),
                    dst_type: m.dst_type.clone(),
                    passthrough_fields: m.passthrough_count,
                    total_fields: m.total_assigned,
                }
            })
            .collect();
        mapper_members.sort_by(|a, b| {
            a.file_path
                .cmp(&b.file_path)
                .then_with(|| a.start_line.cmp(&b.start_line))
        });

        // Attach dossier observations to each mechanical mapper in the cluster.
        for &m_idx in &linked_mappers {
            let m = &mappers[m_idx];
            let peer_mappers: Vec<String> = linked_mappers
                .iter()
                .filter(|&&other| other != m_idx)
                .take(3)
                .map(|&other| {
                    let om = &mappers[other];
                    format!(
                        "{}:{}::{}",
                        short_path_tail(&om.file_path),
                        om.start_line,
                        om.method_name
                    )
                })
                .collect();
            index
                .by_method
                .entry(m.method_key.clone())
                .or_default()
                .push(EchoChamberFinding {
                    cluster_key: cluster_key.clone(),
                    type_names: type_names.clone(),
                    overlap_pct,
                    shared_fields: shared_fields.clone(),
                    local_passthrough_fields: m.passthrough_count,
                    local_total_fields: m.total_assigned,
                    peer_mappers,
                });
        }

        index.clusters.push(EchoChamberCluster {
            cluster_key,
            type_members,
            mappers: mapper_members,
            shared_fields,
            overlap_pct,
        });
    }

    index
        .clusters
        .sort_by(|a, b| a.cluster_key.cmp(&b.cluster_key));
    index
}

pub(super) fn lookup_echo_chamber_findings<'a>(
    index: &'a DossierRepositoryIndex<'_>,
    file: &FileRecord,
    method: &MethodRecord,
) -> Option<&'a [EchoChamberFinding]> {
    index
        .echo_chambers
        .by_method
        .get(&(
            file.file_path.to_lowercase(),
            method.name.clone(),
            method.start_line,
        ))
        .map(Vec::as_slice)
}

fn find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn union(parent: &mut [usize], a: usize, b: usize) {
    let ra = find(parent, a);
    let rb = find(parent, b);
    if ra != rb {
        parent[rb] = ra;
    }
}

fn can_link_mapped_pair(a: &RecordTypeDef, b: &RecordTypeDef) -> bool {
    if a.name == b.name {
        return false;
    }
    if omits_sensitive_field(&a.norm_fields, &b.norm_fields) {
        return false;
    }
    let (shared, pct) = exact_field_overlap(&a.raw_fields, &b.raw_fields);
    shared >= MIN_RECORD_FIELDS && pct >= MIN_PAIR_OVERLAP_PCT
}

fn match_mapper_to_record_pair(
    mapper: &MechanicalMapper,
    records: &[RecordTypeDef],
    by_name: &HashMap<String, Vec<usize>>,
) -> Option<(usize, usize)> {
    let src_name = mapper.src_type.as_deref()?;
    let dst_name = mapper.dst_type.as_deref()?;
    if src_name == dst_name {
        return None;
    }
    let src_candidates = by_name.get(src_name)?;
    let dst_candidates = by_name.get(dst_name)?;

    let mut best: Option<(usize, usize, usize)> = None;
    for &si in src_candidates {
        for &di in dst_candidates {
            if si == di {
                continue;
            }
            let copied_in_both = mapper
                .copied_fields
                .iter()
                .filter(|f| {
                    records[si].raw_fields.contains(*f) && records[di].raw_fields.contains(*f)
                })
                .count();
            if copied_in_both < MIN_MAPPER_PASSTHROUGH_FIELDS {
                continue;
            }
            if best.is_none_or(|(_, _, prev)| copied_in_both > prev) {
                best = Some((si, di, copied_in_both));
            }
        }
    }
    best.map(|(a, b, _)| (a, b))
}

fn exact_field_overlap(a: &BTreeSet<String>, b: &BTreeSet<String>) -> (usize, usize) {
    if a.is_empty() || b.is_empty() {
        return (0, 0);
    }
    let shared = a.intersection(b).count();
    let union_len = a.union(b).count();
    let pct = (shared * 100).checked_div(union_len).unwrap_or(0);
    (shared, pct)
}

fn omits_sensitive_field(a: &BTreeSet<String>, b: &BTreeSet<String>) -> bool {
    a.symmetric_difference(b).any(|f| is_sensitive_field(f))
}

fn is_sensitive_field(norm_field: &str) -> bool {
    const SENSITIVE: &[&str] = &[
        "password",
        "password_hash",
        "passwd",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "private_key",
        "salt",
        "ssn",
        "credit_card",
        "card_number",
        "cvv",
        "auth_header",
        "session_secret",
    ];
    SENSITIVE
        .iter()
        .any(|s| norm_field == *s || norm_field.ends_with(&format!("_{s}")))
}

fn is_generic_container_type(name: &str) -> bool {
    let lower = name.to_lowercase();
    matches!(
        lower.as_str(),
        "config"
            | "options"
            | "params"
            | "args"
            | "context"
            | "state"
            | "props"
            | "result"
            | "error"
            | "response"
            | "request"
            | "headers"
            | "metadata"
            | "stats"
            | "summary"
            | "metrics"
    )
}

fn extract_record_types(file: &FileRecord, lower_path: &str) -> Vec<RecordTypeDef> {
    match file.language.as_str() {
        "rust" => extract_rust_structs(file, lower_path),
        "typescript" => extract_ts_interfaces_and_types(file, lower_path),
        "python" => extract_python_dataclasses(file, lower_path),
        "go" => extract_go_structs(file, lower_path),
        "kotlin" => extract_kotlin_data_classes(file, lower_path),
        "java" => extract_java_records(file, lower_path),
        _ => Vec::new(),
    }
}

fn extract_rust_structs(file: &FileRecord, lower_path: &str) -> Vec<RecordTypeDef> {
    let lines: Vec<&str> = file.source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut in_cfg_test = false;
    let mut cfg_test_brace_depth = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.starts_with("#[cfg(test)]") {
            in_cfg_test = true;
            cfg_test_brace_depth = 0;
            i += 1;
            continue;
        }
        if in_cfg_test {
            let (opens, closes) = count_braces(trimmed);
            cfg_test_brace_depth = cfg_test_brace_depth
                .saturating_add(opens)
                .saturating_sub(closes);
            if cfg_test_brace_depth == 0 && closes > 0 {
                in_cfg_test = false;
            }
            i += 1;
            continue;
        }

        if let Some(name) = parse_rust_struct_header(trimmed) {
            let start_line = i + 1;
            let mut has_wire = false;
            for prev in lines[i.saturating_sub(5)..i].iter() {
                let pt = prev.trim();
                if pt.contains("serde(rename")
                    || pt.contains("serde(tag")
                    || pt.contains("sqlx::FromRow")
                    || pt.contains("Queryable")
                    || pt.contains("prost::Message")
                {
                    has_wire = true;
                }
            }
            let mut raw_fields = BTreeSet::new();
            let mut depth = 0usize;
            let mut saw_open = false;
            let mut j = i;
            while j < lines.len() {
                let lt = lines[j].trim();
                let (opens, closes) = count_braces(lt);
                if saw_open && depth == 1 {
                    if lt.contains("serde(rename") {
                        has_wire = true;
                    } else if !lt.starts_with('#')
                        && !lt.starts_with("//")
                        && !lt.starts_with("/*")
                        && let Some(field) = parse_rust_struct_field(lt)
                    {
                        raw_fields.insert(field);
                    }
                }
                if opens > 0 {
                    saw_open = true;
                }
                depth = depth.saturating_add(opens).saturating_sub(closes);
                j += 1;
                if saw_open && depth == 0 {
                    break;
                }
                if !saw_open && lt.ends_with(';') {
                    break;
                }
            }
            if raw_fields.len() >= MIN_RECORD_FIELDS {
                let norm_fields = raw_fields.iter().map(|f| canonical_field_key(f)).collect();
                out.push(RecordTypeDef {
                    name,
                    file_path: file.file_path.clone(),
                    lower_path: lower_path.to_string(),
                    start_line,
                    raw_fields,
                    norm_fields,
                    has_wire_boundary_attrs: has_wire,
                });
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn parse_rust_struct_header(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("pub(crate) struct ")
        .or_else(|| trimmed.strip_prefix("pub(super) struct "))
        .or_else(|| trimmed.strip_prefix("pub struct "))
        .or_else(|| trimmed.strip_prefix("struct "))?;
    if !trimmed.contains('{') || trimmed.contains('(') {
        return None;
    }
    let name = leading_ident(rest);
    is_pascal_ident(name).then(|| name.to_string())
}

fn parse_rust_struct_field(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("pub(crate) ")
        .or_else(|| trimmed.strip_prefix("pub(super) "))
        .or_else(|| trimmed.strip_prefix("pub "))
        .unwrap_or(trimmed);
    let (lhs, _) = rest.split_once(':')?;
    let field = lhs.trim();
    is_field_ident(field).then(|| field.to_string())
}

fn extract_ts_interfaces_and_types(file: &FileRecord, lower_path: &str) -> Vec<RecordTypeDef> {
    let lines: Vec<&str> = file.source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(name) = parse_ts_record_header(trimmed) {
            let start_line = i + 1;
            let mut raw_fields = BTreeSet::new();
            let mut depth = 0usize;
            let mut saw_open = false;
            let mut j = i;
            while j < lines.len() {
                let lt = lines[j].trim();
                let (opens, closes) = count_braces(lt);
                if saw_open
                    && depth == 1
                    && !lt.starts_with("//")
                    && !lt.starts_with("/*")
                    && !lt.starts_with('*')
                    && let Some(field) = parse_ts_field(lt)
                {
                    raw_fields.insert(field);
                }
                if opens > 0 {
                    saw_open = true;
                }
                depth = depth.saturating_add(opens).saturating_sub(closes);
                j += 1;
                if saw_open && depth == 0 {
                    break;
                }
            }
            if raw_fields.len() >= MIN_RECORD_FIELDS {
                let norm_fields = raw_fields.iter().map(|f| canonical_field_key(f)).collect();
                out.push(RecordTypeDef {
                    name,
                    file_path: file.file_path.clone(),
                    lower_path: lower_path.to_string(),
                    start_line,
                    raw_fields,
                    norm_fields,
                    has_wire_boundary_attrs: false,
                });
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn parse_ts_record_header(trimmed: &str) -> Option<String> {
    let rest = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    if let Some(after) = rest.strip_prefix("interface ") {
        if !trimmed.contains('{') {
            return None;
        }
        let name = leading_ident(after);
        return is_pascal_ident(name).then(|| name.to_string());
    }
    if let Some(after) = rest.strip_prefix("type ") {
        let (lhs, rhs) = after.split_once('=')?;
        if !rhs.trim_start().starts_with('{') {
            return None;
        }
        let name = leading_ident(lhs.trim());
        return is_pascal_ident(name).then(|| name.to_string());
    }
    None
}

fn parse_ts_field(trimmed: &str) -> Option<String> {
    let rest = trimmed.strip_prefix("readonly ").unwrap_or(trimmed);
    let (lhs, rhs) = rest.split_once(':')?;
    // Skip method signatures inside interfaces (`foo(x: string): void`).
    if lhs.contains('(') || rhs.trim_start().starts_with('(') && rhs.contains("=>") {
        return None;
    }
    let field = lhs.trim().trim_end_matches('?').trim();
    is_field_ident(field).then(|| field.to_string())
}

fn extract_python_dataclasses(file: &FileRecord, lower_path: &str) -> Vec<RecordTypeDef> {
    let lines: Vec<&str> = file.source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(after_cls) = trimmed.strip_prefix("class ")
            && trimmed.ends_with(':')
        {
            let name = leading_ident(after_cls);
            if !is_pascal_ident(name) {
                i += 1;
                continue;
            }
            let has_dataclass_dec = lines[i.saturating_sub(3)..i]
                .iter()
                .any(|l| l.trim().starts_with("@dataclass"));
            let is_record_base = after_cls.contains("BaseModel")
                || after_cls.contains("TypedDict")
                || after_cls.contains("NamedTuple")
                || after_cls.contains("Struct");
            if !has_dataclass_dec && !is_record_base {
                i += 1;
                continue;
            }
            let class_indent = leading_indent(lines[i]);
            let start_line = i + 1;
            let mut has_wire = after_cls.contains("SQLModel") || after_cls.contains("models.Model");
            let mut raw_fields = BTreeSet::new();
            let mut j = i + 1;
            while j < lines.len() {
                let lt = lines[j].trim();
                if lt.is_empty() || lt.starts_with('#') {
                    j += 1;
                    continue;
                }
                let indent = leading_indent(lines[j]);
                if indent <= class_indent {
                    break;
                }
                if indent == class_indent + 4 || (raw_fields.is_empty() && indent > class_indent) {
                    if lt.starts_with("def ")
                        || lt.starts_with("async def ")
                        || lt.starts_with("class ")
                    {
                        j += 1;
                        continue;
                    }
                    if lt.contains("__tablename__") || lt.contains("alias=") {
                        has_wire = true;
                    }
                    if let Some((lhs, rhs)) = lt.split_once(':') {
                        let field = lhs.trim();
                        if is_field_ident(field)
                            && !field.starts_with('_')
                            && !field.chars().all(|c| c.is_ascii_uppercase() || c == '_')
                            && !rhs.contains("ClassVar")
                        {
                            raw_fields.insert(field.to_string());
                        }
                    }
                }
                j += 1;
            }
            if raw_fields.len() >= MIN_RECORD_FIELDS {
                let norm_fields = raw_fields.iter().map(|f| canonical_field_key(f)).collect();
                out.push(RecordTypeDef {
                    name: name.to_string(),
                    file_path: file.file_path.clone(),
                    lower_path: lower_path.to_string(),
                    start_line,
                    raw_fields,
                    norm_fields,
                    has_wire_boundary_attrs: has_wire,
                });
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn extract_go_structs(file: &FileRecord, lower_path: &str) -> Vec<RecordTypeDef> {
    let lines: Vec<&str> = file.source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(after) = trimmed.strip_prefix("type ")
            && trimmed.contains(" struct {")
        {
            let name = leading_ident(after);
            if !is_pascal_ident(name) {
                i += 1;
                continue;
            }
            let start_line = i + 1;
            let mut raw_fields = BTreeSet::new();
            let mut has_wire = false;
            let mut j = i + 1;
            while j < lines.len() {
                let lt = lines[j].trim();
                if lt.starts_with('}') {
                    j += 1;
                    break;
                }
                if !lt.is_empty() && !lt.starts_with("//") {
                    if lt.contains("`db:") || lt.contains("`gorm:") || lt.contains("protobuf:") {
                        has_wire = true;
                    }
                    let mut parts = lt.split_whitespace();
                    if let (Some(field), Some(_ty)) = (parts.next(), parts.next())
                        && is_field_ident(field)
                    {
                        raw_fields.insert(field.to_string());
                    }
                }
                j += 1;
            }
            if raw_fields.len() >= MIN_RECORD_FIELDS {
                let norm_fields = raw_fields.iter().map(|f| canonical_field_key(f)).collect();
                out.push(RecordTypeDef {
                    name: name.to_string(),
                    file_path: file.file_path.clone(),
                    lower_path: lower_path.to_string(),
                    start_line,
                    raw_fields,
                    norm_fields,
                    has_wire_boundary_attrs: has_wire,
                });
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn extract_kotlin_data_classes(file: &FileRecord, lower_path: &str) -> Vec<RecordTypeDef> {
    let lines: Vec<&str> = file.source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(pos) = trimmed.find("data class ") {
            let after = &trimmed[pos + "data class ".len()..];
            let name = leading_ident(after);
            if !is_pascal_ident(name) {
                i += 1;
                continue;
            }
            let start_line = i + 1;
            let mut has_wire = lines[i.saturating_sub(3)..i]
                .iter()
                .any(|l| l.contains("@Entity") || l.contains("@Serializable"));
            let mut raw_fields = BTreeSet::new();
            let mut j = i;
            let mut paren_depth = 0usize;
            let mut saw_open = false;
            let mut buf = String::new();
            while j < lines.len() {
                let lt = lines[j].trim();
                if lt.contains("@JsonProperty")
                    || lt.contains("@SerializedName")
                    || lt.contains("@SerialName")
                {
                    has_wire = true;
                }
                for ch in lt.chars() {
                    if ch == '(' {
                        paren_depth += 1;
                        saw_open = true;
                        if paren_depth == 1 {
                            continue;
                        }
                    } else if ch == ')' {
                        paren_depth = paren_depth.saturating_sub(1);
                        if saw_open && paren_depth == 0 {
                            break;
                        }
                    }
                    if saw_open && paren_depth >= 1 {
                        buf.push(ch);
                    }
                }
                buf.push(' ');
                j += 1;
                if saw_open && paren_depth == 0 {
                    break;
                }
            }
            for param in buf.split(',') {
                let pt = param.trim();
                if let Some(after_val) = pt
                    .find("val ")
                    .map(|p| &pt[p + 4..])
                    .or_else(|| pt.find("var ").map(|p| &pt[p + 4..]))
                    && let Some((lhs, _)) = after_val.split_once(':')
                {
                    let field = lhs.trim();
                    if is_field_ident(field) {
                        raw_fields.insert(field.to_string());
                    }
                }
            }
            if raw_fields.len() >= MIN_RECORD_FIELDS {
                let norm_fields = raw_fields.iter().map(|f| canonical_field_key(f)).collect();
                out.push(RecordTypeDef {
                    name: name.to_string(),
                    file_path: file.file_path.clone(),
                    lower_path: lower_path.to_string(),
                    start_line,
                    raw_fields,
                    norm_fields,
                    has_wire_boundary_attrs: has_wire,
                });
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn extract_java_records(file: &FileRecord, lower_path: &str) -> Vec<RecordTypeDef> {
    let lines: Vec<&str> = file.source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(pos) = trimmed.find("record ")
            && (pos == 0 || trimmed[..pos].ends_with(' '))
        {
            let after = &trimmed[pos + "record ".len()..];
            let name = leading_ident(after);
            if !is_pascal_ident(name) {
                i += 1;
                continue;
            }
            let start_line = i + 1;
            let mut has_wire = lines[i.saturating_sub(3)..i]
                .iter()
                .any(|l| l.contains("@Entity") || l.contains("@JsonNaming"));
            let mut buf = String::new();
            let mut paren_depth = 0usize;
            let mut saw_open = false;
            let mut j = i;
            while j < lines.len() {
                let lt = lines[j].trim();
                if lt.contains("@JsonProperty") || lt.contains("@SerializedName") {
                    has_wire = true;
                }
                for ch in lt.chars() {
                    if ch == '(' {
                        paren_depth += 1;
                        saw_open = true;
                        if paren_depth == 1 {
                            continue;
                        }
                    } else if ch == ')' {
                        paren_depth = paren_depth.saturating_sub(1);
                        if saw_open && paren_depth == 0 {
                            break;
                        }
                    }
                    if saw_open && paren_depth >= 1 {
                        buf.push(ch);
                    }
                }
                buf.push(' ');
                j += 1;
                if saw_open && paren_depth == 0 {
                    break;
                }
            }
            let mut raw_fields = BTreeSet::new();
            for part in buf.split(',') {
                let tokens: Vec<&str> = part.split_whitespace().collect();
                if tokens.len() >= 2 {
                    let field = tokens[tokens.len() - 1];
                    if is_field_ident(field) {
                        raw_fields.insert(field.to_string());
                    }
                }
            }
            if raw_fields.len() >= MIN_RECORD_FIELDS {
                let norm_fields = raw_fields.iter().map(|f| canonical_field_key(f)).collect();
                out.push(RecordTypeDef {
                    name: name.to_string(),
                    file_path: file.file_path.clone(),
                    lower_path: lower_path.to_string(),
                    start_line,
                    raw_fields,
                    norm_fields,
                    has_wire_boundary_attrs: has_wire,
                });
            }
            i = j;
            continue;
        }
        i += 1;
    }
    out
}

fn detect_mechanical_mapper(
    file: &FileRecord,
    lower_path: &str,
    method: &MethodRecord,
) -> Option<MechanicalMapper> {
    if method.loc < 5 || method.loc > MAX_MAPPER_LOC {
        return None;
    }
    let mut branch_count = 0usize;
    let mut total_assigned = 0usize;
    let mut passthrough_count = 0usize;
    let mut copied_fields = BTreeSet::<String>::new();

    for raw_line in method.source.lines().skip(1) {
        let lt = raw_line.trim();
        if lt.is_empty() || lt.starts_with("//") || lt.starts_with('#') || lt.starts_with('*') {
            continue;
        }
        if lt.starts_with("if ")
            || lt.starts_with("if(")
            || lt.starts_with("match ")
            || lt.starts_with("switch ")
            || lt.starts_with("switch(")
            || lt.starts_with("when ")
            || lt.starts_with("when(")
            || lt.starts_with("for ")
            || lt.starts_with("while ")
        {
            branch_count += 1;
            if branch_count > MAX_MAPPER_BRANCHES {
                return None;
            }
            continue;
        }
        if let Some((dst_field, is_exact_passthrough)) =
            classify_field_mapping_line(lt, &method.language)
        {
            total_assigned += 1;
            if is_exact_passthrough {
                passthrough_count += 1;
                copied_fields.insert(dst_field);
            }
        }
    }

    if passthrough_count < MIN_MAPPER_PASSTHROUGH_FIELDS || total_assigned == 0 {
        return None;
    }
    let ratio_pct = (passthrough_count * 100) / total_assigned;
    if ratio_pct < MIN_MAPPER_PASSTHROUGH_PCT {
        return None;
    }

    let (src_type, dst_type) = extract_mapper_src_dst_types(file, method);
    if src_type.is_none() || dst_type.is_none() || src_type == dst_type {
        return None;
    }

    Some(MechanicalMapper {
        method_key: (
            lower_path.to_string(),
            method.name.clone(),
            method.start_line,
        ),
        file_path: file.file_path.clone(),
        method_name: method.name.clone(),
        start_line: method.start_line,
        src_type,
        dst_type,
        copied_fields,
        passthrough_count,
        total_assigned,
    })
}

fn classify_field_mapping_line(trimmed: &str, language: &str) -> Option<(String, bool)> {
    // Strip trailing comma/semicolon/close-paren for clean RHS inspection.
    let line = trimmed.trim_end_matches(&[',', ';', ')', '}'][..]).trim();

    // Pattern 1: `field: src.field` (Rust, TS, JS, Go)
    if matches!(language, "rust" | "typescript" | "javascript" | "go")
        && let Some((lhs, rhs)) = line.split_once(':')
    {
        let field = lhs.trim();
        if is_field_ident(field) && !rhs.starts_with(':') {
            let rhs_t = rhs.trim();
            if rhs_t.is_empty() {
                return None;
            }
            let passthrough = is_direct_same_field_read(rhs_t, field);
            return Some((field.to_string(), passthrough));
        }
    }

    // Pattern 2: `field=src.field` (Python, Kotlin named args)
    if matches!(language, "python" | "kotlin")
        && !line.starts_with("return ")
        && !line.contains("==")
        && !line.contains("!=")
        && let Some((lhs, rhs)) = line.split_once('=')
    {
        let field = lhs.trim();
        if is_field_ident(field) {
            let passthrough = is_direct_same_field_read(rhs.trim(), field);
            return Some((field.to_string(), passthrough));
        }
    }

    None
}

fn is_direct_same_field_read(rhs: &str, expected_field: &str) -> bool {
    let cleaned = rhs
        .trim()
        .trim_end_matches(".clone()")
        .trim_end_matches(".to_owned()")
        .trim_end_matches(".into()")
        .trim_end_matches(".copy()")
        .trim();
    // Direct dot access: `src.field` or `self.field` or `this.field`.
    if let Some((recv, rest)) = cleaned.rsplit_once('.')
        && !recv.is_empty()
        && rest == expected_field
    {
        return recv.split('.').all(|seg| {
            !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
    }
    // Java/Kotlin getter: `src.getField()` matching `field`.
    if let Some((_, rest)) = cleaned.rsplit_once('.')
        && let Some(getter_body) = rest.strip_prefix("get").and_then(|s| s.strip_suffix("()"))
        && getter_body.eq_ignore_ascii_case(expected_field)
    {
        return true;
    }
    false
}

fn extract_mapper_src_dst_types(
    file: &FileRecord,
    method: &MethodRecord,
) -> (Option<String>, Option<String>) {
    let header: String = method
        .source
        .lines()
        .take(6)
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ");

    let mut src_type: Option<String> = None;
    let mut dst_type: Option<String> = None;

    // 1. Check Rust `impl From<Src> for Dst` immediately above the method in the file!
    if file.language == "rust" && method.start_line > 1 {
        let file_lines: Vec<&str> = file.source.lines().collect();
        let lookback_start = method.start_line.saturating_sub(8);
        for line in file_lines[lookback_start..method.start_line.saturating_sub(1)]
            .iter()
            .rev()
        {
            let lt = line.trim();
            if let Some(after_from) = lt.find("From<").map(|p| &lt[p + 5..])
                && let Some((src_raw, rest)) = after_from.split_once('>')
                && let Some((_, dst_raw)) = rest.split_once(" for ")
            {
                let s = leading_ident(src_raw.trim().trim_start_matches('&'));
                let d = leading_ident(dst_raw.trim());
                if is_pascal_ident(s) {
                    src_type = Some(s.to_string());
                }
                if is_pascal_ident(d) {
                    dst_type = Some(d.to_string());
                }
                break;
            }
            if let Some(after_impl) = lt.strip_prefix("impl ") {
                let candidate = after_impl
                    .split_once(" for ")
                    .map(|(_, r)| r)
                    .unwrap_or(after_impl);
                let owner = leading_ident(candidate.trim());
                if is_pascal_ident(owner) {
                    if header.contains("&self")
                        || header.contains("self)")
                        || header.contains("self,")
                    {
                        src_type.get_or_insert_with(|| owner.to_string());
                    } else {
                        dst_type.get_or_insert_with(|| owner.to_string());
                    }
                }
                break;
            }
        }
    }

    // 2. Extract first PascalCase parameter type from method signature.
    if src_type.is_none()
        && let Some(open) = header.find('(')
        && let Some(close) = header[open + 1..].find(')')
    {
        let params = &header[open + 1..open + 1 + close];
        for param in params.split(',') {
            let pt = param.trim();
            if let Some((_, rhs)) = pt.split_once(':') {
                let ty = leading_ident(
                    rhs.trim()
                        .trim_start_matches('&')
                        .trim_start_matches("mut ")
                        .trim_start_matches("readonly "),
                );
                if is_pascal_ident(ty) {
                    src_type = Some(ty.to_string());
                    break;
                }
            } else {
                // Go / Java `param Type` or `Type param`
                for tok in pt.split_whitespace() {
                    let clean = leading_ident(tok.trim_start_matches('*'));
                    if is_pascal_ident(clean) {
                        src_type = Some(clean.to_string());
                        break;
                    }
                }
                if src_type.is_some() {
                    break;
                }
            }
        }
    }

    // 3. Extract return type from `-> Dst` (Rust/Python) or `): Dst` (TS/Kotlin) or `) Dst {` (Go).
    if dst_type.is_none() {
        if let Some((_, after_arrow)) = header.split_once("->") {
            let ty = leading_ident(after_arrow.trim().trim_start_matches("Self"));
            if is_pascal_ident(ty) {
                dst_type = Some(ty.to_string());
            }
        } else if let Some(close_idx) = header.rfind(')') {
            let tail = header[close_idx + 1..].trim();
            let candidate = tail
                .strip_prefix(':')
                .unwrap_or(tail)
                .trim()
                .trim_start_matches('*');
            let ty = leading_ident(candidate);
            if is_pascal_ident(ty) {
                dst_type = Some(ty.to_string());
            }
        }
    }

    // 4. Fallback: inspect constructor call / struct literal inside method body (`Dst {` or `Dst(`).
    if dst_type.is_none() {
        for raw_line in method.source.lines().skip(1).take(6) {
            let lt = raw_line
                .trim()
                .strip_prefix("return ")
                .unwrap_or(raw_line.trim())
                .trim();
            let candidate = lt
                .strip_prefix("new ")
                .unwrap_or(lt)
                .trim_start_matches('&');
            let ident = leading_ident(candidate);
            if is_pascal_ident(ident)
                && (candidate[ident.len()..].trim_start().starts_with('{')
                    || candidate[ident.len()..].trim_start().starts_with('('))
            {
                dst_type = Some(ident.to_string());
                break;
            }
        }
    }

    (src_type, dst_type)
}

fn canonical_field_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (idx, ch) in name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn is_pascal_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    s.len() >= 2
        && first.is_ascii_uppercase()
        && chars.any(|c| c.is_ascii_lowercase())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !matches!(
            s,
            "String"
                | "Number"
                | "Boolean"
                | "Array"
                | "Object"
                | "Promise"
                | "Option"
                | "Result"
                | "Vec"
                | "HashMap"
                | "BTreeMap"
                | "HashSet"
                | "BTreeSet"
                | "Self"
                | "None"
                | "True"
                | "False"
                | "Dict"
                | "List"
                | "Tuple"
                | "Optional"
                | "Union"
                | "Any"
        )
}

fn is_field_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn leading_ident(s: &str) -> &str {
    let end = s
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_'))
        .map_or(s.len(), |(i, _)| i);
    &s[..end]
}

fn leading_indent(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count()
}

fn count_braces(line: &str) -> (usize, usize) {
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut quote: Option<u8> = None;
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'{' => opens += 1,
            b'}' => closes += 1,
            _ => {}
        }
        i += 1;
    }
    (opens, closes)
}

fn short_path_tail(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 3 {
        parts.join("/")
    } else {
        parts[parts.len() - 3..].join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_file(
        path: &str,
        lang: &str,
        source: &str,
        methods: Vec<(&str, usize, &str)>,
    ) -> FileRecord {
        FileRecord {
            file_path: path.to_string(),
            language: lang.to_string(),
            source: source.to_string(),
            methods: methods
                .into_iter()
                .map(|(name, start_line, msrc)| {
                    let loc = msrc.lines().count();
                    MethodRecord {
                        file_path: path.to_string(),
                        name: name.to_string(),
                        source: msrc.to_string(),
                        loc,
                        start_line,
                        end_line: start_line + loc.saturating_sub(1),
                        is_exported: true,
                        language: lang.to_string(),
                        nesting_depth: 1,
                        param_count: 1,
                        references: vec![],
                        real_ref_count: 0,
                    }
                })
                .collect(),
        }
    }

    #[test]
    fn detects_ts_dto_echo_chamber_with_1_to_1_mapper() {
        let domain_src = r#"export interface OrderRecord {
  id: string;
  customerId: string;
  status: string;
  totalCents: number;
  createdAt: string;
}"#;
        let dto_src = r#"export interface OrderDto {
  id: string;
  customerId: string;
  status: string;
  totalCents: number;
  createdAt: string;
}

export function toOrderDto(src: OrderRecord): OrderDto {
  return {
    id: src.id,
    customerId: src.customerId,
    status: src.status,
    totalCents: src.totalCents,
    createdAt: src.createdAt,
  };
}"#;
        let mapper_src = r#"export function toOrderDto(src: OrderRecord): OrderDto {
  return {
    id: src.id,
    customerId: src.customerId,
    status: src.status,
    totalCents: src.totalCents,
    createdAt: src.createdAt,
  };
}"#;
        let files = vec![
            mk_file("src/domain/order.ts", "typescript", domain_src, vec![]),
            mk_file(
                "src/api/order-dto.ts",
                "typescript",
                dto_src,
                vec![("toOrderDto", 9, mapper_src)],
            ),
        ];

        let idx = build_echo_chamber_index(&files, &HashSet::new());
        assert_eq!(
            idx.clusters.len(),
            1,
            "expected 1 echo chamber cluster: {idx:?}"
        );
        assert_eq!(idx.clusters[0].overlap_pct, 100);
        assert_eq!(idx.clusters[0].mappers.len(), 1);
        assert!(idx.by_method.contains_key(&(
            "src/api/order-dto.ts".to_string(),
            "toOrderDto".to_string(),
            9
        )));
    }

    #[test]
    fn skips_security_projection_that_omits_password_hash() {
        let user_src = r#"export interface UserEntity {
  id: string;
  email: string;
  displayName: string;
  role: string;
  passwordHash: string;
}"#;
        let public_src = r#"export interface PublicUserDto {
  id: string;
  email: string;
  displayName: string;
  role: string;
}

export function toPublicUser(src: UserEntity): PublicUserDto {
  return {
    id: src.id,
    email: src.email,
    displayName: src.displayName,
    role: src.role,
  };
}"#;
        let mapper_src = r#"export function toPublicUser(src: UserEntity): PublicUserDto {
  return {
    id: src.id,
    email: src.email,
    displayName: src.displayName,
    role: src.role,
  };
}"#;
        let files = vec![
            mk_file("src/db/user.ts", "typescript", user_src, vec![]),
            mk_file(
                "src/api/public-user.ts",
                "typescript",
                public_src,
                vec![("toPublicUser", 8, mapper_src)],
            ),
        ];
        let idx = build_echo_chamber_index(&files, &HashSet::new());
        assert!(
            idx.clusters.is_empty(),
            "security projection omitting passwordHash must not be flagged as echo chamber: {idx:?}"
        );
    }

    #[test]
    fn skips_rust_wire_boundary_with_serde_rename_all() {
        let domain_src = r#"pub struct Invoice {
    pub id: String,
    pub customer_id: String,
    pub amount_cents: u64,
    pub currency: String,
}"#;
        let wire_src = r#"#[serde(rename_all = "camelCase")]
pub struct InvoiceWire {
    pub id: String,
    pub customer_id: String,
    pub amount_cents: u64,
    pub currency: String,
}

impl From<Invoice> for InvoiceWire {
    fn from(src: Invoice) -> Self {
        Self {
            id: src.id,
            customer_id: src.customer_id,
            amount_cents: src.amount_cents,
            currency: src.currency,
        }
    }
}"#;
        let mapper_src = r#"    fn from(src: Invoice) -> Self {
        Self {
            id: src.id,
            customer_id: src.customer_id,
            amount_cents: src.amount_cents,
            currency: src.currency,
        }
    }"#;
        let files = vec![
            mk_file("src/domain.rs", "rust", domain_src, vec![]),
            mk_file(
                "src/wire.rs",
                "rust",
                wire_src,
                vec![("from", 10, mapper_src)],
            ),
        ];
        let idx = build_echo_chamber_index(&files, &HashSet::new());
        assert!(
            idx.clusters.is_empty(),
            "asymmetric serde(rename_all) wire boundary must not be flagged: {idx:?}"
        );
    }

    #[test]
    fn detects_three_layer_python_dataclass_echo_chain() {
        let f1 = r#"@dataclass
class TicketRow:
    ticket_id: str
    owner_id: str
    status: str
    priority: int
    title: str
"#;
        let f2 = r#"@dataclass
class TicketModel:
    ticket_id: str
    owner_id: str
    status: str
    priority: int
    title: str
"#;
        let f3 = r#"@dataclass
class TicketDto:
    ticket_id: str
    owner_id: str
    status: str
    priority: int
    title: str
"#;
        let files = vec![
            mk_file("src/db/ticket.py", "python", f1, vec![]),
            mk_file("src/core/ticket.py", "python", f2, vec![]),
            mk_file("src/api/ticket.py", "python", f3, vec![]),
        ];
        let idx = build_echo_chamber_index(&files, &HashSet::new());
        assert_eq!(
            idx.clusters.len(),
            1,
            "expected 3-layer Python echo chain: {idx:?}"
        );
        assert_eq!(idx.clusters[0].type_members.len(), 3);
    }
}
