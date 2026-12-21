use super::ResponseSchema;
use crate::product_contract::{SLOP_PATTERN_PROMPT_LIST, SlopPattern};

pub(super) fn schema_description(schema: ResponseSchema) -> String {
    match schema {
        ResponseSchema::MethodReview => {
            "Required fields: smelly (bool), tier (string), evidence (string), reason (string)."
                .to_string()
        }
        ResponseSchema::MethodIntentReview => {
            "Required fields: intent (string), contract_status (string), necessity_check (string), missing_evidence (array of strings). This pass describes intent and contract only; it must not assign a slop tier."
                .to_string()
        }
        ResponseSchema::MethodIntentBatchReview => {
            "Required root field: reviews (array). Every review requires method_key (string), intent (string), contract_status (string), necessity_check (string), and missing_evidence (array of strings). Return exactly one review for every requested method key."
                .to_string()
        }
        ResponseSchema::SemanticMethodReview => {
            format!(
                "Required fields: tier (string: slop, kinda_slop, clean, or unresolved) and reason (string). For clean: tier and reason suffice. For unresolved: also include non-empty missing_evidence (array of strings). For slop or kinda_slop: also include pattern (one of {SLOP_PATTERN_PROMPT_LIST}), simplification (string), change_scope (local, signature, or whole_method), and evidence (non-empty array of {{start_line, end_line, quote}})."
            )
        }
        ResponseSchema::SemanticMethodBatchReview => {
            format!(
                "Required root field: reviews (array). Return exactly one independent review for every requested method_key. For clean: method_key, tier=`clean`, reason. For unresolved: method_key, tier=`unresolved`, reason, missing_evidence. For slop or kinda_slop: method_key, tier, pattern (one of {SLOP_PATTERN_PROMPT_LIST}), reason, simplification, change_scope (local, signature, or whole_method), and exact source evidence."
            )
        }
        ResponseSchema::ScopedTierReview => {
            "Required fields: tier (string) and reason (string). Allowed tiers are slop, kinda_slop, clean, or unresolved."
                .to_string()
        }
        ResponseSchema::CaseSynthesis => {
            "Required root field: cases (array). Each case must contain tier, pattern, mechanism, intent, affected_units (array of strings), evidence (array), contract_boundary, counterfactual, and unresolved_assumptions (array of strings)."
                .to_string()
        }
        ResponseSchema::CaseAdjudication => {
            "Required root field: decisions (array). Each decision must contain case_id (string), decision (keep, discard, unresolved, or merge), and reason (string). A merge decision must also contain merge_into_case_id naming a different existing case; use merge only when the mechanism, contract boundary, and counterfactual are the same."
                .to_string()
        }
        ResponseSchema::CaseProof => {
            "Required root field: proofs (array). Return exactly one proof for every case. Each proof must contain case_id (string), decision (validated or unresolved), reason (string), and edits (array). Validated proofs require at least one edit with file_path (string), start_line (positive integer), end_line (positive integer), and replacement (string); unresolved proofs must contain no edits."
                .to_string()
        }
        ResponseSchema::ConnectedFlowAudit => {
            "Required root field: findings (array of objects; empty array when clean). Also emit flow_purpose, internal_layers_assessment, and cross_boundary_checks BEFORE findings. Each finding requires track (sprawl_or_overengineering or broken_assumption_or_silent_failure), severity (high or medium), title (string), mechanism (string), involved_methods (non-empty array of strings), evidence (non-empty array of {file_path, start_line, end_line, quote}), contract_boundary (string), and proposed_fix (string)."
                .to_string()
        }
        ResponseSchema::ConnectedFlowVerification => {
            "Required root field: verdicts (array of objects). Return exactly one verdict per candidate_index with candidate_index (integer), decision (confirmed or rejected), and reason (string citing exact lines)."
                .to_string()
        }
        ResponseSchema::FileReview => {
            "Required fields: smelly (bool), tier (string), evidence (string), cohesive (bool), name_accurate (bool), reason (string). Allowed tiers are slop, kinda_slop, clean, unresolved; unresolved means the file-level evidence is insufficient and must use smelly=false."
                .to_string()
        }
        ResponseSchema::RoleClassification => {
            "Required fields: role (string), reason (string).".to_string()
        }
    }
}

pub(super) fn validate_schema(
    value: &serde_json::Value,
    schema: ResponseSchema,
) -> Result<(), String> {
    let Some(obj) = value.as_object() else {
        return Err("response was not a JSON object".to_string());
    };

    let mut missing = Vec::new();
    let mut wrong_type = Vec::new();

    fn check_bool(
        obj: &serde_json::Map<String, serde_json::Value>,
        name: &str,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        match obj.get(name) {
            Some(v) if v.is_boolean() => {}
            Some(_) => wrong_type.push(name.to_string()),
            None => missing.push(name.to_string()),
        }
    }

    fn check_string(
        obj: &serde_json::Map<String, serde_json::Value>,
        name: &str,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        match obj.get(name) {
            Some(v) if v.is_string() => {}
            Some(_) => wrong_type.push(name.to_string()),
            None => missing.push(name.to_string()),
        }
    }

    fn check_number(
        obj: &serde_json::Map<String, serde_json::Value>,
        name: &str,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        match obj.get(name) {
            Some(v) if v.is_u64() || v.is_i64() => {}
            Some(_) => wrong_type.push(name.to_string()),
            None => missing.push(name.to_string()),
        }
    }

    fn check_semantic_evidence(
        obj: &serde_json::Map<String, serde_json::Value>,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        let Some(value) = obj.get("evidence") else {
            missing.push("evidence".to_string());
            return;
        };
        let Some(entries) = value.as_array() else {
            wrong_type.push("evidence".to_string());
            return;
        };
        for (index, entry) in entries.iter().enumerate() {
            let Some(entry) = entry.as_object() else {
                wrong_type.push(format!("evidence[{index}]"));
                continue;
            };
            check_number(entry, "start_line", missing, wrong_type);
            check_number(entry, "end_line", missing, wrong_type);
            check_string(entry, "quote", missing, wrong_type);
        }
    }

    fn check_string_array(
        obj: &serde_json::Map<String, serde_json::Value>,
        name: &str,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        let Some(value) = obj.get(name) else {
            missing.push(name.to_string());
            return;
        };
        let Some(entries) = value.as_array() else {
            wrong_type.push(name.to_string());
            return;
        };
        for (index, entry) in entries.iter().enumerate() {
            if !entry.is_string() {
                wrong_type.push(format!("{name}[{index}]"));
            }
        }
    }

    fn check_intent_review(
        obj: &serde_json::Map<String, serde_json::Value>,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        check_string(obj, "intent", missing, wrong_type);
        check_string(obj, "contract_status", missing, wrong_type);
        check_string(obj, "necessity_check", missing, wrong_type);
        check_string_array(obj, "missing_evidence", missing, wrong_type);
    }

    fn check_semantic_review(
        obj: &serde_json::Map<String, serde_json::Value>,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        check_string(obj, "tier", missing, wrong_type);
        check_string(obj, "reason", missing, wrong_type);
        if let Some(pattern) = obj.get("pattern") {
            match pattern.as_str() {
                Some(pattern) if SlopPattern::parse(pattern).is_some() => {}
                Some(_) => wrong_type.push("pattern (unknown value)".to_string()),
                None => wrong_type.push("pattern".to_string()),
            }
        }
        for optional_string in [
            "intent",
            "necessity_check",
            "contract_status",
            "contract_impact",
            "dependency_impact",
            "simplification",
            "change_scope",
            "behavior_status",
        ] {
            if let Some(value) = obj.get(optional_string)
                && !value.is_string()
            {
                wrong_type.push(optional_string.to_string());
            }
        }
        if obj.contains_key("missing_evidence") {
            check_string_array(obj, "missing_evidence", missing, wrong_type);
        }
        if obj.contains_key("evidence") {
            check_semantic_evidence(obj, missing, wrong_type);
        }
    }

    fn check_review_array_envelope(
        obj: &serde_json::Map<String, serde_json::Value>,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        match obj.get("reviews") {
            Some(value) if value.is_array() => {}
            Some(_) => wrong_type.push("reviews".to_string()),
            None => missing.push("reviews".to_string()),
        }
    }

    fn check_case_array_envelope(
        obj: &serde_json::Map<String, serde_json::Value>,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        match obj.get("cases") {
            Some(value) if value.is_array() => {}
            Some(_) => wrong_type.push("cases".to_string()),
            None => missing.push("cases".to_string()),
        }
    }

    fn check_decision_array_envelope(
        obj: &serde_json::Map<String, serde_json::Value>,
        missing: &mut Vec<String>,
        wrong_type: &mut Vec<String>,
    ) {
        match obj.get("decisions") {
            Some(value) if value.is_array() => {}
            Some(_) => wrong_type.push("decisions".to_string()),
            None => missing.push("decisions".to_string()),
        }
    }

    match schema {
        ResponseSchema::MethodReview => {
            check_bool(obj, "smelly", &mut missing, &mut wrong_type);
            check_string(obj, "tier", &mut missing, &mut wrong_type);
            check_string(obj, "evidence", &mut missing, &mut wrong_type);
            check_string(obj, "reason", &mut missing, &mut wrong_type);
        }
        ResponseSchema::MethodIntentReview => {
            check_intent_review(obj, &mut missing, &mut wrong_type);
        }
        ResponseSchema::MethodIntentBatchReview => {
            // Per-method fields and keys are validated by the batch analyzer,
            // which can preserve valid siblings and repair only invalid keys.
            check_review_array_envelope(obj, &mut missing, &mut wrong_type);
        }
        ResponseSchema::SemanticMethodReview => {
            check_semantic_review(obj, &mut missing, &mut wrong_type);
        }
        ResponseSchema::SemanticMethodBatchReview => {
            // Detailed fields, keys, and exact evidence are validated per
            // method by the targeted batch repair layer.
            check_review_array_envelope(obj, &mut missing, &mut wrong_type);
        }
        ResponseSchema::ScopedTierReview => {
            check_string(obj, "tier", &mut missing, &mut wrong_type);
            check_string(obj, "reason", &mut missing, &mut wrong_type);
        }
        ResponseSchema::CaseSynthesis => {
            check_case_array_envelope(obj, &mut missing, &mut wrong_type);
        }
        ResponseSchema::CaseAdjudication => {
            check_decision_array_envelope(obj, &mut missing, &mut wrong_type);
        }
        ResponseSchema::CaseProof => match obj.get("proofs") {
            Some(proofs) if proofs.is_array() => {
                crate::slop_cases::parse_case_proof_rows(value)?;
            }
            Some(_) => wrong_type.push("proofs".to_string()),
            None => missing.push("proofs".to_string()),
        },
        ResponseSchema::ConnectedFlowAudit => match obj.get("findings") {
            Some(findings) if findings.is_array() => {}
            Some(_) => wrong_type.push("findings".to_string()),
            None => missing.push("findings".to_string()),
        },
        ResponseSchema::ConnectedFlowVerification => match obj.get("verdicts") {
            Some(verdicts) if verdicts.is_array() => {}
            Some(_) => wrong_type.push("verdicts".to_string()),
            None => missing.push("verdicts".to_string()),
        },
        ResponseSchema::FileReview => {
            check_bool(obj, "smelly", &mut missing, &mut wrong_type);
            check_string(obj, "tier", &mut missing, &mut wrong_type);
            check_string(obj, "evidence", &mut missing, &mut wrong_type);
            check_string(obj, "reason", &mut missing, &mut wrong_type);
            check_bool(obj, "cohesive", &mut missing, &mut wrong_type);
            check_bool(obj, "name_accurate", &mut missing, &mut wrong_type);
        }
        ResponseSchema::RoleClassification => {
            check_string(obj, "role", &mut missing, &mut wrong_type);
            check_string(obj, "reason", &mut missing, &mut wrong_type);
        }
    }

    if missing.is_empty() && wrong_type.is_empty() {
        Ok(())
    } else {
        let mut parts = Vec::new();
        if !missing.is_empty() {
            parts.push(format!("missing fields: {}", missing.join(", ")));
        }
        if !wrong_type.is_empty() {
            parts.push(format!("wrong field types: {}", wrong_type.join(", ")));
        }
        Err(parts.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::{ResponseSchema, schema_description, validate_schema};

    #[test]
    fn clean_semantic_review_may_omit_its_explanation() {
        let value = serde_json::json!({
            "smelly": false,
            "tier": "clean",
            "pattern": "none",
            "intent": "Return a configured value.",
            "reason": "The method is coherent.",
            "necessity_check": "The implementation is direct.",
            "contract_status": "required",
            "contract_impact": "The method contract requires the direct operation.",
            "dependency_impact": "Callers depend on the returned configured value.",
            "simplification": "none",
            "change_scope": "none",
            "behavior_status": "preserved",
            "missing_evidence": [],
            "evidence": []
        });

        assert!(validate_schema(&value, ResponseSchema::SemanticMethodReview).is_ok());
    }

    #[test]
    fn semantic_batch_requires_typed_reviews() {
        let review = serde_json::json!({
            "method_key": "m0",
            "tier": "clean",
            "pattern": "none",
            "intent": "Return a configured value.",
            "reason": "The method is coherent.",
            "necessity_check": "The implementation is direct.",
            "contract_status": "required",
            "contract_impact": "The method contract requires the operation.",
            "dependency_impact": "Callers consume the value.",
            "simplification": "none",
            "change_scope": "none",
            "behavior_status": "preserved",
            "missing_evidence": [],
            "evidence": []
        });
        let value = serde_json::json!({"reviews": [review]});

        assert!(validate_schema(&value, ResponseSchema::SemanticMethodBatchReview).is_ok());
    }

    #[test]
    fn intent_batch_rejects_non_array_reviews() {
        let value = serde_json::json!({"reviews": {}});
        let error = validate_schema(&value, ResponseSchema::MethodIntentBatchReview).unwrap_err();
        assert!(error.contains("wrong field types: reviews"));
    }

    #[test]
    fn semantic_batch_defers_method_fields_to_the_semantic_validator() {
        let value = serde_json::json!({
            "reviews": [{
                "method_key": "m0",
                "evidence": [{"start_line": 1, "end_line": 1}]
            }]
        });

        assert!(validate_schema(&value, ResponseSchema::SemanticMethodBatchReview).is_ok());
    }

    #[test]
    fn semantic_schema_rejects_untyped_pattern_values() {
        let value = serde_json::json!({
            "tier": "slop",
            "pattern": "vague_vibes",
            "intent": "Return a configured value.",
            "reason": "The implementation adds unsupported ceremony.",
            "necessity_check": "The ceremony has no contract purpose.",
            "contract_status": "unnecessary",
            "contract_impact": "The contract remains unchanged.",
            "dependency_impact": "No dependency uses the ceremony.",
            "simplification": "Remove the ceremony.",
            "change_scope": "local",
            "behavior_status": "preserved",
            "missing_evidence": [],
            "evidence": [{"start_line": 1, "end_line": 1, "quote": "noop();"}]
        });

        let error = validate_schema(&value, ResponseSchema::SemanticMethodReview).unwrap_err();
        assert!(error.contains("pattern (unknown value)"));
    }

    #[test]
    fn semantic_schema_description_uses_the_canonical_ontology() {
        let description = schema_description(ResponseSchema::SemanticMethodReview);
        for pattern in crate::product_contract::SlopPattern::FINDING_PATTERNS {
            assert!(description.contains(pattern.as_str()));
        }
        assert!(!description.contains("intent_hidden"));
        assert!(!description.contains("dead_code"));
    }

    #[test]
    fn synthesis_schema_requires_cases_instead_of_reviews() {
        let valid = serde_json::json!({"cases": []});
        assert!(validate_schema(&valid, ResponseSchema::CaseSynthesis).is_ok());

        let invalid = serde_json::json!({"reviews": []});
        let error = validate_schema(&invalid, ResponseSchema::CaseSynthesis).unwrap_err();
        assert!(error.contains("missing fields: cases"));
    }

    #[test]
    fn proof_schema_requires_proofs_instead_of_cases() {
        let valid = serde_json::json!({"proofs": []});
        assert!(validate_schema(&valid, ResponseSchema::CaseProof).is_ok());

        let invalid = serde_json::json!({"cases": []});
        let error = validate_schema(&invalid, ResponseSchema::CaseProof).unwrap_err();
        assert!(error.contains("missing fields: proofs"));
    }
}
