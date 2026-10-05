"""Portable guards for the pinned temporal-prior CI replays, not admission."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess


MAX_CAPTURE_BYTES = 32 * 1024 * 1024
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
HASH_CHUNK_BYTES = 1024 * 1024
PREFIX = "benchmark::release::"
PROOFS = {
    "prior-coverage-inputs": (
        PREFIX + "history_v3_temporal_coverage::original_inputs::tests::",
        ("requires_explicit_original_bytes_without_packaged_or_ambient_fallback",), False,
    ),
    "production-review-limits": (
        "parser::review_limit_tests::",
        (
            "six_language_exact_limit_matches_unbounded_review",
            "python_match_nested_and_exports_do_not_use_legacy_visitor",
            "methodless_and_stub_sources_never_need_a_clean_fallback",
            "invalid_source_and_unsupported_paths_fail_with_a_limit",
            "zero_budget_rejects_first_unit_without_partial_success",
            "same_line_js_ts_review_occurrences_are_not_legacy_line_fingerprints",
        ), False,
    ),
    "source-exposure-review-census": (
        PREFIX + "source_exposure_review_census::tests::",
        (
            "sha1_complete_parser_census_has_no_compiler_or_historical_credit",
            "sha256_complete_parser_census_has_no_compiler_or_historical_credit",
            "conditional_and_nested_python_units_are_not_legacy_fingerprints",
            "same_line_identical_units_preserve_occurrence_identity",
            "ignored_sources_and_stub_contracts_remain_explicit",
            "raw_crlf_and_executable_source_bytes_remain_exact",
            "root_drift_blocks_fresh_saved_and_borrowed_record_access",
            "pinned_read_rejects_parent_redirection_even_for_matching_bytes",
            "boundaries::rehashed_saved_units_chain_counts_and_claims_never_issue_trust",
            "boundaries::strict_saved_storage_is_structural_and_create_new",
            "boundaries::source_and_retained_unit_byte_limits_fail_without_truncation",
            "boundaries::audit_digest_and_newline_are_inside_exact_bound",
        ), False,
    ),
    "source-exposure-export": (
        PREFIX + "source_exposure_source::export::",
        (
            "tests::sha1_complete_six_language_and_binary_tree_exports_replay",
            "tests::sha256_complete_six_language_and_binary_tree_exports_replay",
            "tests::rehashed_saved_chain_scope_and_coordinates_cannot_issue_roots",
            "tests::original_source_drift_cannot_refresh_verified_capability",
            "tests::changed_extra_missing_and_empty_directory_content_fail",
            "tests::snapshot_link_redirection_never_issues_intact_roots",
            "tests::non_source_symlinks_require_evidence_not_regular_file_fallback",
            "tests::non_source_gitlinks_require_evidence_not_empty_directory_fallback",
            "tests::strict_saved_storage_is_create_new_and_structural_only",
            "tests::executable_and_crlf_bytes_are_preserved_without_checkout_filters",
            "files::boundaries::portable_casefold_prefix_and_unsupported_entries_fail_before_writes",
            "files::boundaries::tree_and_export_byte_bounds_fail_instead_of_truncating",
            "files::boundaries::audit_digest_and_newline_limit_is_reserved",
            "files::boundaries::replacement_race_rejects_non_regular_files_without_blocking",
        ), False,
    ),
    "source-exposure-overlap": (
        PREFIX + "source_exposure_overlap::tests::",
        (
            "sha1_full_original_chain_matches_all_six_languages_and_three_revisions",
            "sha256_full_original_chain_matches_all_six_languages_and_three_revisions",
            "method_only_overlap_in_large_different_files_is_not_size_exempted",
            "duplicate_prior_occurrences_preserve_complete_pair_order_and_coordinates",
            "repeated_observation_events_remain_distinct_even_with_the_same_original_blob",
            "exact_cross_language_file_and_method_bytes_still_record_overlap",
            "no_matches_and_unavailable_prior_content_never_issue_clean_or_admission",
            "changed_original_prior_bytes_cannot_refresh_verified_inputs",
            "different_verified_observation_chain_and_legacy_protocol_fail",
            "rehashed_saved_matches_coordinates_lineage_and_claims_cannot_issue_trust",
            "boundaries::inventory_pair_overflow_and_digest_newline_bounds_are_exact",
            "boundaries::matching_expansion_fails_instead_of_truncating_or_deduplicating",
            "boundaries::strict_storage_is_create_new_and_structural_only",
        ), False,
    ),
    "source-exposure-source": (
        PREFIX + "source_exposure_source::tests::",
        (
            "sha1_original_objects_binary_patch_and_six_language_methods_replay",
            "sha256_original_objects_binary_patch_and_six_language_methods_replay",
            "rehashed_rank_identity_chain_and_recipe_substitutions_fail",
            "missing_changed_rehashed_or_mistyped_original_objects_fail",
            "incomplete_duplicate_and_unordered_graph_catalogs_fail",
            "complete_native_tree_coordinates_and_merge_parents_are_mandatory",
            "original_patch_is_required_and_rehashed_alternatives_fail",
            "source_symlinks_have_no_regular_file_or_parser_fallback",
            "empty_canonical_patch_replays_without_claiming_clean_or_admission",
            "rehashed_saved_outputs_are_not_original_replay_credentials",
            "structural_storage_is_strict_create_new_and_never_verification",
            "boundaries::confined_original_paths_hashes_and_explicit_runtime_are_required",
            "boundaries::exact_byte_count_tree_and_digest_newline_bounds_never_truncate",
            "boundaries::raw_object_and_catalog_bounds_are_checked_before_native_import",
            "boundaries::invalid_source_has_no_empty_census_fallback_and_methodless_is_not_clean",
            "boundaries::source_gitlinks_are_explicitly_unsupported_not_hidden_dependencies",
            "boundaries::inherited_git_environment_cannot_redirect_native_replay",
            "boundaries::native_environment_child_probe",
        ), False,
    ),
    "source-exposure-collection": (
        PREFIX + "source_exposure_collection::",
        (
            "tests::six_language_raw_page_replay_preserves_census_revisions_and_nonclaims",
            "tests::rehashed_audit_mutations_cannot_issue_capabilities_or_historical_claims",
            "tests::rehashed_identity_revision_and_order_changes_do_not_replace_raw_pages",
            "tests::mixed_binding_protocol_and_capture_chains_fail_closed",
            "tests::page_counts_cursors_duplicates_and_split_substitutions_fail",
            "tests::missing_changed_raw_response_and_duplicate_json_never_replay",
            "tests::structural_roundtrip_is_create_new_and_requires_original_replay",
            "tests::physical_page_bytes_are_bound_even_when_decoded_content_is_unchanged",
            "tests::carrier_page_count_limit_is_enforced_before_replay",
            "tests::audit_commit_reserves_digest_and_persisted_newline_exactly",
            "tests::pagination::split_and_paginated_v10_pages_replay_original_metadata",
            "tests::pagination::paginated_v10_cursor_and_duplicate_pr_chains_fail",
            "reader::tests::unsafe_missing_and_oversized_pages_have_no_reader_fallback",
            "reader::tests::count_and_aggregate_budgets_fail_before_reading_or_truncation",
        ), False,
    ),
    "prior-query-bytes": (
        PREFIX + "history_v3_prior_query_replay::tests::",
        (
            "replays_exact_original_blind_query_commitment",
            "replays_exact_original_small_query_commitment",
            "pins_canonical_lf_input_bytes_separately_from_original_bytes",
            "rejects_alternate_line_endings_without_a_fallback",
            "rejects_missing_changed_or_extended_query_bytes",
            "refuses_interchanged_query_kinds",
        ), False,
    ),
    "source-exposure-retained": (
        PREFIX + "source_exposure_retained_sources::tests::",
        (
            "six_language_original_bytes_replay_file_and_method_fingerprints",
            "all_exclusions_unknown_content_and_partial_transfers_remain_explicit",
            "catalog_omissions_duplicates_reordering_and_invented_coordinates_fail",
            "missing_changed_and_empty_original_bytes_never_replay",
            "catalog_contract_base_and_observation_commitments_cannot_be_substituted",
            "unsupported_invalid_utf8_and_syntax_have_no_empty_index_fallback",
            "no_methods_or_no_available_blobs_do_not_mean_no_exposure",
            "repeated_content_preserves_each_original_observation_occurrence",
            "rehashed_saved_index_mutations_never_issue_verified_capabilities",
            "method_count_bound_is_exact_and_never_truncates_original_methods",
            "all_six_language_extractors_enforce_limits_without_changing_unbounded_results",
            "nested_callable_budgets_fail_instead_of_issuing_partial_censuses",
            "versioned_python_ast_census_includes_nested_async_without_rewriting_legacy_seals",
            "storage::structural_roundtrip_is_create_new_and_requires_independent_original_replay",
            "storage::strict_json_rejects_duplicate_unknown_and_mixed_claim_fields",
            "storage::confined_paths_invalid_hashes_relative_roots_and_saved_paths_fail",
            "storage::replay_byte_budget_and_output_digest_newline_bounds_are_exact",
        ), False,
    ),
    "source-exposure-known-ids": (
        PREFIX + "source_exposure_known_ids::tests::",
        (
            "known_ids_preserve_all_obligations_and_no_id_unknowns_without_historical_claims",
            "known_ids_reject_mismatched_base_and_original_membership_coordinates",
            "known_ids_reject_zero_future_or_conflicting_numeric_node_and_creation_witnesses",
            "rehashed_known_id_ledger_omissions_substitutions_and_flags_never_issue_trust",
            "six_language_id_binding_preserves_frames_methods_unknowns_and_nonadmission",
            "different_current_name_cannot_hide_a_known_id_creation_contradiction",
            "candidate_binding_rejects_mismatched_capabilities_and_legacy_protocol",
            "rehashed_candidate_audit_fields_cannot_issue_admission_or_publication",
            "strict_structural_storage_is_create_new_and_never_a_credential",
            "known_id_commit_bound_reserves_hash_and_final_newline",
        ), False,
    ),
    "source-exposure-candidates": (
        PREFIX + "source_exposure_candidate_frames::tests::",
        (
            "six_language_replay_retains_identity_coordinates_and_nonclaims",
            "frozen_and_recorded_exclusions_are_additive_without_double_counting",
            "unknown_partial_transfer_stays_excluded_with_all_method_exclusions",
            "raw_suffix_names_are_not_bare_name_exclusion_aliases",
            "mismatched_verified_ledgers_and_legacy_recipes_cannot_bind",
            "rehashed_audit_field_mutations_are_not_original_replay",
            "missing_changed_original_census_evidence_has_no_fallback",
            "strict_creation_requires_the_unchanged_cutoff_and_window",
            "empty_candidate_sets_preserve_six_frames_exclusions_and_unknown_population",
            "excluding_earlier_rows_never_renumbers_surviving_source_coordinates",
            "storage::bounded_commit_reserves_the_digest_and_persisted_newline_exactly",
            "storage::create_new_roundtrip_is_structural_until_original_replay",
            "storage::duplicate_unknown_mixed_and_legacy_claim_encodings_are_refused",
            "storage::saved_io_rejects_missing_directory_oversized_and_relative_inputs",
            "storage::stored_rehashed_admission_and_publication_flags_never_issue_trust",
        ), False,
    ),
    "census-frame-identity": (
        PREFIX + "public_id_census_frame::tests::",
        (
            "preserves_api_suffix_names_as_distinct_repository_identities",
            "rejects_clone_url_aliases_and_noncanonical_api_names",
            "rejects_ambiguous_reordered_or_extra_metadata",
            "rejects_repeated_names_and_nonascending_repository_ids",
            "rejects_changed_headers_and_row_shapes_without_normalization",
            "generic_legacy_clone_url_parsing_remains_separate_and_unchanged",
            "binding::v1_raw_replay_binding_does_not_confuse_api_suffix_with_bare_name_exclusion",
            "binding::v2_raw_replay_binding_preserves_suffix_names_and_unchanged_null_ledger",
            "binding::v10_base_binding_preserves_census_names_without_historical_or_admission_claims",
        ), False,
    ),
    "census-population-scope": (
        PREFIX + "public_id_census_v2::replay::tests::population_scope::",
        (
            "rehashed_probe_only_resolved_ids_are_not_claimed_as_crawl_members",
            "nullable_probe_only_ids_remain_unknown_and_audited_outside_population",
            "live_population_observation_has_no_recollection_or_historical_snapshot_claim",
        ), False,
    ),
    "source-exposure-output": (
        PREFIX + "source_exposure_output::tests::",
        (
            "exact_bound_includes_newline_and_failure_creates_nothing",
            "serialization_failure_creates_nothing",
            "parent_retarget_attempt_cannot_redirect_creation",
            "failure_does_not_delete_replacement_or_owned_partial_output",
            "successful_write_requires_original_parent_and_output_binding",
            "portable_paths_reject_ambiguous_aliases_and_streams",
            "replacement_stream_or_directory_is_rejected_without_blocking",
            "parent_retarget_after_creation_cannot_redirect_output",
            "existing_and_dangling_output_symlinks_are_never_followed_or_removed",
        ), False,
    ),
    "source-exposure-observations": (
        PREFIX + "source_exposure_observations::tests::",
        (
            "derives_exact_evidence_union_without_losing_frozen_exclusions_or_unknowns",
            "rehashed_ledger_omissions_and_policy_changes_are_not_original_evidence_replay",
            "rejects_missing_changed_or_empty_catalog_record_receipt_and_source_bytes",
            "rejects_duplicate_catalog_paths_ids_and_method_or_receipt_entries",
            "each_stage_requires_its_own_receipt_and_explicit_source_state",
            "rejects_inconsistent_source_knowledge_and_future_or_invalid_observation_times",
            "extensions_only_append_and_preserve_all_previous_exclusions_and_content",
            "extension_rejects_removal_reordering_mutation_and_stale_closure",
            "verified_observations_bind_only_the_explicit_v10_policy_and_exact_base",
            "storage_is_create_new_and_structural_read_does_not_issue_trust",
            "strict_json_denies_missing_unknowns_duplicate_keys_and_historical_claims",
            "confined_io_rejects_unsafe_paths_and_small_limit_overflow",
            "ledger_commit_reserves_hash_and_persisted_newline_at_exact_boundary",
            "extension_rejects_byte_only_record_reserialization_even_with_new_hashes",
            "replay_budget_is_shared_across_successive_artifacts",
            "record_count_limits_are_exact_and_never_truncate_exclusions",
        ), False,
    ),
    "source-exposure-binding": (
        PREFIX + "source_exposure_binding::tests::",
        (
            "explicit_v10_preserves_the_sealed_v9_recipe_and_distinct_claim",
            "rehashing_v10_cannot_retune_its_inherited_recipe",
            "requires_explicit_policy_and_no_historical_or_unknown_clean_claims",
            "source_exposure_policy_denies_mixed_claims_and_unknown_fields",
            "legacy_versions_roundtrip_without_exposure_fields_and_reject_exposure_authority",
            "binds_census_and_null_ledger_without_issuing_admission_or_historical_proof",
            "retains_overlapping_failed_clone_declarations_as_exclusions",
            "rehashed_base_audit_mutations_are_not_replay",
            "rejects_asserted_base_commitment_and_wrong_inherited_prior",
            "rejects_missing_or_changed_census_evidence_without_a_fallback",
            "v10_cannot_bypass_the_legacy_stop_publication_guard",
        ), False,
    ),
    "source-exposure": (
        PREFIX + "source_exposure::tests::",
        ("verifies_real_frozen_source_exposure_ledger",), True,
    ),
    "prior-union": (
        PREFIX + "history_v3_prior_artifacts::tests::",
        ("verifies_the_real_frozen_prior_repository_union",), True,
    ),
    "prior-v2": (
        PREFIX + "history_v3_prior_artifacts::tests::",
        ("verifies_real_frozen_v2_temporal_proof",), True,
    ),
    "prior-coverage": (
        PREFIX + "history_v3_temporal_coverage::tests::",
        ("verifies_real_source_replayed_temporal_coverage",), True,
    ),
    "scorecard": (
        PREFIX + "history_v3_scorecard_publication::tests::",
        ("verifies_real_scorecard_publication_witness",), True,
    ),
    "blind": (
        PREFIX + "history_v3_blind_temporal::tests::",
        ("verifies_real_blind_prior_temporal_proof",), True,
    ),
    "small": (
        PREFIX + "history_v3_small_prior_temporal::tests::",
        (
            "proves_policy_bound_research_and_synthetic_repositories",
            "rejects_changed_frozen_policy_and_capture",
            "rejects_changed_frozen_partition_membership_and_gold_hash",
            "rejects_changed_identity_revision_tree_and_cutoff",
        ), False,
    ),
}


def read_capture(path):
    with Path(path).open("rb") as stream:
        data = stream.read(MAX_CAPTURE_BYTES + 1)
    if len(data) > MAX_CAPTURE_BYTES:
        raise ValueError("temporal capture exceeds byte bound")
    return data


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate temporal capture JSON key: {key}")
        result[key] = value
    return result


def finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite temporal capture number")
    return number


def invalid_constant(value):
    raise ValueError(f"invalid temporal capture constant: {value}")


def decode(data):
    return json.loads(
        data.decode("utf-8"), object_pairs_hook=object_pairs,
        parse_float=finite_float, parse_constant=invalid_constant,
    )


def compare_capture(live_path, pinned_path, data_only=False):
    live = decode(read_capture(live_path))
    pinned = decode(read_capture(pinned_path))
    if not isinstance(live, dict) or "errors" in live:
        raise ValueError("temporal GraphQL capture is not an error-free object")
    if data_only:
        live = live.get("data")
    if not isinstance(live, dict) or not isinstance(pinned, dict):
        raise ValueError("temporal capture projection is not an object")
    # Canonical bytes distinguish bools, integers and floats unlike dict equality.
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if canonical(live) != canonical(pinned):
        raise ValueError("temporal live capture differs from pinned evidence")


def verify_sha256(path, expected):
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("invalid temporal capture SHA-256")
    hasher = hashlib.sha256()
    total = 0
    with Path(path).open("rb") as stream:
        while chunk := stream.read(min(HASH_CHUNK_BYTES, MAX_ARTIFACT_BYTES - total + 1)):
            total += len(chunk)
            if total > MAX_ARTIFACT_BYTES:
                raise ValueError("temporal artifact exceeds byte bound")
            hasher.update(chunk)
    if hasher.hexdigest() != expected:
        raise ValueError("temporal capture SHA-256 changed")


def run_proof(proof, cargo="cargo"):
    scope, names, ignored = PROOFS[proof]
    expected = {scope + name for name in names}
    selection = [scope + names[0], "--exact"] if len(names) == 1 else [scope]
    command = [cargo, "test", "--lib", "--locked"]
    if proof in {"prior-v2", "prior-coverage", "prior-coverage-inputs", "source-exposure-known-ids", "source-exposure-collection", "source-exposure-source", "source-exposure-overlap", "source-exposure-export", "source-exposure-review-census"}:
        command += ["--features", "sniffbench-frame"]
    command += [selection[0], "--"]
    harness = selection[1:] + (["--ignored"] if ignored else [])
    environment = os.environ.copy()
    if proof in {"source-exposure-source", "source-exposure-overlap", "source-exposure-export", "source-exposure-review-census"}:
        git = shutil.which("git")
        if git is None:
            raise ValueError("native source proof requires installed trusted Git")
        environment["SNIFF_SOURCE_TEST_GIT_PATH"] = str(Path(git).resolve(strict=True))
    process_environment = {"env": environment} if proof in {"source-exposure-source", "source-exposure-overlap", "source-exposure-export", "source-exposure-review-census"} else {}
    inventory = subprocess.run(
        command + harness + ["--list"], check=True, capture_output=True, text=True, **process_environment,
    )
    discovered = [line.removesuffix(": test") for line in inventory.stdout.splitlines()
                  if line.endswith(": test")]
    if len(discovered) != len(expected) or set(discovered) != expected:
        raise ValueError(f"temporal {proof} proof inventory changed: {discovered!r}")
    if not ignored:
        ignored_inventory = subprocess.run(
            command + harness + ["--ignored", "--list"],
            check=True, capture_output=True, text=True, **process_environment,
        )
        if any(line.endswith(": test") for line in ignored_inventory.stdout.splitlines()):
            raise ValueError(f"temporal {proof} ordinary proof became ignored")
    subprocess.run(
        command + harness + ["--test-threads=1", "--nocapture"], check=True, **process_environment,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    compare = commands.add_parser("compare")
    compare.add_argument("live")
    compare.add_argument("pinned")
    compare.add_argument("--data-only", action="store_true")
    sha = commands.add_parser("sha256")
    sha.add_argument("path")
    sha.add_argument("expected")
    test = commands.add_parser("test")
    test.add_argument("proof", choices=PROOFS)
    test.add_argument("--cargo", default="cargo")
    args = parser.parse_args()
    if args.command == "compare":
        compare_capture(args.live, args.pinned, args.data_only)
    elif args.command == "sha256":
        verify_sha256(args.path, args.expected)
    else:
        run_proof(args.proof, args.cargo)


if __name__ == "__main__":
    main()
