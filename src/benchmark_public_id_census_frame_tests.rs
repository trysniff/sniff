use super::*;

#[path = "benchmark_public_id_census_name_binding_tests.rs"]
mod binding;

fn frame(rows: &str) -> Vec<u8> {
    format!("repo,metadata\n{rows}").into_bytes()
}

#[test]
fn preserves_api_suffix_names_as_distinct_repository_identities() {
    let bytes = frame(
        "github.com/owner/repo,github_repository_id=3;created_at=2026-08-08T00:00:00Z\ngithub.com/owner/repo.git,github_repository_id=4;created_at=2026-08-08T00:00:01Z\n",
    );
    let rows = parse_public_id_census_frame(&bytes).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].name_with_owner, "owner/repo");
    assert_eq!(rows[1].name_with_owner, "owner/repo.git");
    assert_eq!(rows[1].repository_id, 4);
    assert_eq!(rows[1].created_at, "2026-08-08T00:00:01Z");
}

#[test]
fn rejects_clone_url_aliases_and_noncanonical_api_names() {
    for name in [
        "owner/repo",
        "https://github.com/owner/repo",
        "http://github.com/owner/repo.git",
        "github.com/Owner/repo",
        "github.com/owner/repo.GIT",
        "github.com/owner/repo/",
        "github.com/owner/repo ",
        "github.com/owner/repo/extra",
    ] {
        assert!(
            parse_public_id_census_frame(&frame(&format!(
                "{name},github_repository_id=3;created_at=2026-08-08T00:00:00Z\n"
            )))
            .is_err(),
            "{name}"
        );
    }
}

#[test]
fn rejects_ambiguous_reordered_or_extra_metadata() {
    for metadata in [
        "created_at=2026-08-08T00:00:00Z;github_repository_id=3",
        "github_repository_id=3;github_repository_id=4;created_at=2026-08-08T00:00:00Z",
        "github_repository_id=3;created_at=2026-08-08T00:00:00Z;created_at=2026-08-09T00:00:00Z",
        "github_repository_id=3;created_at=2026-08-08T00:00:00Z;extra=true",
        "github_repository_id=03;created_at=2026-08-08T00:00:00Z",
        "github_repository_id=+3;created_at=2026-08-08T00:00:00Z",
        "github_repository_id=0;created_at=2026-08-08T00:00:00Z",
        "github_repository_id=3;created_at=unknown",
        "github_repository_id=3;created_at=2026-02-30T00:00:00Z",
        "github_repository_id=3;created_at=2026-08-08T00:00:00+00:00",
    ] {
        assert!(
            parse_public_id_census_frame(&frame(&format!("github.com/owner/repo,{metadata}\n")))
                .is_err(),
            "{metadata}"
        );
    }
}

#[test]
fn rejects_repeated_names_and_nonascending_repository_ids() {
    for (name, id) in [("owner/repo", 4), ("other/repo", 3), ("other/repo", 2)] {
        let bytes = frame(&format!(
            "github.com/owner/repo,github_repository_id=3;created_at=2026-08-08T00:00:00Z\ngithub.com/{name},github_repository_id={id};created_at=2026-08-08T00:00:01Z\n"
        ));
        assert!(parse_public_id_census_frame(&bytes).is_err());
    }
}

#[test]
fn rejects_changed_headers_and_row_shapes_without_normalization() {
    for bytes in [b"repository,metadata\n".as_slice(), b"repo,metadata,extra\n",
        b"repo,metadata\ngithub.com/owner/repo\n", b"repo,metadata\ngithub.com/owner/repo,github_repository_id=3;created_at=2026-08-08T00:00:00Z,extra\n"] {
        assert!(parse_public_id_census_frame(bytes).is_err());
    }
    assert!(
        parse_public_id_census_frame(b"repo,metadata\n")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn generic_legacy_clone_url_parsing_remains_separate_and_unchanged() {
    let bytes = frame(
        "https://github.com/Owner/Repo.git,github_repository_id=3;created_at=2026-08-08T00:00:00Z\n",
    );
    let legacy =
        super::super::history_v3_source_binding::parse_historical_v3_source_frame(&bytes).unwrap();
    assert_eq!(legacy[0].name_with_owner, "owner/repo");
    assert!(parse_public_id_census_frame(&bytes).is_err());
}
