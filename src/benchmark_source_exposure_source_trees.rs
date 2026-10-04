use super::super::{
    SourceExposureGitObjectCatalog, SourceExposureGitTreeEntry, SourceExposureRevisionKind,
};
use super::{io, objects::require_oid, runtime::GitStore};
use std::collections::BTreeSet;

pub(super) fn entries(
    git: &GitStore,
    commit: &str,
) -> Result<Vec<SourceExposureGitTreeEntry>, String> {
    let bytes = git.run(
        &["ls-tree", "-r", "-z", "--full-tree", commit],
        &[],
        io::MAX_TREE,
    )?;
    parse_entries(&bytes)
}

pub(super) fn parse_entries(bytes: &[u8]) -> Result<Vec<SourceExposureGitTreeEntry>, String> {
    if !bytes.is_empty() && bytes.last() != Some(&0) {
        return Err("native tree listing lacks its final NUL".into());
    }
    let mut result = Vec::new();
    let mut paths = BTreeSet::new();
    let rows = if bytes.is_empty() {
        bytes
    } else {
        &bytes[..bytes.len() - 1]
    };
    for row in rows.split(|b| *b == 0).filter(|_| !bytes.is_empty()) {
        if result.len() >= io::MAX_TREE_ENTRIES {
            return Err("native tree exceeds its entry count bound".into());
        }
        let row = std::str::from_utf8(row).map_err(|_| "native tree path is not UTF8")?;
        let (metadata, path) = row
            .split_once('\t')
            .ok_or("native tree row lacks its path separator")?;
        super::super::source_exposure_output::require_portable_relative_path(path)?;
        if !paths.insert(path.to_string()) {
            return Err("native tree repeats a path".into());
        }
        let fields = metadata.split(' ').collect::<Vec<_>>();
        if fields.len() != 3 {
            return Err("native tree row has an invalid shape".into());
        }
        result.push(SourceExposureGitTreeEntry {
            mode: fields[0].into(),
            kind: fields[1].into(),
            oid: fields[2].into(),
            repository_path: path.into(),
        });
    }
    Ok(result)
}

pub(super) fn verify(
    git: &GitStore,
    catalog: &SourceExposureGitObjectCatalog,
) -> Result<(), String> {
    let expected = [
        (
            SourceExposureRevisionKind::Base,
            &catalog.identity.base_commit,
        ),
        (
            SourceExposureRevisionKind::Head,
            &catalog.identity.head_commit,
        ),
        (
            SourceExposureRevisionKind::Merge,
            &catalog.identity.merge_commit,
        ),
    ];
    if catalog.snapshots.len() != 3 {
        return Err("candidate source requires exactly three revision snapshots".into());
    }
    for (snapshot, (kind, commit)) in catalog.snapshots.iter().zip(expected) {
        require_oid(commit, catalog)?;
        require_oid(&snapshot.tree_oid, catalog)?;
        if snapshot.revision != kind
            || snapshot.commit_oid != *commit
            || snapshot.entries.len() > io::MAX_TREE_ENTRIES
        {
            return Err(
                "candidate source snapshot changed revision order, identity or entry bounds".into(),
            );
        }
        if git.run(&["cat-file", "-t", commit], &[], 65536)? != b"commit\n" {
            return Err("candidate source revision is not a native commit object".into());
        }
        let tree = git.run(
            &["rev-parse", "--verify", &format!("{commit}^{{tree}}")],
            &[],
            65536,
        )?;
        if tree != format!("{}\n", snapshot.tree_oid).as_bytes()
            || entries(git, commit)? != snapshot.entries
        {
            return Err("candidate source complete tree inventory does not replay".into());
        }
    }
    let parents = git.run(
        &[
            "rev-list",
            "--parents",
            "-n",
            "1",
            &catalog.identity.merge_commit,
        ],
        &[],
        65536,
    )?;
    let expected = format!(
        "{} {}\n",
        catalog.identity.merge_commit,
        catalog.merge_parents.join(" ")
    );
    if catalog.merge_parents.is_empty() || parents != expected.as_bytes() {
        return Err("candidate source merge parent record does not replay".into());
    }
    for parent in &catalog.merge_parents {
        require_oid(parent, catalog)?;
    }
    git.run(
        &[
            "merge-base",
            "--is-ancestor",
            &catalog.identity.base_commit,
            &catalog.identity.merge_commit,
        ],
        &[],
        65536,
    )?;
    Ok(())
}

pub(super) fn verify_patch(
    git: &GitStore,
    catalog: &SourceExposureGitObjectCatalog,
    patch: &[u8],
) -> Result<(), String> {
    if git.diff(
        &catalog.identity.base_commit,
        &catalog.identity.merge_commit,
    )? != patch
    {
        return Err(
            "candidate source original patch differs from the canonical native diff".into(),
        );
    }
    git.run(&["read-tree", &catalog.identity.base_commit], &[], 65536)?;
    git.run(
        &[
            "apply",
            "--cached",
            "--check",
            "--allow-empty",
            "--binary",
            "--whitespace=nowarn",
            "-",
        ],
        patch,
        65536,
    )?;
    git.run(
        &[
            "apply",
            "--cached",
            "--allow-empty",
            "--binary",
            "--whitespace=nowarn",
            "-",
        ],
        patch,
        65536,
    )?;
    let tree = git.run(&["write-tree"], &[], 65536)?;
    if tree != format!("{}\n", catalog.snapshots[2].tree_oid).as_bytes() {
        return Err("candidate source original patch does not reproduce the merge tree".into());
    }
    Ok(())
}
