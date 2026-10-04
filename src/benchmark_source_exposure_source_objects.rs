use super::super::{
    SourceExposureGitObjectCatalog, SourceExposureGitObjectKind, SourceExposureGitObjectReceipt,
};
use super::{io, runtime::GitStore};
use std::fs;
use std::path::Path;

pub(super) fn require_oid(
    oid: &str,
    catalog: &SourceExposureGitObjectCatalog,
) -> Result<(), String> {
    if oid.len() != catalog.object_format.oid_length()
        || !oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || oid.bytes().all(|b| b == b'0')
    {
        return Err(
            "candidate source requires a canonical nonzero Git OID of the selected format".into(),
        );
    }
    Ok(())
}

pub(super) fn import(
    git: &GitStore,
    root: &Path,
    catalog: &SourceExposureGitObjectCatalog,
) -> Result<Vec<SourceExposureGitObjectReceipt>, String> {
    if catalog.objects.is_empty() || catalog.objects.len() > io::MAX_OBJECT_COUNT {
        return Err("candidate source object catalog exceeds its count bound or is empty".into());
    }
    let mut remaining = io::MAX_OBJECT_TOTAL;
    let mut receipts = Vec::new();
    for (index, object) in catalog.objects.iter().enumerate() {
        require_oid(&object.oid, catalog)?;
        if index > 0 && catalog.objects[index - 1].oid >= object.oid {
            return Err(
                "candidate source object catalog must be strictly OID-sorted without duplicates"
                    .into(),
            );
        }
        let bytes =
            io::read_committed(root, &object.artifact, io::MAX_OBJECT.min(remaining.max(1)))?;
        io::consume(&mut remaining, bytes.len())?;
        fs::write(git.path().join(format!("raw/{index:06}")), &bytes).map_err(|e| e.to_string())?;
        receipts.push(SourceExposureGitObjectReceipt {
            object: object.clone(),
            original_byte_count: bytes.len(),
        });
    }
    for kind in [
        SourceExposureGitObjectKind::Blob,
        SourceExposureGitObjectKind::Tree,
        SourceExposureGitObjectKind::Commit,
    ] {
        let selected = catalog
            .objects
            .iter()
            .enumerate()
            .filter(|(_, object)| object.kind == kind)
            .collect::<Vec<_>>();
        if selected.is_empty() {
            continue;
        }
        let paths = selected
            .iter()
            .map(|(index, _)| format!("raw/{index:06}\n"))
            .collect::<String>();
        let bytes = git.run(
            &[
                "hash-object",
                "-w",
                "-t",
                kind.git_name(),
                "--stdin-paths",
                "--no-filters",
            ],
            paths.as_bytes(),
            io::MAX_TREE,
        )?;
        let result =
            std::str::from_utf8(&bytes).map_err(|_| "native Git returned non-UTF8 OIDs")?;
        let expected = selected
            .iter()
            .map(|(_, object)| format!("{}\n", object.oid))
            .collect::<String>();
        if result != expected {
            return Err("original Git payload does not reproduce its claimed OID/type".into());
        }
    }
    git.run(
        &[
            "fsck",
            "--strict",
            "--no-reflogs",
            "--no-dangling",
            &catalog.identity.base_commit,
            &catalog.identity.head_commit,
            &catalog.identity.merge_commit,
        ],
        &[],
        io::MAX_TREE,
    )?;
    Ok(receipts)
}
