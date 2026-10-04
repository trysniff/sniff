use super::history_v3_source_binding::HistoricalV3SourceRepositoryIdentity;
use super::history_v3_time::parse_utc_second;
use super::public_id_census::replay::canonical_name;
use std::collections::HashSet;

/// Census rows contain canonical API names, not clone URLs to normalize.
pub(super) fn parse_public_id_census_frame(
    bytes: &[u8],
) -> Result<Vec<HistoricalV3SourceRepositoryIdentity>, String> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(bytes);
    if reader
        .headers()
        .map_err(|error| error.to_string())?
        .iter()
        .ne(["repo", "metadata"])
    {
        return Err("public-ID census frame header changed".to_string());
    }
    let mut repositories = Vec::new();
    let mut names = HashSet::new();
    let mut previous_id = None;
    for record in reader.records() {
        let record = record.map_err(|error| format!("invalid public-ID census row: {error}"))?;
        if record.len() != 2 {
            return Err("public-ID census frame row shape changed".to_string());
        }
        let name = record[0]
            .strip_prefix("github.com/")
            .ok_or("public-ID census row lacks its exact repository prefix")?;
        if canonical_name(name)? != name || !names.insert(name.to_string()) {
            return Err("public-ID census row has a noncanonical or repeated name".to_string());
        }
        let metadata = record[1]
            .strip_prefix("github_repository_id=")
            .ok_or("public-ID census row omits its exact metadata prefix")?;
        let (id, created_at) = metadata
            .split_once(";created_at=")
            .ok_or("public-ID census row omits its exact creation metadata")?;
        let repository_id = id
            .parse::<u64>()
            .map_err(|_| "public-ID census row has an invalid ID")?;
        if repository_id == 0
            || repository_id.to_string() != id
            || previous_id.is_some_and(|previous| previous >= repository_id)
        {
            return Err(
                "public-ID census row IDs are noncanonical, repeated or reordered".to_string(),
            );
        }
        parse_utc_second(created_at)?;
        previous_id = Some(repository_id);
        repositories.push(HistoricalV3SourceRepositoryIdentity {
            name_with_owner: name.to_string(),
            repository_id,
            created_at: created_at.to_string(),
        });
    }
    Ok(repositories)
}

#[cfg(test)]
#[path = "benchmark_public_id_census_frame_tests.rs"]
mod tests;
