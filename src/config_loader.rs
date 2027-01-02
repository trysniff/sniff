use crate::config::ResolvedConfig;
use crate::env_value;
use std::fs;
use std::path::{Path, PathBuf};

fn is_confined_to_root(path: &Path, boundary_root: &Path) -> Result<bool, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };
    let canonical_root = fs::canonicalize(boundary_root)
        .map_err(|err| format!("failed to resolve root {}: {err}", boundary_root.display()))?;
    let canonical_path = match fs::canonicalize(path) {
        Ok(p) => p,
        Err(_) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing to read dangling symlink config `{}`",
                path.display()
            ));
        }
        Err(_) => return Ok(false),
    };
    if !canonical_path.starts_with(&canonical_root) {
        return Err(format!(
            "refusing to read config `{}`: symlink target escapes repository root",
            path.display()
        ));
    }
    Ok(canonical_path.is_file())
}

fn find_config_path(cwd: &Path) -> Result<Option<PathBuf>, String> {
    // Determine whether `cwd` sits inside a git repository so upward traversal
    // never escapes past the repo root to `$HOME` or `/`.
    let mut probe = cwd.to_path_buf();
    let mut git_root: Option<PathBuf> = None;
    loop {
        if probe.join(".git").exists() {
            git_root = Some(probe);
            break;
        }
        if !probe.pop() {
            break;
        }
    }

    if let Some(root) = git_root {
        let mut current_dir = cwd.to_path_buf();
        loop {
            let potential = current_dir.join("sniff.config.toml");
            if is_confined_to_root(&potential, &root)? {
                return Ok(Some(potential));
            }
            if current_dir == root || !current_dir.pop() {
                break;
            }
        }
        Ok(None)
    } else {
        let potential = cwd.join("sniff.config.toml");
        if is_confined_to_root(&potential, cwd)? {
            Ok(Some(potential))
        } else {
            Ok(None)
        }
    }
}

pub fn resolve_config_file_only(cwd: &Path) -> Result<ResolvedConfig, String> {
    let mut config = ResolvedConfig::default();

    if let Some(config_path) = find_config_path(cwd)? {
        let content = fs::read_to_string(&config_path)
            .map_err(|err| format!("failed to read config {}: {}", config_path.display(), err))?;
        // Report only the parser message (not raw file snippets) so malformed or redirected
        // files never echo file contents into CLI or CI error logs.
        config = toml::from_str::<ResolvedConfig>(&content).map_err(|err| {
            format!(
                "failed to parse config {}: {}",
                config_path.display(),
                err.message()
            )
        })?;
    }

    Ok(config)
}

pub fn resolve_config(cwd: &Path) -> Result<ResolvedConfig, String> {
    let mut config = resolve_config_file_only(cwd)?;

    if let Some(model) = env_value::read("SNIFF_MODEL") {
        config.model = model;
    }

    if let Some(endpoint) = env_value::read("SNIFF_ENDPOINT") {
        config.llm.endpoint = endpoint;
    }

    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::{find_config_path, resolve_config, resolve_config_file_only};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn invalid_config_fails_instead_of_using_defaults() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("sniff-invalid-config-{unique}"));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("sniff.config.toml"), "[thresholds\ninvalid").unwrap();

        let err = resolve_config(&root).expect_err("invalid config should fail explicitly");
        assert!(err.contains("failed to parse config"), "{err}");

        // Mis-nested or unknown fields (e.g. legacy `[thresholds]` table) must fail instead of
        // being silently dropped.
        fs::write(
            root.join("sniff.config.toml"),
            "[thresholds]\nignore = [\"dist\"]\n",
        )
        .unwrap();
        let unknown_err =
            resolve_config(&root).expect_err("unknown/mis-nested config fields must fail");
        assert!(
            unknown_err.contains("failed to parse config"),
            "{unknown_err}"
        );

        // Valid root-level config resolves its exact ignore list (use file-only parser so
        // developer shell SNIFF_MODEL / SNIFF_ENDPOINT env vars do not affect assertions).
        fs::write(
            root.join("sniff.config.toml"),
            "ignore = [\"custom_dir\"]\nmodel = \"test-model\"\n\n[llm]\nendpoint = \"http://localhost:11434/v1\"\n",
        )
        .unwrap();
        let ok = resolve_config_file_only(&root).expect("valid config should parse");
        assert_eq!(ok.ignore, vec!["custom_dir"]);
        assert_eq!(ok.model, "test-model");
        assert_eq!(ok.llm.endpoint, "http://localhost:11434/v1");

        // Upward search must not escape past `.git` to a parent directory's sniff.config.toml.
        let nested_repo = root.join("child-repo");
        let nested_sub = nested_repo.join("src");
        fs::create_dir_all(nested_repo.join(".git")).unwrap();
        fs::create_dir_all(&nested_sub).unwrap();
        assert_eq!(
            find_config_path(&nested_sub).unwrap(),
            None,
            "config discovery must stop at .git and not inherit parent sniff.config.toml"
        );

        // Non-git subdirectories must not walk up to parent sniff.config.toml either.
        let non_git_sub = root.join("plain-sub");
        fs::create_dir_all(&non_git_sub).unwrap();
        assert_eq!(
            find_config_path(&non_git_sub).unwrap(),
            None,
            "non-git subdir must not walk up to parent sniff.config.toml"
        );

        // The repository's own sniff.config.toml must parse cleanly with its 9 entries (not default 15).
        let repo_cfg = resolve_config(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .expect("repo sniff.config.toml must parse");
        assert_eq!(repo_cfg.ignore.len(), 9);

        let _ = fs::remove_dir_all(&root);
    }
}
