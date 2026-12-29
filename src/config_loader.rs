use crate::config::ResolvedConfig;
use crate::env_value;
use std::fs;
use std::path::{Path, PathBuf};

fn find_config_path(cwd: &Path) -> Option<PathBuf> {
    let mut current_dir = cwd.to_path_buf();
    loop {
        let potential = current_dir.join("sniff.config.toml");
        if potential.is_file() {
            return Some(potential);
        }
        if !current_dir.pop() {
            break;
        }
    }
    None
}

pub fn resolve_config(cwd: &Path) -> Result<ResolvedConfig, String> {
    let mut config = ResolvedConfig::default();

    if let Some(config_path) = find_config_path(cwd) {
        let content = fs::read_to_string(&config_path)
            .map_err(|err| format!("failed to read config {}: {}", config_path.display(), err))?;
        config = toml::from_str::<ResolvedConfig>(&content)
            .map_err(|err| format!("failed to parse config {}: {}", config_path.display(), err))?;
    }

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
    use super::resolve_config;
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

        // Valid root-level config resolves its exact ignore list.
        fs::write(
            root.join("sniff.config.toml"),
            "ignore = [\"custom_dir\"]\nmodel = \"test-model\"\n\n[llm]\nendpoint = \"http://localhost:11434/v1\"\n",
        )
        .unwrap();
        let ok = resolve_config(&root).expect("valid config should parse");
        assert_eq!(ok.ignore, vec!["custom_dir"]);
        assert_eq!(ok.model, "test-model");
        assert_eq!(ok.llm.endpoint, "http://localhost:11434/v1");

        // The repository's own sniff.config.toml must parse cleanly with its 9 entries (not default 15).
        let repo_cfg = resolve_config(std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .expect("repo sniff.config.toml must parse");
        assert_eq!(repo_cfg.ignore.len(), 9);

        let _ = fs::remove_dir_all(&root);
    }
}
