use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LLMConfig {
    #[serde(default)]
    pub endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedConfig {
    #[serde(default = "default_ignore")]
    pub ignore: Vec<String>,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default)]
    pub llm: LLMConfig,
}

impl Default for ResolvedConfig {
    fn default() -> Self {
        ResolvedConfig {
            ignore: default_ignore(),
            model: default_model(),
            llm: LLMConfig::default(),
        }
    }
}

fn default_ignore() -> Vec<String> {
    vec![
        "node_modules".into(),
        ".next".into(),
        ".turbo".into(),
        ".cache".into(),
        "dist".into(),
        "build".into(),
        "out".into(),
        "output".into(),
        "screenshots".into(),
        ".git".into(),
        "coverage".into(),
        "__pycache__".into(),
        ".venv".into(),
        "vendor".into(),
        "target".into(),
    ]
}

fn default_model() -> String {
    String::new()
}
