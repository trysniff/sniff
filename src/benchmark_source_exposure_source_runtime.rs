use super::super::SourceExposureGitObjectFormat;
use super::io;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub(super) struct GitStore {
    executable: PathBuf,
    workspace: tempfile::TempDir,
}

impl GitStore {
    pub(super) fn new(
        executable: &Path,
        scratch: &Path,
        format: SourceExposureGitObjectFormat,
    ) -> Result<Self, String> {
        io::require_root(scratch, "candidate source scratch root")?;
        if !executable.is_absolute() {
            return Err(
                "candidate source requires an explicit absolute trusted Git executable".into(),
            );
        }
        let metadata = fs::symlink_metadata(executable).map_err(|e| e.to_string())?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err("trusted Git must be a plain executable file".into());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err("trusted Git executable cannot be a reparse point".into());
            }
        }
        let workspace = tempfile::Builder::new()
            .prefix("sniff-source-replay-")
            .tempdir_in(scratch)
            .map_err(|e| e.to_string())?;
        for directory in ["home", "template", "hooks", "raw", "temp"] {
            fs::create_dir(workspace.path().join(directory)).map_err(|e| e.to_string())?;
        }
        fs::write(workspace.path().join("empty-config"), []).map_err(|e| e.to_string())?;
        let store = Self {
            executable: executable.into(),
            workspace,
        };
        let mut command = store.command();
        command
            .arg("init")
            .arg("--bare")
            .arg(format!("--object-format={}", format.git_name()))
            .arg(format!(
                "--template={}",
                store.path().join("template").display()
            ))
            .arg(store.path().join("objects.git"));
        store.execute(&mut command, &[], 65536)?;
        Ok(store)
    }

    pub(super) fn path(&self) -> &Path {
        self.workspace.path()
    }

    pub(super) fn command(&self) -> Command {
        let mut command = Command::new(&self.executable);
        command.env_clear().current_dir(self.path());
        #[cfg(windows)]
        for name in ["SystemRoot", "WINDIR", "SystemDrive"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
            .env(
                "PATH",
                self.executable
                    .parent()
                    .expect("absolute executable has parent"),
            )
            .env("HOME", self.path().join("home"))
            .env("XDG_CONFIG_HOME", self.path().join("home"))
            .env("USERPROFILE", self.path().join("home"))
            .env("TEMP", self.path().join("temp"))
            .env("TMP", self.path().join("temp"))
            .env("TMPDIR", self.path().join("temp"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_SYSTEM", self.path().join("empty-config"))
            .env("GIT_CONFIG_GLOBAL", self.path().join("empty-config"))
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GCM_INTERACTIVE", "Never")
            .env("GIT_PROTOCOL_FROM_USER", "0")
            .env("GIT_INDEX_FILE", self.path().join("index"))
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TZ", "UTC")
            .arg("--no-replace-objects")
            .arg("--literal-pathspecs")
            .arg("-c")
            .arg("protocol.allow=never")
            .arg("-c")
            .arg("core.autocrlf=false")
            .arg("-c")
            .arg("core.quotePath=true")
            .arg("-c")
            .arg(format!(
                "core.hooksPath={}",
                self.path().join("hooks").display()
            ))
            .arg("-c")
            .arg(format!(
                "core.attributesFile={}",
                self.path().join("empty-config").display()
            ));
        command
    }

    pub(super) fn repository_command(&self) -> Command {
        let mut command = self.command();
        command
            .arg("--git-dir")
            .arg(self.path().join("objects.git"));
        command
    }

    pub(super) fn run(&self, args: &[&str], input: &[u8], limit: usize) -> Result<Vec<u8>, String> {
        let mut command = self.repository_command();
        command.args(args);
        self.execute(&mut command, input, limit)
    }

    pub(super) fn execute(
        &self,
        command: &mut Command,
        input: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>, String> {
        let output = crate::bounded_process::run_with_input_and_output_limit(
            command,
            input,
            Duration::from_secs(600),
            limit,
        )
        .map_err(|e| format!("native Git replay could not execute: {e}"))?;
        if output.timed_out
            || output.stdout_truncated
            || output.stderr_truncated
            || !output.status.success()
        {
            return Err(format!(
                "native Git replay failed or exceeded its bound: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(output.stdout)
    }

    pub(super) fn diff(&self, base: &str, merge: &str) -> Result<Vec<u8>, String> {
        self.run(
            &[
                "diff",
                "--binary",
                "--full-index",
                "--no-renames",
                "--diff-algorithm=myers",
                "--no-indent-heuristic",
                "--unified=3",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
                "--no-relative",
                "--submodule=short",
                "--ignore-submodules=none",
                base,
                merge,
                "--",
            ],
            &[],
            io::MAX_PATCH as usize,
        )
    }
}
