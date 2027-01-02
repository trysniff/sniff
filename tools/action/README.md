# Sniff GitHub Action

Run `sniff --since` in GitHub Actions to report only newly introduced findings and grown duplications (`[New]` / `[Grew M -> N files]`), staying silent when nothing drifted.

Pinned release tags (`trysniff/sniff@v0.5.3`) download and SHA-256-verify the prebuilt native binary automatically — no Rust toolchain setup needed.

> **Pinning by commit SHA or Alpine/musl Linux:** Automatic prebuilt release download triggers when the action ref is a `v*` release tag on glibc Linux, macOS, or Windows. Pinning a raw commit SHA (`uses: trysniff/sniff@<40-char-sha>`) or running inside an Alpine/musl Linux container falls back to building `sniff` from source (which requires `cargo` on the runner, e.g. via `dtolnay/rust-toolchain`, or passing a prebuilt executable via `binary_path`).

> **Job Summary & PR Comments:** Every sweep always writes its Markdown digest (capped at 1 MiB) to the workflow **Job Summary** (`GITHUB_STEP_SUMMARY`), even in `pr-comment` mode or when PR commenting is unavailable (for example, fork PRs with read-only `GITHUB_TOKEN`).

## 1. Pull Request Check

> **Security note:** Use `pull_request` (not `pull_request_target`). On `pull_request_target`, the default checkout stays on the base branch (skipping the diff), and checking out untrusted fork code with privileged tokens exposes secrets.

Compares the PR against its base commit and posts or updates one PR comment only when new or grown findings exist:

```yaml
name: Sniff

on:
  pull_request:
    branches: [release, main]

permissions:
  contents: read
  pull-requests: write

jobs:
  sniff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0

      - uses: trysniff/sniff@v0.5.3
        with:
          check: slop
          api_key: ${{ secrets.SNIFF_API_KEY }}
          budget_usd: "0.10"
          report_mode: pr-comment
```

## 2. On-Demand Run (`workflow_dispatch`)

Compare against any commit SHA or tag (`v0.5.3`) and view the report in the workflow **Job Summary**:

```yaml
name: Sniff

on:
  workflow_dispatch:
    inputs:
      since:
        description: Baseline commit SHA or tag (e.g. v0.5.3)
        required: true
        type: string

permissions:
  contents: read

jobs:
  sniff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0

      - uses: trysniff/sniff@v0.5.3
        with:
          since: ${{ inputs.since }}
          check: slop
          api_key: ${{ secrets.SNIFF_API_KEY }}
          budget_usd: "0.10"
          report_mode: summary-only
```

## 3. Release Tag Check

Trigger on tag pushes (`push: tags: ['v*']`) with `since` omitted to automatically compare against the previous git tag and write the report to the workflow Job Summary.

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | Repository subdirectory to scan. |
| `since` | *(auto)* | Baseline commit SHA or tag. Required for `workflow_dispatch`; auto-resolved to the PR base SHA on `pull_request` or previous tag on tag push. |
| `check` | `slop` | `slop`, `contracts`, or `all`. |
| `offline` | `false` | `$0` local static mode (used automatically when `api_key` is empty). |
| `api_key` | `""` | API key for online verification (default provider: DeepSeek `deepseek-flash`). |
| `endpoint` | `""` | Optional OpenAI-compatible chat completions URL override (requires setting `model` explicitly for non-default endpoints). |
| `model` | `""` | Optional model name override (required whenever a custom `endpoint` is configured). |
| `max_queries` | `24` | Maximum number of online verification queries per sweep. |
| `budget_usd` | `0.10` | Per-run spend cap in USD. |
| `report_mode` | `auto` | `auto` (`pr-comment` on PRs, `summary-only` otherwise), `pr-comment`, or `summary-only`. |
| `fail_on_findings` | `false` | Advisory by default; set `true` to fail the job when findings are reported. |
| `binary_path` | `""` | Optional path to a prebuilt `sniff` binary (skips release download and source fallback). |
| `github_token` | `${{ github.token }}` | GitHub token with `pull-requests: write` permission (for `pr-comment` mode). |

Optional Action environment variables: `SNIFF_ACTION_BOT_LOGIN` (override the bot login matched when updating existing PR digest comments), `SNIFF_VERIFY_ATTESTATION=1` (run optional `gh attestation verify` on downloaded release archives), and `SNIFF_REQUIRE_ATTESTATION=1` (fail closed if SLSA attestation verification fails or `gh` is unavailable).

## Outputs

| Output | Description |
| :--- | :--- |
| `findings_count` | Number of new or grown findings reported (unverified in offline mode). |
| `since_rev` | Resolved baseline git SHA used for `--since`. |
| `report_path` | Path to the JSON report file produced by `sniff`. |
| `status` | Sweep outcome: `clean`, `findings`, `incomplete`, or `skipped`. |
