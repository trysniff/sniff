# Sniff GitHub Action

Run `sniff --since` in GitHub Actions to report only newly introduced findings and grown duplications (`[New]` / `[Grew M -> N files]`), staying silent when nothing drifted.

Pinned release tags (`trysniff/sniff@v0.5.2`) download and SHA-256-verify the prebuilt native binary automatically — no Rust toolchain setup needed.

## 1. Pull Request Check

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

      - uses: trysniff/sniff@v0.5.2
        with:
          check: slop
          api_key: ${{ secrets.SNIFF_API_KEY }}
          budget_usd: "0.10"
          report_mode: pr-comment
```

## 2. On-Demand Run (`workflow_dispatch`)

Compare against any commit SHA or tag (`v0.5.2`) and view the report in the workflow **Job Summary**:

```yaml
name: Sniff

on:
  workflow_dispatch:
    inputs:
      since:
        description: Baseline commit SHA or tag (e.g. v0.5.2)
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

      - uses: trysniff/sniff@v0.5.2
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
| `since` | *(auto)* | Baseline commit SHA or tag. Required for `workflow_dispatch`; auto-resolved to the PR base SHA on `pull_request` or previous tag on tag push. |
| `check` | `slop` | `slop`, `contracts`, or `all`. |
| `offline` | `false` | `$0` local static mode (used automatically when `api_key` is empty). |
| `api_key` | `""` | API key for online verification (default provider: DeepSeek `deepseek-flash`). |
| `endpoint` | `""` | Optional OpenAI-compatible chat completions URL override. |
| `model` | `""` | Optional model name override. |
| `budget_usd` | `0.10` | Per-run spend cap in USD. |
| `report_mode` | `auto` | `auto` (`pr-comment` on PRs, `summary-only` otherwise), `pr-comment`, or `summary-only`. |
| `fail_on_findings` | `false` | Advisory by default; set `true` to fail the job when findings are reported. |
