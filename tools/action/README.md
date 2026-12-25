# GitHub Action (`sniff --since`)

Sniff ships a composite GitHub Action (`action.yml`) built around `--since <rev>` delta mode: it reports **only newly introduced findings and grown cross-file duplications** (`[New]` / `[Grew M -> N files]`), and stays completely silent when nothing drifted.

## 1. Weekly Slop Digest (Recommended)

Runs once a week, compares `HEAD` against the commit from 7 days ago, and opens or updates a single digest issue **only** when new or grown slop appeared:

```yaml
name: Weekly Sniff Sweep

on:
  schedule:
    - cron: "0 9 * * 1"
  workflow_dispatch:

permissions:
  contents: read
  issues: write

jobs:
  sniff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0

      - uses: dtolnay/rust-toolchain@stable

      - uses: trysniff/sniff@main
        with:
          check: slop
          lookback_days: "7"
          api_key: ${{ secrets.SNIFF_API_KEY }}
          budget_usd: "0.10"
          report_mode: issue
```

## 2. Release PR / Activity-Window Check

Comments on release PRs (updating one comment in place, silent when clean):

```yaml
name: Release Slop Check

on:
  pull_request:
    branches: [main]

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

      - uses: dtolnay/rust-toolchain@stable

      - uses: trysniff/sniff@main
        with:
          check: slop
          api_key: ${{ secrets.SNIFF_API_KEY }}
          report_mode: pr-comment
```

## Key Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `since` | *(auto)* | Explicit git rev (`v1.4.0`, `HEAD~15`, SHA). Defaults to PR base SHA on `pull_request` or `lookback_days` ago on scheduled runs. |
| `check` | `slop` | `slop`, `contracts`, or `all`. |
| `offline` | `false` | `$0` deterministic static mode (auto-enabled if `api_key` is empty). |
| `api_key` | `""` | DeepSeek / OpenAI-compatible API key for binary oracle verification. |
| `budget_usd` | `0.10` | Per-sweep spend cap in USD. |
| `report_mode` | `auto` | `auto`, `pr-comment`, `issue`, or `summary-only`. |
| `fail_on_findings` | `false` | Advisory by default; set `true` to exit non-zero on findings. |
