# GitHub Action (`sniff --since`)

Sniff ships a stateless composite GitHub Action (`action.yml`) built around `--since <rev>` delta mode: it reports **only newly introduced findings and grown cross-file duplications** (`[New]` / `[Grew M -> N files]`), stores no hidden issues or state in your repo, and stays silent when nothing drifted.

## 1. Release PR Check

Compares the PR against its base SHA (`--since <base.sha>`) and posts or updates one PR comment **only** when new or grown slop is present:

```yaml
name: Release Slop Check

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

      - uses: dtolnay/rust-toolchain@stable

      - uses: trysniff/sniff@main
        with:
          check: slop
          api_key: ${{ secrets.SNIFF_API_KEY }}
          budget_usd: "0.10"
          report_mode: pr-comment
```

## 2. Manual Sweep (`workflow_dispatch`)

Pass any baseline commit SHA or release tag (`v0.4.0`) and read the report directly in the workflow **Job Summary** (needs only `contents: read`):

```yaml
name: Sniff Delta Sweep

on:
  workflow_dispatch:
    inputs:
      since:
        description: Baseline commit SHA or tag (e.g. v0.4.0)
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

      - uses: dtolnay/rust-toolchain@stable

      - uses: trysniff/sniff@main
        with:
          since: ${{ inputs.since }}
          check: slop
          api_key: ${{ secrets.SNIFF_API_KEY }}
          budget_usd: "0.10"
          report_mode: summary-only
```

## 3. Release Tag Sweep

If your repository cuts release tags without release PRs, trigger on tag pushes (`push: tags: ['v*']`) with `since` omitted — Sniff automatically compares against the previous git tag (`git describe --tags --abbrev=0 HEAD^`) and writes the digest to the workflow Job Summary.

## Key Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `since` | *(event-resolved)* | Baseline commit SHA or tag. Required on `workflow_dispatch`; auto-resolved to PR base SHA on `pull_request` or previous tag on tag push. |
| `check` | `slop` | `slop`, `contracts`, or `all`. |
| `offline` | `false` | `$0` deterministic static mode (auto-enabled if `api_key` is empty). |
| `api_key` | `""` | DeepSeek / OpenAI-compatible API key for binary oracle verification. |
| `budget_usd` | `0.10` | Per-sweep spend cap in USD. |
| `report_mode` | `auto` | `auto` (`pr-comment` on PRs, `summary-only` otherwise), `pr-comment`, or `summary-only`. |
| `fail_on_findings` | `false` | Advisory by default; set `true` to exit non-zero on findings. |
