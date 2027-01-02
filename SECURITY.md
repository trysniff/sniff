# Security Policy

## Reporting a vulnerability

Please do not disclose security vulnerabilities in a public issue.

Use GitHub's private vulnerability reporting for this repository. Include the
affected version or commit, reproduction steps, impact, and any relevant logs
with secrets removed.

## Scope

Security reports are especially useful for:

- API-key or source-code leakage
- Unsafe handling of scan paths, git revisions, or generated reports
- Unintended network requests (for example during `--offline` or `sniff doctor`)
- Vulnerabilities in the CLI, GitHub Action wrapper, or dependencies

## Data Handling

- **`sniff --offline`** and **`sniff doctor`** run completely locally and never
  contact the network.
- **Standard online mode** filters candidates statically first, then sends the
  full candidate function bodies (up to 16,000 characters each) together with
  doc comments, constructors, and caller/callee context snippets to your
  configured OpenAI-compatible endpoint.
- **Opt-in `--semantic` mode** on repositories with `<= 300` semantic-eligible
  functions (10–85 executable lines, excluding boilerplate/JSX; note that this
  count can be smaller than total indexed functions) sends up to 240 functions
  directly to your configured LLM for Job-Card distillation without prior static
  pair filtering and writes LLM-generated Job Cards to a local cache under
  `.git/sniff-cache/` (or your OS user cache directory outside git
  repositories). On repositories with `> 300` eligible functions, `--semantic`
  uses local `$0` rare-callee IDF retrieval first.
- **Default endpoints:** When `SNIFF_ENDPOINT` is unset, online mode defaults to
  DeepSeek (`https://api.deepseek.com/v1/chat/completions`, `deepseek-flash`),
  or OpenAI (`https://api.openai.com/v1/chat/completions`, `gpt-4o-mini`) when
  authenticating via `OPENAI_API_KEY`. Review your provider's data-retention
  policy before scanning private repositories.
- **Untrusted repository protections:** When authenticating with an environment
  or CWD `.env` API key, Sniff refuses to redirect requests to custom endpoints
  declared in a scanned repository's `.env` or `sniff.config.toml` unless
  `SNIFF_ENDPOINT` is set explicitly or `SNIFF_ALLOW_CONFIG_ENDPOINT=1` is set.
  HTTP redirects on oracle requests are disabled, symlinked report output paths
  are rejected, and dangling or root-escaping symlinks for `sniff.config.toml`
  and `.env` are rejected.
- Never commit `.env` files or API keys. Use `.env.example` as a template.
