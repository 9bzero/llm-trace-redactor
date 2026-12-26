# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0]

### Added

- `saudi-id` detector: Saudi national IDs and iqamas (10 digits,
  first digit 1/2, Luhn checksum; Arabic-Indic digits accepted),
  exported as `saudiIdCheck`. Checksum-invalid look-alikes survive;
  disable with `types: { 'saudi-id': false }`.
- Consistent placeholders: `consistentPlaceholders: true` (CLI
  `--consistent`) numbers placeholders per distinct value
  (`[REDACTED:email:1]`, `[REDACTED:email:2]`), so repeated values
  stay distinguishable in a shared trace. Reports still carry counts
  and types only.
- Published benchmark: 106 labeled cases in `benchmark/`
  (fabricated positives plus near-misses that must stay clean),
  reproducible with `node benchmark/run.mjs`. Playground now loads a
  synced local copy of the library instead of the CDN.

### Added

- `connection-string` detector: sensitive pairs in semicolon-delimited
  connection strings (ADO.NET `Server=…;Password=…;Database=…`, Azure
  Storage/Service Bus `AccountKey`/`SharedAccessKey`/
  `SharedAccessSignature`) are redacted value-only, so server, database,
  and user stay readable for debugging. Quoted values and values
  containing spaces are handled; placeholder values are left alone and
  not counted; a lone `password = "…"` assignment keeps its
  `secret-assignment` classification.
- `url-query-secret` detector: sensitive URL query/fragment parameters
  (`api_key`, `key`, `token`, `client_secret`, signed-URL parameters
  such as `X-Amz-Signature`/`X-Goog-Signature`/`sig`, OAuth
  `#access_token=…`) are redacted with the value bounded by `&`/`#`, so
  neighbouring parameters survive instead of being swallowed. Benign
  parameter names (`monkey`, `sort_key`) and placeholder values are
  left alone. Both new types can be toggled via `types`, and the
  playground/example trace now exercise them.
- `url-credentials` now also matches an empty user
  (`redis://:password@host`), and `secret-assignment` values stop at
  `;`/`&` so a placeholder inside a connection or query string is
  never swallowed with its neighbours.

## [0.1.0] - 2026-12-21

### Added

- Local-first, zero-dependency redaction of LLM traces in JSON, JSONL,
  and plain text, as a library (`redactTrace`, `redactText`,
  `redactValue`, `scanTrace`, `scanText`, `scanValue`) and a CLI
  (stdin/file, `--json`, `--check` CI gate, `--format`, `--ips`,
  `--placeholder`, `--out`, `--quiet`).
- Detectors: PEM private keys, URL credentials, Bearer/Basic auth,
  JWTs, known API-key shapes (OpenAI, Anthropic, OpenRouter, GitHub,
  GitLab, AWS, Google, Slack, Hugging Face, Replicate, Groq, xAI, npm,
  SendGrid), secret assignments, sensitive JSON fields (usage fields
  such as `prompt_tokens` are preserved), emails, mod-97-validated
  IBANs, Luhn-validated payment cards, Saudi and international phone
  numbers, and opt-in IP addresses.
- Reports with counts and types only — never matched values.
- Structure preservation (key order, arrays, scalars), custom
  placeholders, per-type toggles, and caller-supplied patterns.
- Examples, a browser playground, and TypeScript types.
