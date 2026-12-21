# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
