# llm-trace-redactor

[![CI](https://github.com/9bzero/llm-trace-redactor/actions/workflows/ci.yml/badge.svg)](https://github.com/9bzero/llm-trace-redactor/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Redact secrets and PII from LLM traces — JSON, JSONL, or plain text —
**locally**, before you paste a trace into an issue, a PR, or a chat.

Zero dependencies, Node ≥ 18. Works as a CLI (stdin/file, CI-friendly
`--check` exit codes, `--json` envelope) and as a library. **Reports
contain counts and types only, never matched values**, so they are safe
to paste into CI logs. Nothing leaves your machine: no network calls,
no telemetry.

Structure is preserved: JSON key order, arrays, numbers, booleans, and
nulls pass through untouched — including LLM usage fields
(`prompt_tokens`, `max_tokens`, …), which are never mistaken for secrets.

## Quick start

```bash
npx llm-trace-redactor trace.jsonl > clean.jsonl
cat prompt.txt | npx llm-trace-redactor
npx llm-trace-redactor --check trace.json   # CI gate: exit 1 if anything found
```

Given [`examples/trace.jsonl`](examples/trace.jsonl):

```bash
$ node src/cli.js examples/trace.jsonl --ips
{"ts":"2026-12-21T10:00:00Z","role":"user","content":"Refund to IBAN [REDACTED:iban] please"}
{"ts":"2026-12-21T10:00:04Z","role":"assistant","content":"Done. Confirmation sent to [REDACTED:email].","usage":{"prompt_tokens":80,"completion_tokens":12,"total_tokens":92}}
{"ts":"2026-12-21T10:00:09Z","role":"tool","content":"db postgres://app:[REDACTED:url-credentials]@db.internal:5432/prod unreachable from [REDACTED:ip-address]"}
{"ts":"2026-12-21T10:00:12Z","role":"tool","content":"retry Server=db.internal;User Id=app;Password=[REDACTED:connection-string];Database=prod via https://api.example.com/v1?page=2&api_key=[REDACTED:url-query-secret]&sort=name"}
```

The redacted trace goes to stdout; the summary
(`6 redaction(s) [connection-string×1, email×1, iban×1, ip-address×1, url-credentials×1, url-query-secret×1] (jsonl)`)
goes to stderr, so piping stays clean. All values in `examples/` are
fabricated fixtures, not real credentials.

## What it redacts

| Type | Matches |
|---|---|
| `private-key` | PEM private-key blocks, whole |
| `url-credentials` | Password in `scheme://user:password@host` (scheme/user/host kept; empty user as in `redis://:password@host` included) |
| `connection-string` | Sensitive pairs in semicolon-delimited connection strings — `Server=db;User Id=app;Password=…;Database=prod`, Azure `AccountKey=…` / `SharedAccessKey=…` / `SharedAccessSignature=…` — only the sensitive value is redacted, server/database/user stay readable; quoted values and values with spaces are handled, placeholders are left alone |
| `url-query-secret` | Sensitive URL query/fragment parameters — `?api_key=…`, `?key=…`, `?token=…`, signed URLs (`X-Amz-Signature`, `X-Goog-Signature`, `sig`), OAuth redirects (`#access_token=…`) — bounded by `&`/`#` so neighbouring parameters survive; benign names (`monkey`, `sort_key`) and placeholders (`your-api-key`, `${TOKEN}`) are left alone |
| `bearer-token` | `Bearer …` (including a JWT inside it — one redaction) |
| `basic-auth` | `Basic …` credentials |
| `jwt` | `eyJ….….…` JSON Web Tokens |
| `api-key` | Known key shapes: OpenAI `sk-`/`sk-proj-`, Anthropic `sk-ant-`, OpenRouter, GitHub `ghp_`/`github_pat_`, GitLab `glpat-`, AWS `AKIA…`, Google `AIza…`, Slack `xox…`, Hugging Face, Replicate, Groq, xAI, npm, SendGrid |
| `secret-assignment` | Values in `api_key = "…"`, `"password": "…"`, `token: …` (key and quotes kept; placeholders like `your-api-key`, `${TOKEN}`, `[REDACTED:…]` are left alone and not counted) |
| `sensitive-field` | Whole values under sensitive JSON keys (`api_key`, `authorization`, `password`, `credentials`, …) even when they match no known pattern — but never usage fields (`prompt_tokens`, `token_count`, `max_tokens`, …) |
| `email` | Email addresses, including as object keys |
| `iban` | IBANs that pass the ISO 13616 mod-97 check, spaced or compact (e.g. Saudi `SA03 8000 …`) |
| `credit-card` | 13–19 digit runs (spaced/dashed/plain) that pass the Luhn check |
| `phone` | Saudi mobiles (`+966…`, `00966…`, `966…`, `05…`, grouped or not) and international `+…` numbers (8–15 digits) |
| `ip-address` | IPv4/IPv6 — **off by default**, opt in with `--ips` / `{ ips: true }` |

Checksums do the false-positive work: a 16-digit order number that fails
Luhn, or an IBAN-shaped reference that fails mod-97, is left untouched.

## CLI

```text
llm-trace-redactor [file] [options]     # no file (or "-") reads stdin

  --json              JSON envelope { format, report, output }
                      (with --check: only the JSON report)
  --check             Print only the report; exit 1 if anything was
                      found, 0 if clean — a CI gate before sharing
  --format <fmt>      auto (default) | json | jsonl | text
  --ips               Also redact IP addresses
  --placeholder <s>   Placeholder for every redaction
                      (default: [REDACTED:<type>])
  -o, --out <file>    Write the redacted trace to a file
  --quiet             Suppress the stderr summary
  -h, --help          Show help
  -v, --version       Show version
```

Exit codes: `0` ok/clean, `1` findings in `--check` mode, `2` usage or
I/O error. Format is auto-detected: parseable JSON → `json`, every
non-empty line parseable → `jsonl`, otherwise `text`. Malformed JSON
falls back to text redaction instead of failing, so a broken trace is
still made safe to share.

## Library

```js
import { redactTrace, redactText, redactValue, scanTrace } from 'llm-trace-redactor';

const { output, format, report } = redactTrace(traceString);
// output: redacted string, ready to write
// format: 'json' | 'jsonl' | 'text'
// report: { total: 5, clean: false, byType: { 'api-key': 1, email: 1, … } }

redactText('mail a@b.example.com');        // { text, report }
redactValue(parsedTrace);                  // { value, report } — input not mutated
scanTrace(traceString);                    // report only, counts/types, no values
```

Options (all functions): `placeholder` (string or `(type) => string`),
`types` (per-type on/off, e.g. `{ email: false }`), `ips` (default
`false`), `sensitiveKeys` (`false` to disable whole-field redaction, or
an array of extra key names), `customPatterns`
(`[{ type, pattern: RegExp }]`, applied after the built-ins), plus
`format` and `indent` for `redactTrace`. TypeScript types are included.

## Playground

Open [`docs/index.html`](docs/index.html) (or the GitHub Pages build):
paste a trace and see the redacted output and report. It loads the
library from the repository CDN and runs entirely in your browser —
pasted traces are never sent anywhere. For sensitive traces, prefer the
CLI/library locally.

## Honest limits

- Pattern-based redaction is a safety net, not a guarantee. A secret in
  an unknown format, split across fields, or encoded (base64 chunks,
  reversed, …) can pass through. Review before sharing anything sensitive,
  and rotate any credential that may already have leaked.
- Connection-string detection keys on semicolon-delimited pairs (plus
  Azure-style key names standing alone); a secret under an unlisted pair
  name, or in a space-delimited DSN (`host=db password=…` — the
  `secret-assignment` detector still catches that one), may need a
  `customPatterns` entry. Query-secret detection is a curated parameter
  list, not every parameter: `?session=…` or a vendor-specific name is
  only covered if listed.
- Names, addresses, and free-text identifiers are not detected — there is
  no NER model here, by design (zero dependencies, local-first).
- JSON whitespace is normalized (pretty stays pretty, minified stays
  minified); key order and structure are preserved.

## Development

```bash
npm test        # node --test, no dependencies to install
npm pack        # inspect the publish tarball
```

## License

[MIT](LICENSE)
