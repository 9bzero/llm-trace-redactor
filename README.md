# Is this LLM trace safe to share?

[![CI](https://github.com/9bzero/llm-trace-redactor/actions/workflows/ci.yml/badge.svg)](https://github.com/9bzero/llm-trace-redactor/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/9bzero/llm-trace-redactor)](https://github.com/9bzero/llm-trace-redactor/releases) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Node >=18](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](package.json)

**Redact secrets and PII from LLM traces — JSON, JSONL, or plain text —
locally, before you paste a trace into an issue, a PR, or a chat.**

- **Nothing leaves your machine:** zero dependencies, no network, no
  telemetry. Reports contain counts and types only, never matched
  values, so they are safe to paste into CI logs.
- **Structure preserved:** JSON key order, arrays, numbers, booleans,
  and nulls pass through — including usage fields (`prompt_tokens`,
  `max_tokens`), which are never mistaken for secrets.
- **Checksums, not just shapes:** cards must pass Luhn, IBANs mod-97,
  Saudi IDs their checksum — look-alike order numbers survive.
- **Readable output:** optional consistent placeholders
  (`[REDACTED:email:1]`) keep repeated values distinguishable.

**[Try it in your browser](https://9bzero.github.io/llm-trace-redactor/)** —
paste a trace, see the redaction; the library runs in your page.

## 10-second demo

```bash
git clone https://github.com/9bzero/llm-trace-redactor.git
cd llm-trace-redactor
node src/cli.js examples/trace.jsonl --ips     # redacted trace → stdout, summary → stderr
node src/cli.js --check examples/trace.json    # CI gate: exit 1 if anything is found
```

Requires Node.js 18+. The npm name is reserved in `package.json`, but
until it is published, clone-and-run is the supported install path.

Given [`examples/trace.jsonl`](examples/trace.jsonl):

```bash
$ node src/cli.js examples/trace.jsonl --ips
{"ts":"2026-12-21T10:00:00Z","role":"user","content":"Refund to IBAN [REDACTED:iban] please"}
{"ts":"2026-12-21T10:00:04Z","role":"assistant","content":"Done. Confirmation sent to [REDACTED:email].","usage":{"prompt_tokens":80,"completion_tokens":12,"total_tokens":92}}
{"ts":"2026-12-21T10:00:09Z","role":"tool","content":"db postgres://app:[REDACTED:url-credentials]@db.internal:5432/prod unreachable from [REDACTED:ip-address]"}
{"ts":"2026-12-21T10:00:12Z","role":"tool","content":"retry Server=db.internal;User Id=app;Password=<redacted>"}
```

All values in `examples/` are fabricated fixtures, not real credentials.

## Evidence, not adjectives

| Check | Published result |
| --- | ---: |
| Benchmark cases | 106 labeled cases (positives + near-misses) |
| Precision / recall / F1 | 1.00 / 1.00 / 1.00 |
| False positives / false negatives | 0 / 0 |
| Detector types | 16 |
| Tests | 48 passing |
| Dependencies | 0 |

Reproduce it: `node benchmark/run.mjs`. The corpus is synthetic and
published in [`benchmark/`](benchmark/) — regression evidence, not a
guarantee about every trace. See [honest limits](#honest-limits).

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
| `saudi-id` | Saudi national IDs and iqamas: 10 digits, first digit 1/2, Luhn checksum (Arabic-Indic digits included); checksum-invalid look-alikes survive |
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
  --consistent        Number placeholders per value ([REDACTED:email:1])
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
`consistentPlaceholders` (number default placeholders per distinct
value, same value → same placeholder within one call),
`types` (per-type on/off, e.g. `{ email: false }`), `ips` (default
`false`), `sensitiveKeys` (`false` to disable whole-field redaction, or
an array of extra key names), `customPatterns`
(`[{ type, pattern: RegExp }]`, applied after the built-ins), plus
`format` and `indent` for `redactTrace`. TypeScript types are included.

## Playground

Open the [live playground](https://9bzero.github.io/llm-trace-redactor/):
paste a trace and see the redacted output and report. It runs a synced
local copy of the library entirely in your browser — pasted traces are
never sent anywhere. For sensitive traces, prefer the CLI/library
locally.

## How it compares

[Microsoft Presidio](https://github.com/microsoft/presidio) is the
established PII engine and is stronger for unstructured prose: NER
models find names and addresses this tool deliberately doesn't try to
find, at the cost of a Python service and model weights.
[gitleaks](https://github.com/gitleaks/gitleaks) and
[TruffleHog](https://github.com/trufflesecurity/trufflehog) are stronger
for scanning repositories and git history, and TruffleHog can verify
credentials live.

This tool is the narrow, local end: one zero-dependency Node package
that understands LLM trace shapes (JSON/JSONL, usage fields, tool
results), preserves structure so the redacted trace still debugs, and
reports counts only. Saudi IDs/phones and Arabic-Indic digits are
first-class. If you need names/addresses or repo-history scanning, use
the tools above — ideally in addition, not instead.

## FAQ

**Does a clean report mean the trace is safe?** No — it means no known
pattern matched. Review before sharing, and rotate any credential that
may already have leaked; redaction is not revocation.

**Why are IPs off by default?** Internal addresses are often the useful
part of a debugging trace, and public IPs are weak identifiers. Opt in
with `--ips` when sharing externally.

**Can I keep repeated values distinguishable?** Yes:
`--consistent` / `consistentPlaceholders: true` numbers placeholders
per distinct value within one call. The numbering itself reveals only
equality, never the values.

**What about names and addresses?** Not detected — no NER model, by
design. Pair with Presidio if free-text identity matters.

**Does `--check` print the trace?** No, only the counts-only report,
so it is safe as a CI gate in public logs.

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
node benchmark/run.mjs
npm pack        # inspect the publish tarball
```

## License

[MIT](LICENSE)

## Related tools

- [is-this-skill-safe](https://github.com/9bzero/is-this-skill-safe) — scan agent skills before installing them
- [prompt-regression](https://github.com/9bzero/prompt-regression) — regression-test prompts with snapshots and assertions
- [arabic-chunker](https://github.com/9bzero/arabic-chunker) — Arabic-aware chunking for RAG
- [tool-schema-lint](https://github.com/9bzero/tool-schema-lint) — lint LLM agent tool definitions
