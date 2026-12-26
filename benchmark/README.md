# Benchmark

106 labeled cases: an input snippet, the type that should be redacted,
and near-misses that must stay completely clean — a Luhn-failing order
number, a mod-97-failing IBAN reference, a checksum-invalid Saudi ID
look-alike, placeholder values (`your-api-key`, `${DB_PASSWORD}`),
benign query parameters (`?monkey=`, `?sort_key=`), and LLM usage
fields (`prompt_tokens`, `max_tokens`) that must never be mistaken for
secrets. Every value is fabricated.

```bash
node benchmark/run.mjs          # print metrics, exit 1 on any miss
node benchmark/run.mjs --write  # also refresh results.json
```

Current snapshot: **106 cases, precision 1.00, recall 1.00, F1 1.00,
zero false positives, zero false negatives** (see
[`results.json`](results.json)).

Honest scope: synthetic, snippet-sized, and written by the maintainer —
regression evidence that detectors behave as documented, not a
guarantee about traces in the wild. A secret in an unknown format can
still pass through; see the honest limits in the main README. The most
useful contribution is a near-miss that currently redacts, or a
fabricated secret shape that currently doesn't.
