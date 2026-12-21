# Contributing

Thanks for helping improve this project.

## Before you start

- Search existing issues first.
- For a bug, include the smallest input that reproduces it, the command you ran, expected behavior, and actual behavior. **Remove secrets and personal data first** — `llm-trace-redactor --check` on your repro is a good start, but review it yourself too.
- For a new detector, include fabricated examples of what should match and near-misses that should not (false positives matter as much as misses).
- For a feature, describe the real workflow it improves and how success can be tested.

## Development

```bash
npm test
```

Keep changes focused, add or update tests for behavior changes, and update the README or CHANGELOG when user-facing behavior changes. This project is local-first: do not add network calls, telemetry, or runtime dependencies without discussing the trade-off in an issue first. Reports must never contain matched values.

## Pull requests

Explain the problem, the change, and the test evidence. Small, reviewable pull requests are preferred.
