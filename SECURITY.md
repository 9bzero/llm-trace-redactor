# Security policy

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Use GitHub's private vulnerability reporting for this repository when available. Include reproduction steps with secrets and personal data removed — use fabricated values with the same shape.

## Scope

This tool runs locally and should not transmit traces, prompts, outputs, or any other user data. Reports about a secret or PII shape that passes through unredacted, accidental disclosure of matched values in output or reports, unsafe parsing, or unexpected network behavior are especially welcome.

Pattern-based redaction is a safety net, not a guarantee: if a real credential may have leaked, rotate it — redacting a copy does not un-leak the original.
