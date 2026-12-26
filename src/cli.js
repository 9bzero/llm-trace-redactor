#!/usr/bin/env node
// CLI: redact a trace from a file or stdin. Redacted output goes to stdout
// (or --out), the counts-only report to stderr, so piping stays clean.
// --check prints only the report and exits 1 when anything was found,
// which makes it usable as a CI gate before sharing a trace.
import { readFileSync, writeFileSync } from 'node:fs';
import { redactTrace } from './index.js';

const VERSION = '0.2.0';

const HELP = `llm-trace-redactor ${VERSION}
Redact secrets and PII from LLM traces (JSON, JSONL, or text) — locally.
Reports contain counts and types only, never matched values.

Usage:
  llm-trace-redactor [file] [options]
  cat trace.jsonl | llm-trace-redactor [options]

Options:
  --json              Print a JSON envelope { format, report, output }
                      (with --check: print only the JSON report)
  --check             Do not print the redacted trace; print the report
                      and exit 1 if anything was found, 0 if clean
  --format <fmt>      auto (default) | json | jsonl | text
  --ips               Also redact IP addresses (off by default)
  --consistent        Number placeholders per value ([REDACTED:email:1])
                      so repeated values stay distinguishable
  --placeholder <s>   Use this placeholder for every redaction
                      (default: [REDACTED:<type>])
  -o, --out <file>    Write the redacted trace to a file instead of stdout
  --quiet             Suppress the report summary on stderr
  -h, --help          Show this help
  -v, --version       Show version

Exit codes: 0 ok / clean, 1 findings in --check mode, 2 usage or I/O error.
`;

function fail(message) {
  process.stderr.write(`llm-trace-redactor: ${message}\n`);
  process.exit(2);
}

function parseArgs(argv) {
  const opts = { file: null, json: false, check: false, format: 'auto', ips: false, consistent: false, placeholder: undefined, out: null, quiet: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case '-h': case '--help': process.stdout.write(HELP); process.exit(0); break;
      case '-v': case '--version': process.stdout.write(VERSION + '\n'); process.exit(0); break;
      case '--json': opts.json = true; break;
      case '--check': opts.check = true; break;
      case '--ips': opts.ips = true; break;
      case '--consistent': opts.consistent = true; break;
      case '--quiet': opts.quiet = true; break;
      case '--format': {
        const v = argv[++i];
        if (!['auto', 'json', 'jsonl', 'text'].includes(v)) fail(`--format expects auto|json|jsonl|text, got: ${v ?? '(missing)'}`);
        opts.format = v;
        break;
      }
      case '--placeholder': {
        const v = argv[++i];
        if (v === undefined) fail('--placeholder expects a value');
        opts.placeholder = v;
        break;
      }
      case '-o': case '--out': {
        const v = argv[++i];
        if (v === undefined) fail('--out expects a file path');
        opts.out = v;
        break;
      }
      default:
        if (arg.startsWith('-') && arg !== '-') fail(`unknown option: ${arg} (see --help)`);
        if (opts.file !== null) fail('expected at most one input file');
        opts.file = arg;
    }
  }
  return opts;
}

function summaryLine(report, format) {
  if (report.clean) return `llm-trace-redactor: clean — nothing found (${format}).\n`;
  const parts = Object.entries(report.byType).map(([type, n]) => `${type}×${n}`);
  return `llm-trace-redactor: ${report.total} redaction(s) [${parts.join(', ')}] (${format}).\n`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  let input;
  try {
    input = opts.file && opts.file !== '-'
      ? readFileSync(opts.file, 'utf8')
      : readFileSync(0, 'utf8');
  } catch (err) {
    fail(`cannot read ${opts.file ?? 'stdin'}: ${err.message}`);
  }

  const { output, format, report, value } = redactTrace(input, {
    format: opts.format,
    ips: opts.ips,
    consistentPlaceholders: opts.consistent,
    placeholder: opts.placeholder,
  });

  if (opts.check) {
    if (opts.json) {
      process.stdout.write(JSON.stringify({ format, report }, null, 2) + '\n');
    } else if (!opts.quiet) {
      process.stdout.write(summaryLine(report, format).replace('llm-trace-redactor: ', ''));
    }
    process.exit(report.clean ? 0 : 1);
  }

  if (opts.json) {
    const envelope = JSON.stringify({ format, report, output: value }, null, 2) + '\n';
    if (opts.out) {
      try { writeFileSync(opts.out, envelope); } catch (err) { fail(`cannot write ${opts.out}: ${err.message}`); }
    } else {
      process.stdout.write(envelope);
    }
  } else if (opts.out) {
    try { writeFileSync(opts.out, output); } catch (err) { fail(`cannot write ${opts.out}: ${err.message}`); }
  } else {
    process.stdout.write(output);
  }

  if (!opts.quiet) process.stderr.write(summaryLine(report, format));
}

main();
