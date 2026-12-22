import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../src/cli.js', import.meta.url));
const SECRET = 'sk-proj-abcdefghijklmnopqrstuvwxyz0123456789';

function run(args, input = '') {
  return spawnSync(process.execPath, [CLI, ...args], { input, encoding: 'utf8' });
}

test('CLI redacts stdin to stdout, report summary on stderr', () => {
  const r = run([], `key ${SECRET}\n`);
  assert.equal(r.status, 0);
  assert.equal(r.stdout, 'key [REDACTED:api-key]\n');
  assert.match(r.stderr, /1 redaction\(s\) \[api-key×1\] \(text\)/);
  assert.ok(!r.stderr.includes(SECRET));
});

test('CLI --check exits 1 on findings, 0 when clean, prints no trace', () => {
  const dirty = run(['--check'], `key ${SECRET}`);
  assert.equal(dirty.status, 1);
  assert.match(dirty.stdout, /api-key×1/);
  assert.ok(!dirty.stdout.includes(SECRET));
  const clean = run(['--check'], 'nothing to hide');
  assert.equal(clean.status, 0);
  assert.match(clean.stdout, /clean/);
});

test('CLI --json wraps output in an envelope; --check --json is report-only', () => {
  const r = run(['--json'], JSON.stringify({ k: SECRET, usage: { total_tokens: 7 } }));
  assert.equal(r.status, 0);
  const envelope = JSON.parse(r.stdout);
  assert.equal(envelope.format, 'json');
  assert.equal(envelope.output.k, '[REDACTED:api-key]');
  assert.equal(envelope.output.usage.total_tokens, 7);
  assert.deepEqual(envelope.report.byType, { 'api-key': 1 });

  const check = run(['--check', '--json'], `key ${SECRET}`);
  assert.equal(check.status, 1);
  const parsed = JSON.parse(check.stdout);
  assert.equal(parsed.report.total, 1);
  assert.ok(!('output' in parsed));
  assert.ok(!check.stdout.includes(SECRET));
});

test('CLI reads a file and writes --out; --ips and --format are honored', () => {
  const dir = mkdtempSync(join(tmpdir(), 'llm-trace-redactor-'));
  const input = join(dir, 'trace.txt');
  const out = join(dir, 'clean.txt');
  writeFileSync(input, 'from 10.0.0.5 mail a@b.example.com');
  const r = run([input, '--format', 'text', '--ips', '--out', out]);
  assert.equal(r.status, 0);
  assert.equal(r.stdout, '');
  assert.equal(readFileSync(out, 'utf8'), 'from [REDACTED:ip-address] mail [REDACTED:email]');
});

test('CLI --placeholder and --quiet', () => {
  const r = run(['--placeholder', '***', '--quiet'], `key ${SECRET}`);
  assert.equal(r.status, 0);
  assert.equal(r.stdout, 'key ***');
  assert.equal(r.stderr, '');
});

test('CLI usage and I/O errors exit 2', () => {
  assert.equal(run(['--nope']).status, 2);
  assert.equal(run(['--format', 'yaml']).status, 2);
  assert.equal(run(['/definitely/not/a/file.json']).status, 2);
  assert.equal(run(['a.txt', 'b.txt']).status, 2);
});

test('CLI --help and --version', () => {
  const help = run(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--check/);
  assert.match(run(['--version']).stdout, /^\d+\.\d+\.\d+\n$/);
});

test('CLI redacts connection strings and URL query secrets, --check gates on them', () => {
  const input = 'db Server=db.internal;User Id=app;Password=hunter2pass;Database=prod '
    + 'via https://api.example.com/v1?page=2&api_key=secretvalue123&sort=name\n';
  const r = run([], input);
  assert.equal(r.status, 0);
  assert.ok(r.stdout.includes('Password=[REDACTED:connection-string];Database=prod'));
  assert.ok(r.stdout.includes('api_key=[REDACTED:url-query-secret]&sort=name'));
  assert.ok(!r.stdout.includes('hunter2pass') && !r.stdout.includes('secretvalue123'));
  assert.match(r.stderr, /connection-string×1/);
  assert.match(r.stderr, /url-query-secret×1/);
  const check = run(['--check'], 'https://example.com/dl?sig=abc123&se=2026-12-31');
  assert.equal(check.status, 1);
  assert.match(check.stdout, /url-query-secret×1/);
  assert.ok(!check.stdout.includes('abc123'));
});
