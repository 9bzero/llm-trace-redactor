import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  redactText, redactValue, redactTrace, scanText, scanValue, scanTrace,
  luhnCheck, ibanCheck, saudiIdCheck,
} from '../src/index.js';

// All secrets below are fabricated test fixtures, not real credentials.
const OPENAI = 'sk-proj-abcdefghijklmnopqrstuvwxyz0123456789';
const ANTHROPIC = 'sk-ant-api03-abcdefghijklmnopqrstuvwxyz';
const GITHUB = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789';
const AWS = 'AKIAIOSFODNN7EXAMPLE';
const GOOGLE = 'AIzaSyAabcdefghijklmnopqrstuvwxyz01234';
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123';

test('redacts OpenAI-style keys', () => {
  const { text, report } = redactText(`key is ${OPENAI} ok`);
  assert.equal(text, 'key is [REDACTED:api-key] ok');
  assert.deepEqual(report, { total: 1, clean: false, byType: { 'api-key': 1 } });
});

test('redacts Anthropic, GitHub, AWS, and Google keys', () => {
  const { text, report } = redactText(`${ANTHROPIC} ${GITHUB} ${AWS} ${GOOGLE}`);
  assert.equal(report.byType['api-key'], 4);
  for (const secret of [ANTHROPIC, GITHUB, AWS, GOOGLE]) assert.ok(!text.includes(secret));
});

test('Bearer token is one redaction, even when it wraps a JWT', () => {
  const { text, report } = redactText(`Authorization: Bearer ${JWT}`);
  assert.equal(text, 'Authorization: Bearer [REDACTED:bearer-token]');
  assert.deepEqual(report.byType, { 'bearer-token': 1 });
});

test('bare JWT is redacted as jwt', () => {
  const { text, report } = redactText(`token=${JWT}`);
  assert.ok(!text.includes(JWT));
  assert.equal(report.byType.jwt, 1);
});

test('redacts emails', () => {
  const { text, report } = redactText('mail sara.test+tag@example.co.uk please');
  assert.equal(text, 'mail [REDACTED:email] please');
  assert.equal(report.byType.email, 1);
});

test('redacts Saudi mobile numbers in common forms', () => {
  for (const phone of ['+966551234567', '+966 55 123 4567', '00966551234567', '0551234567', '055 123 4567']) {
    const { text, report } = redactText(`call ${phone} now`);
    assert.equal(text, 'call [REDACTED:phone] now', phone);
    assert.equal(report.byType.phone, 1, phone);
  }
});

test('redacts international phone numbers', () => {
  const { text, report } = redactText('call +1 415 555 2671 or +442071838750');
  assert.equal(report.byType.phone, 2);
  assert.ok(!text.includes('415'));
});

test('redacts a valid IBAN (spaced or compact), leaves invalid ones', () => {
  assert.equal(ibanCheck('SA0380000000608010167519'), true);
  const spaced = redactText('iban SA03 8000 0000 6080 1016 7519 end');
  assert.equal(spaced.text, 'iban [REDACTED:iban] end');
  const compact = redactText('iban GB29NWBK60161331926819 end');
  assert.equal(compact.report.byType.iban, 1);
  const invalid = redactText('ref SA0380000000608010167518 end');
  assert.equal(invalid.report.total, 0);
  assert.ok(invalid.text.includes('SA0380000000608010167518'));
});

test('redacts Luhn-valid cards, leaves Luhn-invalid digit runs', () => {
  assert.equal(luhnCheck('4242424242424242'), true);
  assert.equal(luhnCheck('4242424242424241'), false);
  const { text, report } = redactText('card 4242 4242 4242 4242 / 4242-4242-4242-4242');
  assert.equal(report.byType['credit-card'], 2);
  assert.ok(!text.includes('4242'));
  const invalid = redactText('number 4242 4242 4242 4241 stays');
  assert.equal(invalid.report.total, 0);
});

test('IP addresses are kept by default and redacted with ips:true', () => {
  const input = 'from 192.168.1.10 and 2001:db8:85a3:8d3:1319:8a2e:370:7348';
  assert.equal(redactText(input).report.total, 0);
  const { text, report } = redactText(input, { ips: true });
  assert.equal(report.byType['ip-address'], 2);
  assert.ok(!text.includes('192.168'));
  // Out-of-range octets are not IPs.
  assert.equal(redactText('999.1.1.1', { ips: true }).report.total, 0);
});

test('URL credentials: password redacted, scheme/user/host preserved', () => {
  const { text, report } = redactText('db postgres://app:hunter2pass@db.internal:5432/prod');
  assert.equal(text, 'db postgres://app:[REDACTED:url-credentials]@db.internal:5432/prod');
  assert.equal(report.byType['url-credentials'], 1);
});

test('secret assignments keep the key, redact only the value', () => {
  const { text, report } = redactText('password = "hunter2pass" and api_key: abcdef123456');
  assert.equal(text, 'password = "[REDACTED:secret-assignment]" and api_key: [REDACTED:secret-assignment]');
  assert.equal(report.byType['secret-assignment'], 2);
});

test('placeholder values are not counted or re-redacted', () => {
  const input = 'api_key = "your-api-key-here" password: [REDACTED:secret-assignment] token: ${TOKEN}';
  const { text, report } = redactText(input);
  assert.equal(text, input);
  assert.equal(report.total, 0);
});

test('private key blocks are redacted whole', () => {
  const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\nabc123\n-----END RSA PRIVATE KEY-----';
  const { text, report } = redactText(`before\n${pem}\nafter`);
  assert.equal(text, 'before\n[REDACTED:private-key]\nafter');
  assert.equal(report.byType['private-key'], 1);
});

test('report contains counts and types only, never values', () => {
  const { report } = redactText(`${OPENAI} a@b.example.com +966551234567`);
  const serialized = JSON.stringify(report);
  for (const secret of [OPENAI, 'a@b.example.com', '966551234567']) {
    assert.ok(!serialized.includes(secret));
  }
  assert.deepEqual(report.byType, { 'api-key': 1, email: 1, phone: 1 });
  assert.equal(report.total, 3);
});

test('clean trace text is unchanged', () => {
  const input = 'model gpt-x, prompt_tokens: 1234, date 2026-12-21, order 12345, temp 0.7';
  const { text, report } = redactText(input);
  assert.equal(text, input);
  assert.deepEqual(report, { total: 0, clean: true, byType: {} });
});

test('redactValue preserves structure and usage fields, does not mutate input', () => {
  const input = {
    model: 'gpt-x',
    messages: [{ role: 'user', content: `my key ${OPENAI}` }],
    usage: { prompt_tokens: 120, completion_tokens: 40, total_tokens: 160, max_tokens: 512 },
    temperature: 0.7,
    stream: false,
    note: null,
  };
  const { value, report } = redactValue(input);
  assert.equal(value.messages[0].content, 'my key [REDACTED:api-key]');
  assert.deepEqual(value.usage, input.usage);
  assert.equal(value.temperature, 0.7);
  assert.equal(value.stream, false);
  assert.equal(value.note, null);
  assert.deepEqual(Object.keys(value), Object.keys(input));
  assert.ok(input.messages[0].content.includes(OPENAI), 'input untouched');
  assert.equal(report.total, 1);
});

test('values under sensitive keys are redacted whole', () => {
  const { value, report } = redactValue({
    headers: { Authorization: 'Bearer abcdefghijklmnop', 'x-api-key': 'plainvalue123' },
    password: 'hunter2',
    credentials: { user: 'app', pass: 'x' },
    token_count: 99,
  });
  assert.equal(value.headers.Authorization, 'Bearer [REDACTED:bearer-token]');
  assert.equal(value.headers['x-api-key'], '[REDACTED:sensitive-field]');
  assert.equal(value.password, '[REDACTED:sensitive-field]');
  assert.equal(value.credentials, '[REDACTED:sensitive-field]');
  assert.equal(value.token_count, 99);
  assert.equal(report.byType['sensitive-field'], 3);
});

test('sensitiveKeys can be disabled or extended', () => {
  const off = redactValue({ password: 'hunter2' }, { sensitiveKeys: false });
  assert.equal(off.value.password, 'hunter2');
  const extra = redactValue({ session_id: 'abc123' }, { sensitiveKeys: ['session_id'] });
  assert.equal(extra.value.session_id, '[REDACTED:sensitive-field]');
});

test('types can be disabled individually', () => {
  const { text, report } = redactText('a@b.example.com ' + OPENAI, { types: { email: false } });
  assert.ok(text.includes('a@b.example.com'));
  assert.deepEqual(report.byType, { 'api-key': 1 });
});

test('custom placeholder string and function', () => {
  assert.equal(redactText(OPENAI, { placeholder: '***' }).text, '***');
  assert.equal(
    redactText('a@b.example.com', { placeholder: (t) => `<${t}>` }).text,
    '<email>',
  );
});

test('custom patterns run and are counted by their type', () => {
  const { text, report } = redactText('ticket TICKET-12345 open', {
    customPatterns: [{ type: 'ticket-id', pattern: /TICKET-\d+/ }],
  });
  assert.equal(text, 'ticket [REDACTED:ticket-id] open');
  assert.equal(report.byType['ticket-id'], 1);
  assert.throws(
    () => redactText('x', { customPatterns: [{ type: 'bad', pattern: 'nope' }] }),
    TypeError,
  );
});

test('object keys containing PII are redacted without collisions', () => {
  const { value } = redactValue({ 'a@b.example.com': 1, 'c@d.example.com': 2, keep: 3 });
  assert.deepEqual(Object.keys(value), ['[REDACTED:email]', '[REDACTED:email]#2', 'keep']);
});

test('redactTrace auto-detects pretty JSON and preserves layout', () => {
  const input = JSON.stringify({ a: OPENAI, usage: { total_tokens: 5 } }, null, 2) + '\n';
  const { output, format, report, value } = redactTrace(input);
  assert.equal(format, 'json');
  assert.ok(output.endsWith('\n'));
  assert.deepEqual(JSON.parse(output), value);
  assert.equal(value.a, '[REDACTED:api-key]');
  assert.equal(value.usage.total_tokens, 5);
  assert.equal(report.total, 1);
});

test('redactTrace keeps minified JSON minified', () => {
  const { output, format } = redactTrace(`{"a":"${OPENAI}"}`);
  assert.equal(format, 'json');
  assert.equal(output, '{"a":"[REDACTED:api-key]"}');
});

test('redactTrace auto-detects JSONL and redacts per line', () => {
  const input = [
    JSON.stringify({ role: 'user', content: 'mail a@b.example.com' }),
    '',
    JSON.stringify({ role: 'assistant', content: `key ${OPENAI}`, usage: { prompt_tokens: 3 } }),
  ].join('\n') + '\n';
  const { output, format, report, value } = redactTrace(input);
  assert.equal(format, 'jsonl');
  const lines = output.trimEnd().split('\n');
  assert.equal(lines.length, 3);
  assert.equal(lines[1], '');
  assert.equal(JSON.parse(lines[0]).content, 'mail [REDACTED:email]');
  assert.equal(JSON.parse(lines[2]).usage.prompt_tokens, 3);
  assert.equal(value.length, 2);
  assert.equal(report.total, 2);
});

test('redactTrace falls back to text for malformed JSON instead of failing', () => {
  const { output, format, report } = redactTrace(`{"broken": "${OPENAI}"`, { format: 'json' });
  assert.equal(format, 'text');
  assert.ok(!output.includes(OPENAI));
  assert.equal(report.total, 1);
  assert.throws(() => redactTrace('x', { format: 'yaml' }), TypeError);
});

test('scan helpers return reports only', () => {
  assert.equal(scanText(OPENAI).total, 1);
  assert.equal(scanValue({ k: OPENAI }).total, 1);
  assert.equal(scanTrace(`{"k":"${OPENAI}"}`).total, 1);
  assert.equal(scanText('all clean here').clean, true);
});

test('connection strings: only the sensitive pair value is redacted', () => {
  const { text, report } = redactText(
    'Server=db.internal;Database=prod;User Id=app;Password=hunter2pass;Encrypt=true');
  assert.equal(text,
    'Server=db.internal;Database=prod;User Id=app;Password=[REDACTED:connection-string];Encrypt=true');
  assert.deepEqual(report.byType, { 'connection-string': 1 });
});

test('Azure connection strings: AccountKey and SharedAccessKey are redacted', () => {
  const storage = redactText(
    'DefaultEndpointsProtocol=https;AccountName=store;AccountKey=abcDEF123+/xyz==;EndpointSuffix=core.windows.net');
  assert.equal(storage.text,
    'DefaultEndpointsProtocol=https;AccountName=store;AccountKey=[REDACTED:connection-string];EndpointSuffix=core.windows.net');
  const bus = redactText(
    'Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=abc123=');
  assert.equal(bus.text,
    'Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=[REDACTED:connection-string]');
  // Azure-style keys are specific enough to redact standing alone.
  assert.equal(redactText('AccountKey=standalone123==').text, 'AccountKey=[REDACTED:connection-string]');
  // A SharedAccessSignature value contains &sig=…; it is one redaction.
  const sas = redactText('Endpoint=sb://ns.example.net/;SharedAccessSignature=sr=ns&sig=abc123&se=123');
  assert.equal(sas.text, 'Endpoint=sb://ns.example.net/;SharedAccessSignature=[REDACTED:connection-string]');
  assert.deepEqual(sas.report.byType, { 'connection-string': 1 });
});

test('connection-string values may be quoted or contain spaces before the next pair', () => {
  assert.equal(
    redactText('Server=db;Password=my pass phrase;Database=prod').text,
    'Server=db;Password=[REDACTED:connection-string];Database=prod');
  assert.equal(
    redactText('Server=db;Pwd="quoted pass";Database=prod').text,
    'Server=db;Pwd="[REDACTED:connection-string]";Database=prod');
  // Sensitive pair first, and as the last pair.
  assert.equal(redactText('Password=firstpair;Server=db').text,
    'Password=[REDACTED:connection-string];Server=db');
  assert.equal(redactText('Server=db;Password=lastpair').text,
    'Server=db;Password=[REDACTED:connection-string]');
  // Already-redacted and placeholder values are left alone, not counted.
  const done = 'Server=db;Password=[REDACTED:connection-string];Database=prod';
  assert.equal(redactText(done).report.total, 0);
  assert.equal(redactText('Server=db;Password=changeme;Database=prod').report.total, 0);
});

test('a lone assignment is still secret-assignment, not connection-string', () => {
  const { report } = redactText('password = "hunter2pass" and api_key: abcdef123456');
  assert.deepEqual(report.byType, { 'secret-assignment': 2 });
});

test('URL query secrets are redacted without swallowing neighbouring parameters', () => {
  const { text, report } = redactText(
    'GET https://api.example.com/v1/items?page=2&api_key=secretvalue123&sort=name HTTP/1.1');
  assert.equal(text,
    'GET https://api.example.com/v1/items?page=2&api_key=[REDACTED:url-query-secret]&sort=name HTTP/1.1');
  assert.deepEqual(report.byType, { 'url-query-secret': 1 });
});

test('signed URLs and OAuth fragment tokens are redacted', () => {
  const signed = redactText(
    'https://bucket.s3.amazonaws.com/file.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abcdef0123456789&X-Amz-Expires=3600');
  assert.equal(signed.text,
    'https://bucket.s3.amazonaws.com/file.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=[REDACTED:url-query-secret]&X-Amz-Expires=3600');
  const fragment = redactText(
    'https://app.example.com/callback#access_token=tok123456&token_type=Bearer&expires_in=3600');
  assert.equal(fragment.text,
    'https://app.example.com/callback#access_token=[REDACTED:url-query-secret]&token_type=Bearer&expires_in=3600');
  const azure = redactText('https://example.com/dl?sig=abc123&se=2026-12-31&sp=r');
  assert.equal(azure.text, 'https://example.com/dl?sig=[REDACTED:url-query-secret]&se=2026-12-31&sp=r');
});

test('benign query parameters and placeholder values survive', () => {
  const benign = 'https://example.com/search?monkey=banana&sort_key=name&page=2';
  assert.equal(redactText(benign).text, benign);
  assert.equal(redactText(benign).report.total, 0);
  const placeholders = 'https://example.com/?api_key=your-api-key&token=${TOKEN}';
  assert.equal(redactText(placeholders).text, placeholders);
  assert.equal(redactText(placeholders).report.total, 0);
});

test('new types can be disabled individually; empty-user URL credentials redact', () => {
  const off = redactText('https://example.com/?token=abc123456', { types: { 'url-query-secret': false } });
  assert.ok(off.text.includes('abc123456'));
  const offConn = redactText('Server=db;Password=hunter2pass;Database=prod',
    { types: { 'connection-string': false } });
  assert.equal(offConn.report.byType['connection-string'], undefined);
  const redis = redactText('redis://:hunter2pass@cache.internal:6379/0');
  assert.equal(redis.text, 'redis://:[REDACTED:url-credentials]@cache.internal:6379/0');
  assert.deepEqual(redis.report.byType, { 'url-credentials': 1 });
});

test('saudi-id: checksum-valid IDs redact, look-alikes survive', () => {
  const { text, report } = redactText('id 1234567897 and order 1234567890 and ref 3234567897');
  assert.match(text, /\[REDACTED:saudi-id\]/);
  assert.match(text, /1234567890/);
  assert.match(text, /3234567897/);
  assert.equal(report.byType['saudi-id'], 1);
  assert.equal(saudiIdCheck('1234567897'), true);
  assert.equal(saudiIdCheck('1234567890'), false);
  assert.equal(saudiIdCheck('١٢٣٤٥٦٧٨٩٧'), true);
  const ar = redactText('الهوية ١٢٣٤٥٦٧٨٩٧');
  assert.equal(ar.report.byType['saudi-id'], 1);
  const off = redactText('id 1234567897', { types: { 'saudi-id': false } });
  assert.match(off.text, /1234567897/);
});

test('consistentPlaceholders: same value, same numbered placeholder', () => {
  const { text, report } = redactText(
    'a@example.com wrote to b@example.com; a@example.com again',
    { consistentPlaceholders: true },
  );
  assert.equal(text, '[REDACTED:email:1] wrote to [REDACTED:email:2]; [REDACTED:email:1] again');
  assert.equal(report.total, 3);
  const trace = redactTrace(
    '{"from":"a@example.com"}\n{"to":"a@example.com","cc":"b@example.com"}',
    { consistentPlaceholders: true },
  );
  assert.match(trace.output, /email:1/);
  assert.match(trace.output, /email:2/);
  assert.equal((trace.output.match(/email:1/g) || []).length, 2);
  // Default stays unnumbered.
  assert.match(redactText('a@example.com').text, /\[REDACTED:email\]/);
});

test('benchmark corpus is labeled and fully reproduced', async () => {
  const { readFileSync } = await import('node:fs');
  const { cases } = JSON.parse(readFileSync(new URL('../benchmark/cases.json', import.meta.url), 'utf8'));
  assert.ok(cases.length >= 100);
  for (const c of cases) {
    const { report } = redactText(c.input, c.options ?? {});
    const found = report.byType[c.type] ?? 0;
    assert.equal(found > 0, c.expectRedacted, `${c.id}: expected ${c.type} redacted=${c.expectRedacted}, got ${found}`);
    if (!c.expectRedacted) assert.equal(report.total, 0, `${c.id}: near-miss must stay clean`);
  }
});

test('playground ships a synced local copy of the library (no CDN dependency)', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
  const docsCopy = readFileSync(new URL('../docs/llm-trace-redactor.js', import.meta.url), 'utf8');
  assert.equal(docsCopy, src, 'docs/llm-trace-redactor.js must match src/index.js — copy it over after editing the library');
  const page = readFileSync(new URL('../docs/index.html', import.meta.url), 'utf8');
  assert.match(page, /import\('\.\/llm-trace-redactor\.js'\)/);
});
