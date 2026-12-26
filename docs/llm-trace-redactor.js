// llm-trace-redactor — local-first redaction of secrets and PII from LLM
// traces (JSON, JSONL, or plain text). Zero dependencies, no network calls.
//
// Reports contain counts and types only — never the matched values — so a
// report is safe to paste into CI logs, issues, and pull requests.

export const TYPES = [
  'private-key',
  'url-credentials',
  'connection-string',
  'url-query-secret',
  'bearer-token',
  'basic-auth',
  'jwt',
  'api-key',
  'secret-assignment',
  'sensitive-field',
  'email',
  'iban',
  'credit-card',
  'saudi-id',
  'phone',
  'ip-address',
];

const PLACEHOLDER_VALUES = new Set([
  'null', 'undefined', 'true', 'false', 'none', 'changeme', 'change-me',
  'example', 'placeholder', 'redacted', 'your-api-key', 'your_api_key',
  'your-key', 'xxx', 'xxxx', '***', '...', 'todo',
]);

function isPlaceholderValue(value) {
  const v = String(value).trim().toLowerCase();
  return (
    v.startsWith('[redacted') ||
    v.startsWith('<') ||
    v.startsWith('${') ||
    v.startsWith('your-') ||
    v.startsWith('your_') ||
    /^\*+$/.test(v) ||
    /^x+$/.test(v) ||
    PLACEHOLDER_VALUES.has(v)
  );
}

function makePlaceholder(options) {
  const p = options?.placeholder;
  if (typeof p === 'function') return (type) => String(p(type));
  if (typeof p === 'string' && p.length > 0) return () => p;
  if (options?.consistentPlaceholders) {
    // Same value -> same numbered placeholder within one call, so a trace
    // stays readable ("[REDACTED:email:1] replied to [REDACTED:email:2]")
    // without revealing the values. Numbering is per type, in first-seen
    // order, and resets every call. The report still carries counts only.
    const seen = new Map();
    const counts = new Map();
    return (type, value) => {
      const key = `${type}\u0000${value ?? ''}`;
      if (!seen.has(key)) {
        const n = (counts.get(type) ?? 0) + 1;
        counts.set(type, n);
        seen.set(key, `[REDACTED:${type}:${n}]`);
      }
      return seen.get(key);
    };
  }
  return (type) => `[REDACTED:${type}]`;
}

function enabled(options, type) {
  if (type === 'ip-address' && options?.ips !== true && options?.types?.['ip-address'] !== true) {
    return false;
  }
  const t = options?.types;
  if (t && typeof t === 'object' && type in t) return t[type] !== false;
  return true;
}

/** Luhn checksum used to confirm a digit run really looks like a card. */
export function luhnCheck(digits) {
  const d = String(digits).replace(/\D/g, '');
  if (d.length < 13 || d.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = d.length - 1; i >= 0; i--) {
    let n = d.charCodeAt(i) - 48;
    if (double) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    double = !double;
  }
  return sum % 10 === 0;
}

/** ISO 13616 mod-97 check used to confirm an IBAN candidate. */
export function ibanCheck(value) {
  const s = String(value).replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(s)) return false;
  const rearranged = s.slice(4) + s.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch >= 'A' && ch <= 'Z' ? String(ch.charCodeAt(0) - 55) : ch;
    for (const digit of code) remainder = (remainder * 10 + (digit.charCodeAt(0) - 48)) % 97;
  }
  return remainder === 1;
}

/** Saudi national ID / iqama check: 10 digits, first digit 1 (citizen) or
 * 2 (resident), Luhn checksum over the whole number. Arabic-Indic digits
 * are accepted. This is a format check, not proof an ID was issued. */
export function saudiIdCheck(value) {
  const d = String(value)
    .replace(/[\u0660-\u0669]/g, (c) => String(c.charCodeAt(0) - 0x0660))
    .replace(/\D/g, '');
  if (!/^[12]\d{9}$/.test(d)) return false;
  let sum = 0;
  for (let i = 0; i < 10; i++) {
    let n = d.charCodeAt(i) - 48;
    if (i % 2 === 0) { n *= 2; if (n > 9) n -= 9; }
    sum += n;
  }
  return sum % 10 === 0;
}

const API_KEY_PATTERNS = [
  // Anthropic, OpenRouter, OpenAI-style (sk-…, sk-proj-…), DeepSeek, etc.
  /\bsk-ant-[A-Za-z0-9_-]{10,}\b/g,
  /\bsk-or-(?:v1-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b/g,
  // GitHub classic + fine-grained, GitLab
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{15,}\b/g,
  // AWS access key id, Google API key
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  // Slack, Hugging Face, Replicate, Groq, xAI, npm, SendGrid
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bhf_[A-Za-z0-9]{20,}\b/g,
  /\br8_[A-Za-z0-9]{20,}\b/g,
  /\bgsk_[A-Za-z0-9]{20,}\b/g,
  /\bxai-[A-Za-z0-9]{20,}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
];

// Ordered detectors. Order matters: broad containers (private-key blocks,
// Authorization headers, URLs with passwords) run before the specific
// patterns inside them, and IBAN runs before card/phone so its digit groups
// are not claimed by a looser detector. Each entry receives the current
// text and returns the rewritten text, calling `hit(type)` per redaction.
function detectors(options, placeholder, hit) {
  const list = [];

  if (enabled(options, 'private-key')) {
    list.push((text) =>
      text.replace(
        /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----/g,
        (m) => { hit('private-key'); return placeholder('private-key', m); },
      ));
  }

  if (enabled(options, 'url-credentials')) {
    // scheme://user:password@host — keep scheme, user, and host.
    list.push((text) =>
      text.replace(
        /\b([a-z][a-z0-9+.-]*:\/\/[^\s/:@]*):([^\s/@]+)@/gi,
        (m, prefix, password) => {
          if (isPlaceholderValue(password)) return m;
          hit('url-credentials');
          return `${prefix}:${placeholder('url-credentials', password)}@`;
        },
      ));
  }

  if (enabled(options, 'connection-string')) {
    // Semicolon-delimited key=value pairs (ADO.NET, Azure Storage/Service
    // Bus, ODBC): Server=db;User Id=app;Password=…; and
    // AccountName=x;AccountKey=…;EndpointSuffix=core.windows.net
    // Only the sensitive pair's value is redacted; the rest of the string
    // (server, database, user) stays readable for debugging. A pair counts
    // as a connection-string pair when a semicolon precedes it or another
    // pair follows it, so a lone `password = "…"` in code or config keeps
    // its secret-assignment classification. Azure-style keys
    // (AccountKey, SharedAccessKey/Signature, AccessKey) are specific
    // enough to redact even standing alone.
    const key = String.raw`(?:password|pwd|account[\s_-]?key|shared[\s_-]?access[\s_-]?(?:key|signature)|access[\s_-]?key|secret[\s_-]?key|client[\s_-]?secret|api[\s_-]?key|private[\s_-]?key)`;
    const rewrite = (m, name, sep, raw) => {
      const quote = raw.startsWith('"') || raw.startsWith("'") ? raw[0] : '';
      const value = (quote ? raw.slice(1, -1) : raw).trim();
      if (!value || isPlaceholderValue(value)) return m;
      hit('connection-string');
      return `${name}${sep}${quote}${placeholder('connection-string', value)}${quote}`;
    };
    list.push((text) => {
      let out = text;
      // Pair followed by another pair: the value may contain spaces
      // (Password=my pass phrase;Database=…) because the semicolon bounds it.
      out = out.replace(
        new RegExp(String.raw`\b(${key})(\s*=\s*)("[^"]*"|'[^']*'|[^;\n"']+?)(?=\s*;\s*[A-Za-z][A-Za-z0-9 ]*=)`, 'gi'),
        rewrite,
      );
      // Pair preceded by a semicolon (including the last pair): single
      // token or quoted value, so trailing prose is never swallowed.
      out = out.replace(
        new RegExp(String.raw`(?<=;\s*)(${key})(\s*=\s*)("[^"]*"|'[^']*'|[^\s;"',}]+)`, 'gi'),
        rewrite,
      );
      // Azure-style keys standing alone.
      out = out.replace(
        /\b(account[\s_-]?key|shared[\s_-]?access[\s_-]?(?:key|signature)|access[\s_-]?key)(\s*=\s*)("[^"]*"|'[^']*'|[^\s;"',}]+)/gi,
        rewrite,
      );
      return out;
    });
  }

  if (enabled(options, 'url-query-secret')) {
    // Sensitive query/fragment parameters: signed URLs (X-Amz-Signature,
    // sig), OAuth redirects (#access_token=…), and API calls carrying
    // ?api_key=… / ?key=… / ?token=…. The value is bounded by &, #, or
    // whitespace so neighbouring parameters (page=2, sort=name) survive —
    // unlike a bare assignment match, which would swallow the rest of the
    // query string. Parameter names are matched whole: ?monkey= and
    // ?sort_key= are not secrets and are left alone.
    const param = String.raw`(?:x-amz-signature|x-amz-security-token|x-goog-signature|sharedaccesssignature|sharedaccesskey|accountkey|api[-_]?key|access[-_]?token|refresh[-_]?token|auth[-_]?token|id[-_]?token|session[-_]?token|client[-_]?secret|private[-_]?key|password|passwd|secret|signature|token|auth|pwd|sig|key)`;
    list.push((text) =>
      text.replace(
        new RegExp(String.raw`([?&#]${param}=)([^&#\s"'<>\])}]+)`, 'gi'),
        (m, prefix, value) => {
          let decoded = value;
          try { decoded = decodeURIComponent(value); } catch { /* keep raw */ }
          if (isPlaceholderValue(decoded)) return m;
          hit('url-query-secret');
          return `${prefix}${placeholder('url-query-secret', value)}`;
        },
      ));
  }

  if (enabled(options, 'bearer-token')) {
    list.push((text) =>
      text.replace(/\bBearer\s+([A-Za-z0-9._~+/=-]{8,})/g, (m, token) => {
        if (isPlaceholderValue(token)) return m;
        hit('bearer-token');
        return `Bearer ${placeholder('bearer-token', token)}`;
      }));
  }

  if (enabled(options, 'basic-auth')) {
    list.push((text) =>
      text.replace(/\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})/g, (m, token) => {
        if (isPlaceholderValue(token)) return m;
        hit('basic-auth');
        return `Basic ${placeholder('basic-auth', token)}`;
      }));
  }

  if (enabled(options, 'jwt')) {
    list.push((text) =>
      text.replace(
        /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
        (m) => { hit('jwt'); return placeholder('jwt', m); },
      ));
  }

  if (enabled(options, 'api-key')) {
    list.push((text) => {
      let out = text;
      for (const pattern of API_KEY_PATTERNS) {
        out = out.replace(pattern, (m) => { hit('api-key'); return placeholder('api-key', m); });
      }
      return out;
    });
  }

  if (enabled(options, 'secret-assignment')) {
    // api_key = "…", "password": "…", token: … — value only, key preserved.
    // The value stops at ; and & so a placeholder inside a connection
    // string or query string is never swallowed with its neighbours.
    list.push((text) =>
      text.replace(
        /\b(api[_-]?key|apikey|client[_-]?secret|secret|password|passwd|pwd|access[_-]?token|refresh[_-]?token|auth[_-]?token)\b(["']?\s*[:=]\s*)(["']?)([^\s"',}\];&]{4,})\3/gi,
        (m, key, sep, quote, value) => {
          if (isPlaceholderValue(value)) return m;
          hit('secret-assignment');
          return `${key}${sep}${quote}${placeholder('secret-assignment', value)}${quote}`;
        },
      ));
  }

  if (enabled(options, 'email')) {
    list.push((text) =>
      text.replace(
        /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
        (m) => { hit('email'); return placeholder('email', m.toLowerCase()); },
      ));
  }

  if (enabled(options, 'iban')) {
    list.push((text) =>
      text.replace(
        /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b/g,
        (m) => {
          if (!ibanCheck(m)) return m;
          hit('iban');
          return placeholder('iban', m.replace(/[\s-]/g, '').toUpperCase());
        },
      ));
  }

  if (enabled(options, 'credit-card')) {
    list.push((text) =>
      text.replace(/\b(?:\d[ -]?){12,18}\d\b/g, (m) => {
        const digits = m.replace(/\D/g, '');
        if (!luhnCheck(digits)) return m;
        hit('credit-card');
        return placeholder('credit-card', digits);
      }));
  }

  if (enabled(options, 'saudi-id')) {
    // 10 digits starting 1/2 with a valid Luhn checksum, Western or
    // Arabic-Indic digits. The checksum keeps most order/reference
    // numbers untouched; disable via types: { 'saudi-id': false } if
    // your traces carry look-alike identifiers.
    list.push((text) =>
      text.replace(/\b[12]\d{9}\b|[\u0661\u0662][\u0660-\u0669]{9}/g, (m) => {
        if (!saudiIdCheck(m)) return m;
        hit('saudi-id');
        return placeholder('saudi-id', m);
      }));
  }

  if (enabled(options, 'phone')) {
    list.push((text) => {
      let out = text;
      // Saudi mobile: +966 / 00966 / 966 / 05… forms, optional grouping.
      out = out.replace(
        /(?:\+966|00966|(?<!\d)966)[\s-]?5\d(?:[\s-]?\d){7}\b|\b05\d(?:[\s-]?\d){7}\b/g,
        (m) => { hit('phone'); return placeholder('phone', m.replace(/\D/g, '')); },
      );
      // International: leading + and 8–15 digits total (E.164 bounds).
      out = out.replace(
        /\+\d{1,3}(?:[\s().-]\d{2,4}){2,4}\b|\+\d{8,15}\b/g,
        (m) => {
          const digits = m.replace(/\D/g, '');
          if (digits.length < 8 || digits.length > 15) return m;
          hit('phone');
          return placeholder('phone', digits);
        },
      );
      return out;
    });
  }

  if (enabled(options, 'ip-address')) {
    list.push((text) => {
      let out = text.replace(
        /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
        (m) => { hit('ip-address'); return placeholder('ip-address', m); },
      );
      out = out.replace(
        /\b(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}\b|\b(?:[0-9A-Fa-f]{1,4}:){1,7}:[0-9A-Fa-f]{1,4}\b/g,
        (m) => { hit('ip-address'); return placeholder('ip-address', m); },
      );
      return out;
    });
  }

  // Caller-supplied patterns run last so built-ins claim their matches first.
  for (const custom of options?.customPatterns ?? []) {
    if (!custom || !(custom.pattern instanceof RegExp)) {
      throw new TypeError('customPatterns entries need { type, pattern: RegExp }');
    }
    const type = String(custom.type || 'custom');
    const flags = custom.pattern.flags.includes('g')
      ? custom.pattern.flags
      : custom.pattern.flags + 'g';
    const pattern = new RegExp(custom.pattern.source, flags);
    list.push((text) =>
      text.replace(pattern, (m) => { hit(type); return placeholder(type, m); }));
  }

  return list;
}

function newCounter() {
  const byType = {};
  let total = 0;
  return {
    hit(type) {
      byType[type] = (byType[type] ?? 0) + 1;
      total += 1;
    },
    report() {
      const sorted = {};
      for (const key of Object.keys(byType).sort()) sorted[key] = byType[key];
      return { total, clean: total === 0, byType: sorted };
    },
  };
}

function redactString(text, options, placeholder, counter) {
  let out = text;
  for (const run of detectors(options, placeholder, counter.hit)) out = run(out);
  return out;
}

/**
 * Redact secrets/PII from a plain-text string.
 * Returns { text, report } where report is { total, clean, byType }.
 */
export function redactText(text, options = {}) {
  const counter = newCounter();
  const out = redactString(String(text ?? ''), options, makePlaceholder(options), counter);
  return { text: out, report: counter.report() };
}

/** Scan text without returning it: counts and types only. */
export function scanText(text, options = {}) {
  return redactText(text, options).report;
}

const SENSITIVE_KEY =
  /(^|[_-])(api[_-]?key|apikey|client[_-]?secret|secret|password|passwd|pwd|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|token|authorization|cookie|credentials?|private[_-]?key)([_-]|$)/i;
// LLM usage fields must survive: prompt_tokens, max_tokens, token_count, …
const USAGE_KEY = /(count|usage|max|limit|budget|total|prompt|completion|cached|reasoning)/i;

function isSensitiveKey(key, options) {
  if (options?.sensitiveKeys === false) return false;
  const extra = options?.sensitiveKeys;
  if (Array.isArray(extra) && extra.some((k) => String(k).toLowerCase() === key.toLowerCase())) {
    return true;
  }
  if (USAGE_KEY.test(key)) return false;
  return SENSITIVE_KEY.test(key);
}

function redactAny(value, options, placeholder, counter, keyIsSensitive) {
  if (typeof value === 'string') {
    const out = redactString(value, options, placeholder, counter);
    if (keyIsSensitive && out === value && value.trim() !== '' && !isPlaceholderValue(value)) {
      counter.hit('sensitive-field');
      return placeholder('sensitive-field', typeof value === 'string' ? value : JSON.stringify(value));
    }
    return out;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    if (keyIsSensitive) {
      counter.hit('sensitive-field');
      return placeholder('sensitive-field', typeof value === 'string' ? value : JSON.stringify(value));
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactAny(item, options, placeholder, counter, false));
  }
  if (value && typeof value === 'object') {
    if (keyIsSensitive) {
      counter.hit('sensitive-field');
      return placeholder('sensitive-field', typeof value === 'string' ? value : JSON.stringify(value));
    }
    const out = {};
    for (const [key, val] of Object.entries(value)) {
      // Keys are strings too (an email can be a key); redact, de-collide.
      let newKey = redactString(key, options, placeholder, counter);
      if (newKey in out) {
        let n = 2;
        while (`${newKey}#${n}` in out) n += 1;
        newKey = `${newKey}#${n}`;
      }
      out[newKey] = redactAny(val, options, placeholder, counter, isSensitiveKey(key, options));
    }
    return out;
  }
  return value; // null / undefined pass through
}

/**
 * Deep-redact a parsed JSON value. Structure, key order, and non-string
 * scalars are preserved; the input is not mutated. Values under sensitive
 * keys (api_key, authorization, password, …) are redacted whole even when
 * they match no known pattern — but usage fields (prompt_tokens, …) are not.
 */
export function redactValue(value, options = {}) {
  const counter = newCounter();
  const out = redactAny(value, options, makePlaceholder(options), counter, false);
  return { value: out, report: counter.report() };
}

/** Scan a parsed JSON value: counts and types only. */
export function scanValue(value, options = {}) {
  return redactValue(value, options).report;
}

function tryParseJson(text) {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false };
  }
}

function detectFormat(input) {
  const trimmed = input.trim();
  if (trimmed === '') return 'text';
  if (tryParseJson(trimmed).ok) return 'json';
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim() !== '');
  if (lines.length >= 2 && lines.every((l) => tryParseJson(l.trim()).ok)) return 'jsonl';
  return 'text';
}

/**
 * Redact a whole trace in any supported shape.
 * options.format: 'auto' (default) | 'json' | 'jsonl' | 'text'
 * options.indent: JSON indent (default: 2, or 0 when input is one line)
 * Returns { output, format, report, value } — `output` is always a string
 * ready to write; `value` is the redacted parsed value for json (object),
 * jsonl (array of line values), or the redacted string for text.
 * Malformed json/jsonl input falls back to text redaction rather than
 * failing, so a broken trace is still made safe to share.
 */
export function redactTrace(input, options = {}) {
  const text = String(input ?? '');
  let format = options.format ?? 'auto';
  if (!['auto', 'json', 'jsonl', 'text'].includes(format)) {
    throw new TypeError(`unknown format: ${format} (expected auto|json|jsonl|text)`);
  }
  if (format === 'auto') format = detectFormat(text);

  if (format === 'json') {
    const parsed = tryParseJson(text.trim());
    if (parsed.ok) {
      const { value, report } = redactValue(parsed.value, options);
      const indent = options.indent ?? (text.trim().includes('\n') ? 2 : 0);
      const output = JSON.stringify(value, null, indent);
      return { output: text.endsWith('\n') ? output + '\n' : output, format, report, value };
    }
    format = 'text'; // fall through: still redact, never throw on bad traces
  }

  if (format === 'jsonl') {
    const counter = newCounter();
    const placeholder = makePlaceholder(options);
    const values = [];
    let allParsed = true;
    const outLines = text.split(/\r?\n/).map((line) => {
      if (line.trim() === '') return line;
      const parsed = tryParseJson(line.trim());
      if (!parsed.ok) {
        allParsed = false;
        const redacted = redactString(line, options, placeholder, counter);
        values.push(redacted);
        return redacted;
      }
      const value = redactAny(parsed.value, options, placeholder, counter, false);
      values.push(value);
      return JSON.stringify(value);
    });
    return {
      output: outLines.join('\n'),
      format: allParsed ? 'jsonl' : 'jsonl',
      report: counter.report(),
      value: values,
    };
  }

  const { text: output, report } = redactText(text, options);
  return { output, format: 'text', report, value: output };
}

/** Scan a whole trace (any format): counts and types only. */
export function scanTrace(input, options = {}) {
  return redactTrace(input, options).report;
}

export default redactTrace;
