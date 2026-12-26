export type RedactionType =
  | 'private-key'
  | 'url-credentials'
  | 'connection-string'
  | 'url-query-secret'
  | 'bearer-token'
  | 'basic-auth'
  | 'jwt'
  | 'api-key'
  | 'secret-assignment'
  | 'sensitive-field'
  | 'email'
  | 'iban'
  | 'credit-card'
  | 'saudi-id'
  | 'phone'
  | 'ip-address'
  | (string & {});

export interface Report {
  /** Total number of redactions. */
  total: number;
  /** True when nothing was found. */
  clean: boolean;
  /** Counts per type. Never contains matched values. */
  byType: Record<string, number>;
}

export interface CustomPattern {
  type: string;
  pattern: RegExp;
}

export interface RedactOptions {
  /** Fixed placeholder string, or a function of the redaction type. Default: `[REDACTED:<type>]`. */
  placeholder?: string | ((type: RedactionType) => string);
  /** Per-type on/off switches, e.g. `{ email: false }`. */
  types?: Partial<Record<RedactionType, boolean>>;
  /** Also redact IP addresses. Default: false. */
  ips?: boolean;
  /** Number default placeholders per distinct value (`[REDACTED:email:1]`), same value → same placeholder within one call. Default: false. */
  consistentPlaceholders?: boolean;
  /**
   * Redact values under sensitive keys (api_key, authorization, password, …)
   * whole. `false` disables; an array adds extra key names. Default: true.
   * Usage fields (prompt_tokens, max_tokens, …) are never treated as sensitive.
   */
  sensitiveKeys?: boolean | string[];
  /** Extra caller-supplied patterns, applied after the built-ins. */
  customPatterns?: CustomPattern[];
}

export interface TraceOptions extends RedactOptions {
  format?: 'auto' | 'json' | 'jsonl' | 'text';
  /** JSON indent. Default: 2, or 0 when the input is a single line. */
  indent?: number;
}

export const TYPES: RedactionType[];

export function redactText(text: string, options?: RedactOptions): { text: string; report: Report };
export function scanText(text: string, options?: RedactOptions): Report;
export function redactValue<T>(value: T, options?: RedactOptions): { value: T; report: Report };
export function scanValue(value: unknown, options?: RedactOptions): Report;
export function redactTrace(
  input: string,
  options?: TraceOptions,
): { output: string; format: 'json' | 'jsonl' | 'text'; report: Report; value: unknown };
export function scanTrace(input: string, options?: TraceOptions): Report;
export function luhnCheck(digits: string): boolean;
export function ibanCheck(value: string): boolean;
export function saudiIdCheck(value: string): boolean;

export default redactTrace;
