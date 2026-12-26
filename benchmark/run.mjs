// Reproducible benchmark: every labeled case in cases.json is redacted and
// checked — positives must redact the named type, near-misses must stay
// completely clean. Usage: node benchmark/run.mjs [--write]
import { readFileSync, writeFileSync } from 'node:fs';
import { redactText } from '../src/index.js';

const { cases } = JSON.parse(readFileSync(new URL('./cases.json', import.meta.url), 'utf8'));
let tp = 0, tn = 0, fp = 0, fn = 0;
const misses = [];
const start = performance.now();
for (const c of cases) {
  const { report } = redactText(c.input, c.options ?? {});
  const found = (report.byType[c.type] ?? 0) > 0;
  const correct = c.expectRedacted ? found : report.total === 0;
  if (!correct) misses.push(c.id);
  if (c.expectRedacted && found) tp += 1;
  else if (c.expectRedacted) fn += 1;
  else if (report.total === 0) tn += 1;
  else fp += 1;
}
const ms = performance.now() - start;
const precision = tp + fp ? tp / (tp + fp) : 1;
const recall = tp + fn ? tp / (tp + fn) : 1;
const results = {
  cases: cases.length, truePositives: tp, trueNegatives: tn,
  falsePositives: fp, falseNegatives: fn,
  precision, recall, f1: precision + recall ? (2 * precision * recall) / (precision + recall) : 0,
  misses,
};
console.log(`${cases.length} cases · precision ${precision.toFixed(4)} · recall ${recall.toFixed(4)} · F1 ${results.f1.toFixed(4)} · FP ${fp} · FN ${fn} · ${ms.toFixed(1)} ms total`);
if (misses.length) console.log('misses:', misses.join(', '));
if (process.argv.includes('--write')) {
  writeFileSync(new URL('./results.json', import.meta.url), JSON.stringify(results, null, 2) + '\n');
}
process.exit(misses.length ? 1 : 0);
