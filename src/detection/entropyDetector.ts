import { DetectionResult } from './types';
import { DetectionType, RiskLevel } from '../utils/constants';
import { calculateEntropy } from '../utils/entropy';

/** Minimum token length to consider for entropy analysis. */
const MIN_TOKEN_LENGTH = 16;

/** Entropy threshold in bits per character. */
const ENTROPY_THRESHOLD = 4.5;

/** High-confidence entropy threshold used to boost the confidence score. */
const HIGH_ENTROPY_THRESHOLD = 5.5;

/**
 * Common language keywords and constructs that should not be flagged
 * even when they happen to exceed the entropy threshold.
 */
const CODE_KEYWORDS = new Set([
  // JavaScript / TypeScript
  'abstract', 'arguments', 'async', 'await', 'boolean', 'break', 'case',
  'catch', 'class', 'const', 'constructor', 'continue', 'debugger',
  'declare', 'default', 'delete', 'do', 'else', 'enum', 'export',
  'extends', 'false', 'finally', 'for', 'from', 'function', 'get',
  'if', 'implements', 'import', 'in', 'instanceof', 'interface', 'let',
  'module', 'namespace', 'new', 'null', 'of', 'package', 'private',
  'protected', 'public', 'readonly', 'require', 'return', 'set',
  'static', 'super', 'switch', 'this', 'throw', 'true', 'try',
  'type', 'typeof', 'undefined', 'var', 'void', 'while', 'with',
  'yield',
  // Python
  'import', 'from', 'class', 'def', 'return', 'lambda', 'global',
  'nonlocal', 'assert', 'raise', 'except', 'finally', 'pass', 'elif',
  // Common identifiers that look random but aren't secrets
  'node_modules', 'use_strict', 'sourcemappingurl', 'string', 'number',
  'object', 'symbol', 'bigint',
]);

/**
 * Returns true when the token is obviously a code construct and should
 * be skipped regardless of its entropy.
 */
function isCodeToken(token: string): boolean {
  const lower = token.toLowerCase();
  if (CODE_KEYWORDS.has(lower)) {
    return true;
  }

  // Skip tokens that look like import paths or package names
  // e.g. @angular/core, some-long-package-name
  if (/^@?[a-z][a-z0-9-]*\/[a-z][a-z0-9-/]*$/i.test(token)) {
    return true;
  }

  // Skip typical camelCase or snake_case identifiers with no digits mixed in
  // (high-entropy secrets almost always contain digits + mixed case)
  if (/^[a-z]+(_[a-z]+){3,}$/.test(token)) {
    return true;
  }

  return false;
}

/**
 * Tokenise input text into candidate strings for entropy analysis.
 *
 * Extracts:
 * - Quoted strings (single, double, backtick)
 * - Assignment right-hand-side values (`= value`, `: value`)
 * - Whitespace-delimited words
 */
function tokenize(text: string): Array<{ value: string; index: number }> {
  const tokens: Array<{ value: string; index: number }> = [];
  const seen = new Set<string>();

  // 1. Quoted strings
  const quotedPattern = /(?:["'`])([^"'`\n]{16,})(?:["'`])/g;
  let m: RegExpExecArray | null;
  while ((m = quotedPattern.exec(text)) !== null) {
    const val = m[1];
    const key = `${m.index}:${val}`;
    if (!seen.has(key)) {
      seen.add(key);
      tokens.push({ value: val, index: m.index + 1 }); // +1 to skip opening quote
    }
  }

  // 2. Assignment values: `= <value>` or `: <value>`
  const assignPattern = /[=:]\s*["'`]?([A-Za-z0-9+/=_-]{16,})["'`]?/g;
  while ((m = assignPattern.exec(text)) !== null) {
    const val = m[1];
    const idx = m.index + m[0].indexOf(val);
    const key = `${idx}:${val}`;
    if (!seen.has(key)) {
      seen.add(key);
      tokens.push({ value: val, index: idx });
    }
  }

  // 3. Whitespace-delimited words
  const wordPattern = /\S+/g;
  while ((m = wordPattern.exec(text)) !== null) {
    const val = m[0];
    const key = `${m.index}:${val}`;
    if (val.length >= MIN_TOKEN_LENGTH && !seen.has(key)) {
      seen.add(key);
      tokens.push({ value: val, index: m.index });
    }
  }

  return tokens;
}

/**
 * Calculate the 1-based line number for a character offset.
 */
function getLineNumber(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text[i] === '\n') {
      line++;
    }
  }
  return line;
}

/**
 * Scan text for high-entropy tokens that may be embedded secrets.
 *
 * Tokens shorter than 16 characters or matching common code keywords
 * are ignored. Results are assigned `DetectionType.BASE64_SECRET` and
 * `RiskLevel.MEDIUM` with a confidence score scaled by entropy.
 */
export function scanWithEntropy(text: string): DetectionResult[] {
  const results: DetectionResult[] = [];
  const tokens = tokenize(text);

  for (const { value, index } of tokens) {
    if (value.length < MIN_TOKEN_LENGTH) {
      continue;
    }

    if (isCodeToken(value)) {
      continue;
    }

    const entropy = calculateEntropy(value);
    if (entropy <= ENTROPY_THRESHOLD) {
      continue;
    }

    // Scale confidence based on how far above the threshold entropy is.
    // Range: 0.4 (just above threshold) to 0.85 (very high entropy).
    let confidence: number;
    if (entropy >= HIGH_ENTROPY_THRESHOLD) {
      confidence = 0.85;
    } else {
      const range = HIGH_ENTROPY_THRESHOLD - ENTROPY_THRESHOLD;
      const ratio = (entropy - ENTROPY_THRESHOLD) / range;
      confidence = 0.4 + ratio * 0.35;
    }

    const line = getLineNumber(text, index);

    results.push({
      type: DetectionType.BASE64_SECRET,
      match: value,
      confidence,
      riskLevel: RiskLevel.MEDIUM,
      position: { start: index, end: index + value.length, line },
      description: `High-entropy string detected (${entropy.toFixed(2)} bits/char) — possible embedded secret`,
      contextScore: 0,
      isFalsePositiveCandidate: false,
    });
  }

  return results;
}
