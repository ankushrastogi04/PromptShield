import { DetectionResult, DetectionRule } from './types';
import { DetectionType, RiskLevel } from '../utils/constants';
import { tryDecodeBase64 } from '../utils/helpers';

import { rules as cloudCredentialRules } from './rules/cloudCredentials';
import { rules as aiApiKeyRules } from './rules/aiApiKeys';
import { rules as infrastructureRules } from './rules/infrastructure';
import { rules as piiRules } from './rules/pii';

/** Combined rule set used to check decoded / reassembled content. */
const allRules: DetectionRule[] = [
  ...cloudCredentialRules,
  ...aiApiKeyRules,
  ...infrastructureRules,
  ...piiRules,
];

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
 * Test a decoded / reassembled string against every detection rule
 * and return matches anchored to the original position in the source text.
 */
function matchAgainstRules(
  decoded: string,
  sourceIndex: number,
  sourceLength: number,
  sourceLine: number,
  evasionLabel: string,
): DetectionResult[] {
  const results: DetectionResult[] = [];

  for (const rule of allRules) {
    const flags = rule.pattern.flags.includes('g')
      ? rule.pattern.flags
      : rule.pattern.flags + 'g';
    const regex = new RegExp(rule.pattern.source, flags);

    let m: RegExpExecArray | null;
    while ((m = regex.exec(decoded)) !== null) {
      results.push({
        type: rule.type,
        match: m[0],
        confidence: Math.min(rule.confidence + 0.1, 1), // slight boost for evasion
        riskLevel: rule.riskLevel,
        position: {
          start: sourceIndex,
          end: sourceIndex + sourceLength,
          line: sourceLine,
        },
        description: `${rule.description} (detected via ${evasionLabel})`,
        contextScore: 0,
        isFalsePositiveCandidate: false,
      });

      if (m[0].length === 0) {
        regex.lastIndex++;
      }
    }
  }

  return results;
}

// ---------------------------------------------------------------------------
// Base64 evasion
// ---------------------------------------------------------------------------

/**
 * Regex that matches standalone base64 strings (at least 20 characters)
 * that are likely to be intentionally encoded secrets.
 */
const BASE64_PATTERN = /(?:['"`])([A-Za-z0-9+/]{20,}={0,3})(?:['"`])/g;

/**
 * Find base64-encoded strings, decode them, and check the decoded content
 * against all detection rules.
 */
function scanBase64Evasion(text: string): DetectionResult[] {
  const results: DetectionResult[] = [];
  const regex = new RegExp(BASE64_PATTERN.source, BASE64_PATTERN.flags);

  let m: RegExpExecArray | null;
  while ((m = regex.exec(text)) !== null) {
    const encoded = m[1];
    const decoded = tryDecodeBase64(encoded);
    if (decoded === null) {
      continue;
    }

    const sourceIndex = m.index;
    const sourceLine = getLineNumber(text, sourceIndex);
    const matchResults = matchAgainstRules(
      decoded,
      sourceIndex,
      m[0].length,
      sourceLine,
      'base64 decoding',
    );
    results.push(...matchResults);
  }

  return results;
}

// ---------------------------------------------------------------------------
// String concatenation evasion
// ---------------------------------------------------------------------------

/**
 * Matches string concatenation patterns that may assemble secrets at runtime.
 *
 * Examples:
 *   "AKIA" + "1234ABCD" + "WXYZ5678"
 *   'sk-' + 'proj-' + 'abc123...'
 */
const CONCAT_PATTERN =
  /(?:['"`])([A-Za-z0-9+/=_-]+)(?:['"`])\s*\+\s*(?:['"`])([A-Za-z0-9+/=_-]+)(?:['"`])(?:\s*\+\s*(?:['"`])([A-Za-z0-9+/=_-]+)(?:['"`]))*/g;

/**
 * Detect secrets assembled through string concatenation.
 */
function scanConcatenationEvasion(text: string): DetectionResult[] {
  const results: DetectionResult[] = [];
  const regex = new RegExp(CONCAT_PATTERN.source, CONCAT_PATTERN.flags);

  let m: RegExpExecArray | null;
  while ((m = regex.exec(text)) !== null) {
    // Reassemble the concatenated fragments.
    const fullMatch = m[0];
    const parts = fullMatch.match(/['"`]([A-Za-z0-9+/=_-]+)['"`]/g);
    if (!parts || parts.length < 2) {
      continue;
    }

    const assembled = parts
      .map(p => p.slice(1, -1)) // strip quotes
      .join('');

    if (assembled.length < 8) {
      continue;
    }

    const sourceIndex = m.index;
    const sourceLine = getLineNumber(text, sourceIndex);
    const matchResults = matchAgainstRules(
      assembled,
      sourceIndex,
      fullMatch.length,
      sourceLine,
      'string concatenation',
    );
    results.push(...matchResults);
  }

  return results;
}

// ---------------------------------------------------------------------------
// Env fallback evasion
// ---------------------------------------------------------------------------

/**
 * Matches environment-variable fallback patterns where a real secret may
 * appear as the default value.
 *
 * Examples:
 *   process.env.API_KEY || "sk-real-secret"
 *   os.environ.get("SECRET", "actual_secret")
 *   ENV.fetch("KEY", "fallback")
 */
const ENV_FALLBACK_PATTERNS = [
  // JavaScript / TypeScript: process.env.X || "value"
  /process\.env\.\w+\s*\|\|\s*['"`]([^'"`\n]+)['"`]/g,
  // JavaScript / TypeScript: process.env.X ?? "value"
  /process\.env\.\w+\s*\?\?\s*['"`]([^'"`\n]+)['"`]/g,
  // Python: os.environ.get("X", "value")
  /os\.environ\.get\(\s*['"`][^'"`]*['"`]\s*,\s*['"`]([^'"`\n]+)['"`]\s*\)/g,
  // Python: os.getenv("X", "value")
  /os\.getenv\(\s*['"`][^'"`]*['"`]\s*,\s*['"`]([^'"`\n]+)['"`]\s*\)/g,
  // Ruby: ENV.fetch("X", "value") or ENV["X"] || "value"
  /ENV\.fetch\(\s*['"`][^'"`]*['"`]\s*,\s*['"`]([^'"`\n]+)['"`]\s*\)/g,
  /ENV\[['"`][^'"`]*['"`]\]\s*\|\|\s*['"`]([^'"`\n]+)['"`]/g,
];

/**
 * Detect secrets leaked through environment-variable fallback values.
 */
function scanEnvFallbackEvasion(text: string): DetectionResult[] {
  const results: DetectionResult[] = [];

  for (const pattern of ENV_FALLBACK_PATTERNS) {
    const regex = new RegExp(pattern.source, pattern.flags);

    let m: RegExpExecArray | null;
    while ((m = regex.exec(text)) !== null) {
      const fallbackValue = m[1];
      if (!fallbackValue || fallbackValue.length < 4) {
        continue;
      }

      const sourceIndex = m.index;
      const sourceLine = getLineNumber(text, sourceIndex);
      const matchResults = matchAgainstRules(
        fallbackValue,
        sourceIndex,
        m[0].length,
        sourceLine,
        'env fallback pattern',
      );
      results.push(...matchResults);
    }
  }

  return results;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Scan text for secrets that are obfuscated through common evasion
 * techniques: base64 encoding, string concatenation, and environment-
 * variable fallback defaults.
 */
export function scanForEvasion(text: string): DetectionResult[] {
  return [
    ...scanBase64Evasion(text),
    ...scanConcatenationEvasion(text),
    ...scanEnvFallbackEvasion(text),
  ];
}
