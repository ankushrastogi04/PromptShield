import { DetectionResult } from '../detection/types';
import { isHighEntropy } from '../utils/entropy';
import { isPlaceholder } from '../utils/helpers';

// ---------------------------------------------------------------------------
// File context
// ---------------------------------------------------------------------------

export interface FileContext {
  isTestFile: boolean;
  isDocFile: boolean;
  isConfigFile: boolean;
  fileName: string;
}

/** Patterns that identify test files. */
const TEST_INDICATORS = ['.test.', '.spec.', '__tests__', '_test.', '.tests.'];

/** Extensions that identify documentation files. */
const DOC_EXTENSIONS = ['.md', '.mdx', '.rst', '.adoc', '.txt'];

/** Patterns that identify config files. */
const CONFIG_INDICATORS = ['.env', 'config.', '.rc', '.cfg', '.ini', '.conf', '.toml', '.yaml', '.yml'];

/**
 * Analyze a file path and return contextual metadata that influences
 * how detection results are scored.
 */
export function analyzeFileContext(filePath: string): FileContext {
  const lower = filePath.toLowerCase();
  const segments = lower.split(/[/\\]/);
  const fileName = segments[segments.length - 1] || lower;

  const isTestFile =
    TEST_INDICATORS.some(p => lower.includes(p)) ||
    segments.includes('__tests__') ||
    segments.includes('test') ||
    segments.includes('tests');

  const isDocFile =
    DOC_EXTENSIONS.some(ext => fileName.endsWith(ext)) ||
    fileName.startsWith('readme') ||
    fileName.startsWith('changelog') ||
    fileName.startsWith('license');

  const isConfigFile = CONFIG_INDICATORS.some(p => fileName.includes(p));

  return { isTestFile, isDocFile, isConfigFile, fileName };
}

// ---------------------------------------------------------------------------
// Comment detection
// ---------------------------------------------------------------------------

/**
 * Determine whether a character position falls inside a comment in the
 * surrounding source text.
 *
 * Handles:
 * - Single-line comments:  // ...  and  # ...
 * - Multi-line comments:   /* ... *​/
 */
function isInComment(text: string, position: { start: number; end: number }): boolean {
  // Check single-line comment: walk backward from `start` to the
  // beginning of the line and look for `//` or `#`.
  let lineStart = position.start;
  while (lineStart > 0 && text[lineStart - 1] !== '\n') {
    lineStart--;
  }
  const linePrefix = text.substring(lineStart, position.start);
  if (/\/\//.test(linePrefix) || /^\s*#/.test(linePrefix)) {
    return true;
  }

  // Check block comment: search backwards from `start` for the nearest
  // `/*` that has no matching `*/` before our position.
  const textBefore = text.substring(0, position.start);
  const lastBlockOpen = textBefore.lastIndexOf('/*');
  if (lastBlockOpen !== -1) {
    const lastBlockClose = textBefore.lastIndexOf('*/');
    if (lastBlockClose < lastBlockOpen) {
      // We are inside an unclosed block comment.
      return true;
    }
  }

  return false;
}

// ---------------------------------------------------------------------------
// Keyword proximity
// ---------------------------------------------------------------------------

/** Keywords whose proximity to a match increases confidence. */
const SENSITIVE_KEYWORDS = [
  'key', 'secret', 'token', 'password', 'passwd', 'pwd',
  'credential', 'auth', 'api_key', 'apikey', 'api-key',
  'access_key', 'private_key', 'private-key',
];

/**
 * Return true if the text surrounding a match position (within
 * `radius` characters) contains any of the sensitive keywords.
 */
function hasNearbyKeyword(text: string, position: { start: number; end: number }, radius = 80): boolean {
  const contextStart = Math.max(0, position.start - radius);
  const contextEnd = Math.min(text.length, position.end + radius);
  const nearby = text.substring(contextStart, contextEnd).toLowerCase();
  return SENSITIVE_KEYWORDS.some(kw => nearby.includes(kw));
}

/**
 * Return true if a nearby variable name strongly matches the detection type.
 * Checks for keywords like "key", "secret", "token", "password" within
 * a narrow window around the match.
 */
function variableNameMatchesType(
  text: string,
  position: { start: number; end: number },
): boolean {
  const windowStart = Math.max(0, position.start - 40);
  const windowEnd = Math.min(text.length, position.end + 10);
  const window = text.substring(windowStart, position.start).toLowerCase();

  // Look for assignment-style patterns: `variable_name = ...`
  const assignMatch = /(\w+)\s*[=:]\s*$/.exec(window);
  if (assignMatch) {
    const varName = assignMatch[1];
    return SENSITIVE_KEYWORDS.some(kw => varName.includes(kw));
  }

  // Also check the broader window for any keyword presence.
  return SENSITIVE_KEYWORDS.some(kw => window.includes(kw));
}

// ---------------------------------------------------------------------------
// Context modifiers
// ---------------------------------------------------------------------------

/** Clamp a value to the [min, max] range. */
function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

/**
 * Apply contextual modifiers to detection results. Each modifier adjusts
 * the confidence score up or down based on heuristic signals from the
 * file metadata and surrounding source text.
 *
 * Modifiers:
 * | Signal                     | Adjustment |
 * |----------------------------|------------|
 * | In test file               |    -0.3    |
 * | In comment                 |    -0.2    |
 * | In README / doc file       |    -0.4    |
 * | Variable name matches type |    +0.3    |
 * | Near sensitive keyword     |    +0.2    |
 * | High entropy               |    +0.2    |
 * | Looks like placeholder     |    -0.8    |
 *
 * After adjustment, confidence is clamped to [0, 1].
 * Results with adjusted confidence < 0.4 are marked as
 * `isFalsePositiveCandidate = true`.
 *
 * The returned array is a new array of cloned results; the originals
 * are not mutated.
 */
export function applyContextModifiers(
  results: DetectionResult[],
  fileContext: FileContext,
  surroundingText: string,
): DetectionResult[] {
  return results.map(result => {
    // Clone to avoid mutating the original.
    const adjusted: DetectionResult = {
      ...result,
      position: { ...result.position },
    };

    let totalModifier = 0;

    // --- Negative modifiers (reduce confidence) ---

    if (fileContext.isTestFile) {
      totalModifier -= 0.3;
    }

    if (isInComment(surroundingText, result.position)) {
      totalModifier -= 0.2;
    }

    if (fileContext.isDocFile) {
      totalModifier -= 0.4;
    }

    if (isPlaceholder(result.match)) {
      totalModifier -= 0.8;
    }

    // --- Positive modifiers (increase confidence) ---

    if (variableNameMatchesType(surroundingText, result.position)) {
      totalModifier += 0.3;
    }

    if (hasNearbyKeyword(surroundingText, result.position)) {
      totalModifier += 0.2;
    }

    if (isHighEntropy(result.match)) {
      totalModifier += 0.2;
    }

    // --- Apply ---

    adjusted.confidence = clamp(result.confidence + totalModifier, 0, 1);
    adjusted.contextScore = clamp(
      // Map the modifier into a 0-1 score where 0.5 = neutral.
      0.5 + totalModifier,
      0,
      1,
    );
    adjusted.isFalsePositiveCandidate = adjusted.confidence < 0.4;

    return adjusted;
  });
}
