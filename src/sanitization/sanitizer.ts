import { DetectionResult } from '../detection/types';
import { placeholderMap } from './placeholders';

/**
 * Describes a single replacement applied during sanitization.
 */
export interface Replacement {
  /** The original sensitive value that was removed. */
  original: string;
  /** The placeholder that replaced it. */
  replacement: string;
  /** The DetectionType label (e.g. "AWS Access Key"). */
  type: string;
  /** Character offsets in the *original* (pre-sanitization) text. */
  position: {
    start: number;
    end: number;
  };
}

/**
 * The result of running the sanitizer over a block of text.
 */
export interface SanitizedOutput {
  /** The text with all detected secrets replaced by placeholders. */
  sanitizedText: string;
  /** An ordered list of every replacement that was made. */
  replacements: Replacement[];
}

/**
 * Default placeholder used when a DetectionType has no entry in
 * {@link placeholderMap}.
 */
const FALLBACK_PLACEHOLDER = '[REDACTED]';

/**
 * Sanitize a block of text by replacing every detected secret with a
 * safe placeholder string.
 *
 * Detections are processed from the end of the string toward the
 * beginning so that earlier character offsets remain valid as
 * replacements are applied.
 *
 * @param text       The raw text that may contain secrets.
 * @param detections Detection results produced by the scanning engine.
 * @returns          The sanitized text together with metadata about
 *                   every replacement that was performed.
 */
export function sanitize(
  text: string,
  detections: DetectionResult[],
): SanitizedOutput {
  if (detections.length === 0) {
    return { sanitizedText: text, replacements: [] };
  }

  // Sort by start position descending so we can replace from the end
  // of the string without invalidating earlier offsets.
  const sorted = [...detections].sort(
    (a, b) => b.position.start - a.position.start,
  );

  const replacements: Replacement[] = [];
  let result = text;

  for (const detection of sorted) {
    // Skip false positive candidates.
    if (detection.isFalsePositiveCandidate) {
      continue;
    }

    const { start, end } = detection.position;

    // Guard against out-of-bounds positions.
    if (start < 0 || end > result.length || start >= end) {
      continue;
    }

    const original = result.substring(start, end);
    const replacement =
      placeholderMap[detection.type] ?? FALLBACK_PLACEHOLDER;

    result = result.substring(0, start) + replacement + result.substring(end);

    replacements.push({
      original,
      replacement,
      type: detection.type,
      position: { start, end },
    });
  }

  // Reverse so replacements are ordered by ascending position, which
  // is the most intuitive order for consumers.
  replacements.reverse();

  return { sanitizedText: result, replacements };
}
