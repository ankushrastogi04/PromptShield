import { DetectionResult } from './types';
import { scanWithRegex } from './regexDetector';
import { scanWithEntropy } from './entropyDetector';
import { scanForEvasion } from './evasionDetector';
import { scanForPII } from './piiDetector';

/**
 * Determine whether two detection results overlap in the source text.
 * Two results overlap if their [start, end) ranges share any characters.
 */
function positionsOverlap(a: DetectionResult, b: DetectionResult): boolean {
  return a.position.start < b.position.end && b.position.start < a.position.end;
}

/**
 * Deduplicate an array of detection results by removing lower-confidence
 * results that overlap with a higher-confidence result.
 *
 * When two results overlap, the one with the higher confidence is kept.
 * On a tie, the result with the wider span (more characters) wins.
 */
function deduplicateResults(results: DetectionResult[]): DetectionResult[] {
  if (results.length <= 1) {
    return results;
  }

  // Sort by confidence descending, then by span width descending.
  const sorted = [...results].sort((a, b) => {
    const confDiff = b.confidence - a.confidence;
    if (confDiff !== 0) {
      return confDiff;
    }
    const spanA = a.position.end - a.position.start;
    const spanB = b.position.end - b.position.start;
    return spanB - spanA;
  });

  const kept: DetectionResult[] = [];

  for (const candidate of sorted) {
    const isDuplicate = kept.some(
      existing =>
        positionsOverlap(existing, candidate) &&
        existing.type === candidate.type,
    );
    if (!isDuplicate) {
      kept.push(candidate);
    }
  }

  return kept;
}

/**
 * Main entry point for the PromptShield detection engine.
 *
 * Runs all detector modules in parallel, merges their results,
 * deduplicates overlapping matches, and returns the final list
 * sorted by confidence (highest first).
 */
export async function scan(text: string): Promise<DetectionResult[]> {
  // Run all detectors concurrently.  Each detector is synchronous today,
  // but wrapping in Promise.all keeps the API future-proof for detectors
  // that may become async (e.g. calling an LLM-based classifier).
  const [regexResults, entropyResults, evasionResults, piiResults] =
    await Promise.all([
      Promise.resolve(scanWithRegex(text)),
      Promise.resolve(scanWithEntropy(text)),
      Promise.resolve(scanForEvasion(text)),
      Promise.resolve(scanForPII(text)),
    ]);

  const merged = [
    ...regexResults,
    ...entropyResults,
    ...evasionResults,
    ...piiResults,
  ];

  const deduplicated = deduplicateResults(merged);

  // Final sort: highest confidence first, then by position (ascending).
  deduplicated.sort((a, b) => {
    const confDiff = b.confidence - a.confidence;
    if (confDiff !== 0) {
      return confDiff;
    }
    return a.position.start - b.position.start;
  });

  return deduplicated;
}
