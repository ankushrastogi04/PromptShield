import { DetectionResult, DetectionRule } from './types';
import { luhnCheck } from '../utils/helpers';
import { DetectionType } from '../utils/constants';

import { rules as cloudCredentialRules } from './rules/cloudCredentials';
import { rules as aiApiKeyRules } from './rules/aiApiKeys';
import { rules as infrastructureRules } from './rules/infrastructure';
import { rules as piiRules } from './rules/pii';

/** Combined rule set from all rule modules. */
const allRules: DetectionRule[] = [
  ...cloudCredentialRules,
  ...aiApiKeyRules,
  ...infrastructureRules,
  ...piiRules,
];

/**
 * Calculate the 1-based line number for a character offset within `text`.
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
 * Run all regex-based detection rules against the given text and return
 * every match as a `DetectionResult`.
 *
 * Credit-card matches are validated with a Luhn checksum; matches that
 * fail the check are discarded.
 *
 * `contextScore` and `isFalsePositiveCandidate` are set to neutral
 * defaults here — the context analyzer adjusts them later.
 */
export function scanWithRegex(text: string): DetectionResult[] {
  const results: DetectionResult[] = [];

  for (const rule of allRules) {
    // Ensure the regex has the global flag so exec() iterates correctly.
    const flags = rule.pattern.flags.includes('g')
      ? rule.pattern.flags
      : rule.pattern.flags + 'g';
    const regex = new RegExp(rule.pattern.source, flags);

    let match: RegExpExecArray | null;
    while ((match = regex.exec(text)) !== null) {
      const matchedText = match[0];

      // For credit-card matches, validate with Luhn before reporting.
      if (rule.type === DetectionType.CREDIT_CARD) {
        const digitsOnly = matchedText.replace(/\D/g, '');
        if (!luhnCheck(digitsOnly)) {
          continue;
        }
      }

      const start = match.index;
      const end = start + matchedText.length;
      const line = getLineNumber(text, start);

      results.push({
        type: rule.type,
        match: matchedText,
        confidence: rule.confidence,
        riskLevel: rule.riskLevel,
        position: { start, end, line },
        description: rule.description,
        contextScore: 0,
        isFalsePositiveCandidate: false,
      });

      // Guard against zero-width matches to prevent infinite loops.
      if (matchedText.length === 0) {
        regex.lastIndex++;
      }
    }
  }

  return results;
}
