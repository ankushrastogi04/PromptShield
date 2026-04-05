import { DetectionResult, DetectionRule } from './types';
import { DetectionType } from '../utils/constants';
import { luhnCheck } from '../utils/helpers';
import { rules as piiRules } from './rules/pii';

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

// ---------------------------------------------------------------------------
// SSN validation
// ---------------------------------------------------------------------------

/**
 * Validate a US Social Security Number beyond the regex match.
 *
 * Invalid SSNs:
 * - Area number (first 3 digits) of 000, 666, or 900-999
 * - Group number (middle 2 digits) of 00
 * - Serial number (last 4 digits) of 0000
 */
function isValidSSN(ssn: string): boolean {
  const digits = ssn.replace(/\D/g, '');
  if (digits.length !== 9) {
    return false;
  }

  const area = parseInt(digits.substring(0, 3), 10);
  const group = parseInt(digits.substring(3, 5), 10);
  const serial = parseInt(digits.substring(5, 9), 10);

  if (area === 0 || area === 666 || area >= 900) {
    return false;
  }
  if (group === 0) {
    return false;
  }
  if (serial === 0) {
    return false;
  }

  return true;
}

// ---------------------------------------------------------------------------
// Credit card validation
// ---------------------------------------------------------------------------

/**
 * Validate a credit card number with Luhn and basic length checks.
 */
function isValidCreditCard(cardNumber: string): boolean {
  const digitsOnly = cardNumber.replace(/\D/g, '');
  return luhnCheck(digitsOnly);
}

// ---------------------------------------------------------------------------
// Per-type validators
// ---------------------------------------------------------------------------

/** Map of detection types to their extra validation functions. */
const validators: Partial<Record<DetectionType, (match: string) => boolean>> = {
  [DetectionType.SSN]: isValidSSN,
  [DetectionType.CREDIT_CARD]: isValidCreditCard,
};

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Specialised PII scanner that wraps the regex rules from `./rules/pii`
 * and applies extra validation logic (Luhn checks for credit cards,
 * structural validation for SSNs).
 *
 * Matches that fail validation are silently discarded. Matches that pass
 * validation receive a small confidence boost.
 */
export function scanForPII(text: string): DetectionResult[] {
  const results: DetectionResult[] = [];

  for (const rule of piiRules) {
    const flags = rule.pattern.flags.includes('g')
      ? rule.pattern.flags
      : rule.pattern.flags + 'g';
    const regex = new RegExp(rule.pattern.source, flags);

    let match: RegExpExecArray | null;
    while ((match = regex.exec(text)) !== null) {
      const matchedText = match[0];

      // Run extra validation if one exists for this type.
      const validate = validators[rule.type];
      if (validate && !validate(matchedText)) {
        // Fail silently — the match did not pass validation.
        if (matchedText.length === 0) {
          regex.lastIndex++;
        }
        continue;
      }

      const start = match.index;
      const end = start + matchedText.length;
      const line = getLineNumber(text, start);

      // Boost confidence slightly when additional validation passed.
      const confidence = validate
        ? Math.min(rule.confidence + 0.1, 1)
        : rule.confidence;

      results.push({
        type: rule.type,
        match: matchedText,
        confidence,
        riskLevel: rule.riskLevel,
        position: { start, end, line },
        description: rule.description,
        contextScore: 0,
        isFalsePositiveCandidate: false,
      });

      if (matchedText.length === 0) {
        regex.lastIndex++;
      }
    }
  }

  return results;
}
