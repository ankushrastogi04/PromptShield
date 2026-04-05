import { DetectionType, RiskLevel } from '../../utils/constants';
import { DetectionRule } from '../types';

/**
 * Detection rules for Personally Identifiable Information (PII)
 * and common credential patterns found in source code / config.
 */
export const rules: DetectionRule[] = [
  // -----------------------------------------------------------------------
  // Email addresses
  // -----------------------------------------------------------------------
  {
    type: DetectionType.EMAIL,
    // Simplified RFC 5322 pattern.  Avoids matching inside URLs by
    // requiring a word boundary before the local part.
    pattern:
      /\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b/,
    riskLevel: RiskLevel.MEDIUM,
    confidence: 0.7,
    description:
      'Email address detected. Email addresses are personally identifiable information and may be subject to privacy regulations.',
  },

  // -----------------------------------------------------------------------
  // US phone numbers
  // -----------------------------------------------------------------------
  {
    type: DetectionType.PHONE_NUMBER,
    // Matches common US phone formats:
    //   (555) 123-4567  |  555-123-4567  |  555.123.4567
    //   +1-555-123-4567 |  +1 (555) 123-4567  |  15551234567
    // A negative lookbehind prevents matching after digits (e.g. UUIDs).
    pattern:
      /(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)/,
    riskLevel: RiskLevel.MEDIUM,
    confidence: 0.6,
    description:
      'US phone number detected. Phone numbers are personally identifiable information and may be subject to privacy regulations.',
  },

  // -----------------------------------------------------------------------
  // US Social Security Numbers
  // -----------------------------------------------------------------------
  {
    type: DetectionType.SSN,
    // Standard XXX-XX-XXXX format with basic area-number validation
    // (the first group is never 000, 666, or 900-999).
    pattern:
      /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.8,
    description:
      'US Social Security Number detected. SSNs are highly sensitive PII and must never be included in prompts.',
  },

  // -----------------------------------------------------------------------
  // Credit card numbers
  // -----------------------------------------------------------------------
  {
    type: DetectionType.CREDIT_CARD,
    // Matches 13-19 digit card numbers with optional space/hyphen
    // separators.  Starts with common IIN ranges (Visa 4, MC 5/2,
    // Amex 3[47], Discover 6).  NOTE: Luhn validation should be
    // performed externally to reduce false positives.
    pattern:
      /\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{1,7}\b/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.7,
    description:
      'Credit card number detected (Luhn validation recommended). Card numbers are highly sensitive PII subject to PCI-DSS.',
  },

  // -----------------------------------------------------------------------
  // US passport numbers
  // -----------------------------------------------------------------------
  {
    type: DetectionType.PASSPORT,
    // US passports follow the pattern: one uppercase letter + 8 digits.
    // We require a nearby keyword to limit false positives.
    pattern:
      /(?:passport(?:\s*(?:number|no|#|num))?)\s*[:=]?\s*\b([A-Z]\d{8})\b/i,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.6,
    description:
      'US passport number detected. Passport numbers are government-issued identifiers and extremely sensitive PII.',
  },

  // -----------------------------------------------------------------------
  // Hardcoded passwords
  // -----------------------------------------------------------------------
  {
    type: DetectionType.HARDCODED_PASSWORD,
    // Common password assignment patterns in config files and source code.
    // Case-insensitive to catch PASSWORD, Password, etc.
    pattern:
      /\b(?:password|passwd|pwd|secret|pass)\s*[:=]\s*["'][^"'\s]{1,}["']/i,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.85,
    description:
      'Hardcoded password detected. Credentials should be stored in a secrets manager, not in source code or prompts.',
  },

  // -----------------------------------------------------------------------
  // Bearer tokens (Authorization headers)
  // -----------------------------------------------------------------------
  {
    type: DetectionType.BEARER_TOKEN,
    // Matches Authorization/Bearer header values.  The token itself is a
    // non-empty string of URL-safe base-64 characters.
    pattern:
      /\b(?:Authorization|Bearer)\s*[:=]?\s*Bearer\s+[A-Za-z0-9\-._~+/]+=*/i,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.9,
    description:
      'Bearer token detected. Bearer tokens are live authentication credentials that grant access to protected resources.',
  },
];
