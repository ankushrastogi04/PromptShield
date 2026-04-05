import { DetectionType, RiskLevel } from '../utils/constants';

/**
 * Defines a single detection rule used by the scanning engine.
 */
export interface DetectionRule {
  /** The category of sensitive data this rule detects. */
  type: DetectionType;

  /** Regex pattern used to match sensitive content. */
  pattern: RegExp;

  /** Severity level assigned when the rule matches. */
  riskLevel: RiskLevel;

  /**
   * Base confidence score for matches produced by this rule (0.0 - 1.0).
   * The engine may adjust this based on contextual signals such as entropy,
   * surrounding keywords, or placeholder detection.
   */
  confidence: number;

  /** Human-readable explanation shown in diagnostics and UI. */
  description: string;

  /**
   * When true the pattern is expected to span multiple lines.
   * The scanning engine should feed the full document text (not
   * individual lines) when evaluating this rule.
   */
  multiline?: boolean;
}

/**
 * Represents a single detection match produced by the scanning engine.
 */
export interface DetectionResult {
  type: DetectionType;
  match: string;
  confidence: number;
  riskLevel: RiskLevel;
  position: {
    start: number;
    end: number;
    line: number;
  };
  description: string;

  /**
   * A score (0.0 - 1.0) reflecting how strongly surrounding context
   * supports the match. Higher values mean the match is more likely real.
   */
  contextScore: number;

  /**
   * Indicates that heuristic analysis flagged this match as a probable
   * false positive (e.g. placeholder values, example strings, comments).
   */
  isFalsePositiveCandidate: boolean;
}
