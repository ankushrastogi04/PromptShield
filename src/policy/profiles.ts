import { PolicyProfile } from '../utils/constants';

/**
 * Action the extension takes when a detection of a given risk level
 * is encountered.
 */
export type HighRiskAction = 'block' | 'warn' | 'log';
export type MediumRiskAction = 'warn' | 'log' | 'silent';
export type LowRiskAction = 'log' | 'silent';

/**
 * Full policy configuration that governs how PromptShield reacts to
 * detected secrets. Every field maps directly to the PRD specification.
 */
export interface PolicyConfig {
  /** Which built-in profile this config is based on. */
  profile: PolicyProfile;

  /** Action to take for HIGH-risk detections. */
  highRisk: HighRiskAction;

  /** Action to take for MEDIUM-risk detections. */
  mediumRisk: MediumRiskAction;

  /** Action to take for LOW-risk detections. */
  lowRisk: LowRiskAction;

  /**
   * Whether the user may click "Allow Once" to bypass a single
   * detection without adding it to the permanent allowlist.
   */
  allowOnce: boolean;

  /**
   * When true the user must provide a justification string before an
   * override is accepted. Typically enabled in enterprise profiles.
   */
  requireJustification: boolean;

  /**
   * Maximum number of overrides a user may perform in a single
   * editor session. Use `Infinity` for unlimited.
   */
  maxOverridesPerSession: number;

  /** Scan clipboard contents on paste into an AI chat panel. */
  scanClipboard: boolean;

  /** Continuously scan as the user types (real-time mode). */
  scanOnType: boolean;

  /** Scan the full prompt immediately before it is sent to an AI. */
  scanOnAIInvoke: boolean;

  /**
   * Detections whose confidence score falls below this threshold are
   * silently ignored (treated as likely false positives).
   */
  minimumConfidence: number;
}

// ---------------------------------------------------------------------------
// Default profiles
// ---------------------------------------------------------------------------

const personalProfile: PolicyConfig = {
  profile: 'personal',
  highRisk: 'warn',
  mediumRisk: 'log',
  lowRisk: 'silent',
  allowOnce: true,
  requireJustification: false,
  maxOverridesPerSession: Infinity,
  scanClipboard: true,
  scanOnType: false,
  scanOnAIInvoke: true,
  minimumConfidence: 0.5,
};

const teamProfile: PolicyConfig = {
  profile: 'team',
  highRisk: 'block',
  mediumRisk: 'warn',
  lowRisk: 'log',
  allowOnce: true,
  requireJustification: false,
  maxOverridesPerSession: 5,
  scanClipboard: true,
  scanOnType: true,
  scanOnAIInvoke: true,
  minimumConfidence: 0.6,
};

const enterpriseProfile: PolicyConfig = {
  profile: 'enterprise',
  highRisk: 'block',
  mediumRisk: 'warn',
  lowRisk: 'log',
  allowOnce: false,
  requireJustification: true,
  maxOverridesPerSession: 0,
  scanClipboard: true,
  scanOnType: true,
  scanOnAIInvoke: true,
  minimumConfidence: 0.5,
};

/**
 * Lookup table of all built-in policy profiles keyed by name.
 */
export const defaultProfiles: Record<PolicyProfile, PolicyConfig> = {
  personal: personalProfile,
  team: teamProfile,
  enterprise: enterpriseProfile,
};

/**
 * Return a deep copy of the default {@link PolicyConfig} for the
 * requested profile so callers can safely mutate the result.
 */
export function getDefaultProfile(name: PolicyProfile): PolicyConfig {
  const profile = defaultProfiles[name];
  if (!profile) {
    throw new Error(`Unknown policy profile: ${name}`);
  }
  // Structured clone produces a true deep copy without external deps.
  return structuredClone(profile);
}
