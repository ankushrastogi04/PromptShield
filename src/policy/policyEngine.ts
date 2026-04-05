import * as fs from 'fs';
import * as path from 'path';
import { RiskLevel } from '../utils/constants';
import {
  PolicyConfig,
  getDefaultProfile,
} from './profiles';
import { AllowlistManager } from './allowlist';

/** Union of every possible intervention action. */
export type InterventionAction = 'block' | 'warn' | 'log' | 'silent';

const CONFIG_DIR = '.promptshield';
const CONFIG_FILE = 'config.json';

/**
 * Central policy engine that decides how the extension should react to
 * each detection based on the active policy profile, workspace-level
 * config overrides, and the session's override history.
 */
export class PolicyEngine {
  private config: PolicyConfig;
  private readonly allowlist: AllowlistManager;
  private readonly workspacePath: string;
  private sessionOverrideCount = 0;

  constructor(workspacePath: string) {
    this.workspacePath = workspacePath;
    this.config = getDefaultProfile('personal');
    this.allowlist = new AllowlistManager();
  }

  // -----------------------------------------------------------------------
  // Lifecycle
  // -----------------------------------------------------------------------

  /**
   * Initialise the engine by loading the workspace config file (if
   * present) and the allowlist. Must be called before any other
   * method.
   */
  async initialize(): Promise<void> {
    // 1. Load workspace config overrides.
    const configPath = path.join(
      this.workspacePath,
      CONFIG_DIR,
      CONFIG_FILE,
    );

    try {
      const raw = await fs.promises.readFile(configPath, 'utf-8');
      const overrides = JSON.parse(raw) as Partial<PolicyConfig>;

      // Start from the specified profile (or fall back to 'personal').
      const profileName = overrides.profile ?? 'personal';
      const base = getDefaultProfile(profileName);

      // Merge overrides on top of the base profile.
      this.config = this.mergeConfig(base, overrides);
    } catch {
      // No config file or parse error -- use the default profile.
      this.config = getDefaultProfile('personal');
    }

    // 2. Load the allowlist.
    await this.allowlist.load(this.workspacePath);
  }

  // -----------------------------------------------------------------------
  // Queries
  // -----------------------------------------------------------------------

  /** Return the currently active (merged) policy configuration. */
  getConfig(): PolicyConfig {
    return this.config;
  }

  /** Return the underlying {@link AllowlistManager} instance. */
  getAllowlist(): AllowlistManager {
    return this.allowlist;
  }

  /**
   * Determine the intervention action for a detection with the given
   * risk level and confidence score.
   *
   * If the confidence is below the configured minimum threshold the
   * detection is silently ignored.
   */
  shouldIntervene(
    riskLevel: RiskLevel,
    confidence: number,
  ): InterventionAction {
    if (confidence < this.config.minimumConfidence) {
      return 'silent';
    }

    switch (riskLevel) {
      case RiskLevel.HIGH:
        return this.config.highRisk;
      case RiskLevel.MEDIUM:
        return this.config.mediumRisk;
      case RiskLevel.LOW:
        return this.config.lowRisk;
      default:
        return 'log';
    }
  }

  /**
   * Returns `true` if the user is permitted to override (bypass) a
   * detection under the current policy.
   *
   * Overrides are disallowed when:
   * - `allowOnce` is `false`, or
   * - the session override count has reached `maxOverridesPerSession`.
   */
  canOverride(): boolean {
    if (!this.config.allowOnce) {
      return false;
    }

    if (this.sessionOverrideCount >= this.config.maxOverridesPerSession) {
      return false;
    }

    return true;
  }

  /**
   * Record that the user performed an override. Call this after the
   * user successfully bypasses a detection.
   */
  recordOverride(): void {
    this.sessionOverrideCount++;
  }

  /** Return the number of overrides recorded in this session. */
  getOverrideCount(): number {
    return this.sessionOverrideCount;
  }

  // -----------------------------------------------------------------------
  // Internal helpers
  // -----------------------------------------------------------------------

  /**
   * Merge partial overrides onto a base {@link PolicyConfig}.
   * Only keys that are present in `overrides` *and* valid for
   * {@link PolicyConfig} are applied.
   */
  private mergeConfig(
    base: PolicyConfig,
    overrides: Partial<PolicyConfig>,
  ): PolicyConfig {
    const merged = { ...base };

    if (overrides.highRisk !== undefined) {
      merged.highRisk = overrides.highRisk;
    }
    if (overrides.mediumRisk !== undefined) {
      merged.mediumRisk = overrides.mediumRisk;
    }
    if (overrides.lowRisk !== undefined) {
      merged.lowRisk = overrides.lowRisk;
    }
    if (overrides.allowOnce !== undefined) {
      merged.allowOnce = overrides.allowOnce;
    }
    if (overrides.requireJustification !== undefined) {
      merged.requireJustification = overrides.requireJustification;
    }
    if (overrides.maxOverridesPerSession !== undefined) {
      merged.maxOverridesPerSession = overrides.maxOverridesPerSession;
    }
    if (overrides.scanClipboard !== undefined) {
      merged.scanClipboard = overrides.scanClipboard;
    }
    if (overrides.scanOnType !== undefined) {
      merged.scanOnType = overrides.scanOnType;
    }
    if (overrides.scanOnAIInvoke !== undefined) {
      merged.scanOnAIInvoke = overrides.scanOnAIInvoke;
    }
    if (overrides.minimumConfidence !== undefined) {
      merged.minimumConfidence = overrides.minimumConfidence;
    }

    return merged;
  }
}
