import { DetectionType, RiskLevel } from '../../utils/constants';
import { DetectionRule } from '../types';

/**
 * Detection rules for AI service keys, SaaS API tokens, and developer
 * platform credentials.
 */
export const rules: DetectionRule[] = [
  // -----------------------------------------------------------------------
  // OpenAI
  // -----------------------------------------------------------------------
  {
    type: DetectionType.OPENAI_KEY,
    // OpenAI keys start with "sk-" followed by at least 20 alphanumeric
    // characters.  Newer keys may include a "proj-" segment.  We exclude
    // the Anthropic prefix (sk-ant-) via a negative lookahead.
    pattern: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9]{20,}\b/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.95,
    description:
      'OpenAI API key detected. This key provides billed access to OpenAI models and should never be shared in prompts.',
  },

  // -----------------------------------------------------------------------
  // Anthropic
  // -----------------------------------------------------------------------
  {
    type: DetectionType.ANTHROPIC_KEY,
    // Anthropic API keys use the prefix "sk-ant-" followed by alphanumeric
    // characters and hyphens.
    pattern: /\bsk-ant-[A-Za-z0-9\-]{20,}\b/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.95,
    description:
      'Anthropic API key detected. This key provides billed access to Anthropic models and must be kept secret.',
  },

  // -----------------------------------------------------------------------
  // GitHub
  // -----------------------------------------------------------------------
  {
    type: DetectionType.GITHUB_TOKEN,
    // Classic personal access tokens (ghp_), OAuth tokens (gho_), user-to-
    // server tokens (ghu_), server-to-server tokens (ghs_), and refresh
    // tokens (ghr_) all share the same 36-char suffix format.
    pattern: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.95,
    description:
      'GitHub personal access token detected. This token can grant read/write access to repositories, issues, and other GitHub resources.',
  },
  {
    type: DetectionType.GITHUB_TOKEN,
    // Fine-grained personal access tokens use a longer, underscore-
    // separated format.
    pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.95,
    description:
      'GitHub fine-grained personal access token detected. This token can scope access to specific repositories and permissions.',
  },

  // -----------------------------------------------------------------------
  // Stripe
  // -----------------------------------------------------------------------
  {
    type: DetectionType.STRIPE_KEY,
    // Live secret keys - exposure in production is critical.
    pattern: /\bsk_live_[A-Za-z0-9]{24,}\b/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.95,
    description:
      'Stripe live secret key detected. This key can process real charges and access customer payment data.',
  },
  {
    type: DetectionType.STRIPE_KEY,
    // Test secret keys - lower risk, but still a credential.
    pattern: /\bsk_test_[A-Za-z0-9]{24,}\b/,
    riskLevel: RiskLevel.MEDIUM,
    confidence: 0.7,
    description:
      'Stripe test secret key detected. Although this key only accesses test-mode data, it should still be treated as a credential.',
  },

  // -----------------------------------------------------------------------
  // Slack
  // -----------------------------------------------------------------------
  {
    type: DetectionType.SLACK_WEBHOOK,
    // Slack incoming-webhook URLs contain a workspace ID (T…), a channel ID
    // (B…), and a secret token segment.
    pattern:
      /https?:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{1,}\/B[A-Z0-9]{1,}\/[A-Za-z0-9]{1,}/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.95,
    description:
      'Slack incoming webhook URL detected. Anyone with this URL can post messages to the associated Slack channel.',
  },

  // -----------------------------------------------------------------------
  // Twilio
  // -----------------------------------------------------------------------
  {
    type: DetectionType.TWILIO_AUTH_TOKEN,
    // Twilio auth tokens are 32-character lowercase hex strings that appear
    // near a TWILIO keyword (account SID, env-var name, etc.).
    pattern:
      /(?:TWILIO|twilio_auth_token|twilio_auth|auth_token)\s*[:=]\s*["']?([0-9a-f]{32})\b/i,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.8,
    description:
      'Twilio auth token detected. This credential can be used to make calls, send messages, and access account resources via the Twilio API.',
  },

  // -----------------------------------------------------------------------
  // HuggingFace
  // -----------------------------------------------------------------------
  {
    type: DetectionType.HUGGINGFACE_TOKEN,
    // HuggingFace user access tokens use the prefix "hf_" followed by
    // exactly 34 alphanumeric characters.
    pattern: /\bhf_[A-Za-z0-9]{34}\b/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.9,
    description:
      'HuggingFace access token detected. This token can read/write models, datasets, and Spaces on the HuggingFace Hub.',
  },
];
