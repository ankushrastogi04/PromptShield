import { DetectionType, RiskLevel } from '../../utils/constants';
import { DetectionRule } from '../types';

/**
 * Detection rules for cloud-provider credentials (AWS, GCP, Azure).
 */
export const rules: DetectionRule[] = [
  // -----------------------------------------------------------------------
  // AWS
  // -----------------------------------------------------------------------
  {
    type: DetectionType.AWS_ACCESS_KEY,
    // AWS access key IDs always start with AKIA followed by exactly 16
    // upper-case alphanumeric characters.  Word-boundary anchors prevent
    // matching inside longer random strings.
    pattern: /\bAKIA[0-9A-Z]{16}\b/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.95,
    description:
      'AWS Access Key ID detected. These credentials grant programmatic access to AWS services and should never appear in prompts.',
  },
  {
    type: DetectionType.AWS_SECRET_KEY,
    // AWS secret keys are 40-character base-64-ish strings (letters, digits,
    // +, /).  We look for a preceding keyword so we don't flag arbitrary
    // 40-char strings.  The keyword check is case-insensitive via the "i"
    // flag.
    pattern:
      /(?:aws_secret_access_key|aws_secret_key|secret_access_key|AWS_SECRET)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b/i,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.9,
    description:
      'AWS Secret Access Key detected. Combined with an Access Key ID this grants full programmatic access to the associated AWS account.',
  },

  // -----------------------------------------------------------------------
  // GCP
  // -----------------------------------------------------------------------
  {
    type: DetectionType.GCP_SERVICE_ACCOUNT,
    // GCP service-account JSON files always contain `"type": "service_account"`
    // along with a `private_key` field.  We match the identifying type field
    // in a multiline context.
    pattern:
      /\{\s*(?:[^}]*?"type"\s*:\s*"service_account"[^}]*?"private_key"\s*:|[^}]*?"private_key"\s*:[^}]*?"type"\s*:\s*"service_account")/s,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.95,
    description:
      'GCP service-account key JSON detected. This grants the identity of a service account and full access to its permitted GCP resources.',
    multiline: true,
  },

  // -----------------------------------------------------------------------
  // Azure
  // -----------------------------------------------------------------------
  {
    type: DetectionType.AZURE_CONNECTION_STRING,
    // Azure Storage / Cosmos / Service Bus connection strings start with the
    // DefaultEndpointsProtocol scheme and contain AccountName + AccountKey.
    pattern:
      /DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]+;AccountKey=[A-Za-z0-9+/=]+;?/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.95,
    description:
      'Azure connection string detected. It contains the account key which grants full administrative access to the storage account.',
  },
  {
    type: DetectionType.AZURE_CLIENT_SECRET,
    // Azure AD client secrets are typically UUIDs or 40-char strings that
    // appear near a `client_secret` keyword.  We match both UUID-style and
    // longer alphanumeric/symbol strings.
    pattern:
      /(?:client_secret|clientSecret|AZURE_CLIENT_SECRET)\s*[:=]\s*["']?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9~._-]{34,})/i,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.85,
    description:
      'Azure client secret detected. This credential is used for Azure AD application authentication and should be stored securely.',
  },
];
