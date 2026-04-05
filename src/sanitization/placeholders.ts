import { DetectionType } from '../utils/constants';

/**
 * Maps each DetectionType to a safe placeholder string that replaces
 * the sensitive value during sanitization. Placeholders are designed
 * to be obviously synthetic so they cannot be confused with real secrets.
 */
export const placeholderMap: Record<string, string> = {
  [DetectionType.AWS_ACCESS_KEY]: '[AWS_KEY_REDACTED]',
  [DetectionType.AWS_SECRET_KEY]: '[AWS_SECRET_REDACTED]',
  [DetectionType.GCP_SERVICE_ACCOUNT]: '[GCP_CREDENTIALS_REDACTED]',
  [DetectionType.AZURE_CONNECTION_STRING]: '[AZURE_CONN_REDACTED]',
  [DetectionType.AZURE_CLIENT_SECRET]: '[AZURE_SECRET_REDACTED]',
  [DetectionType.OPENAI_KEY]: '[OPENAI_KEY_REDACTED]',
  [DetectionType.ANTHROPIC_KEY]: '[ANTHROPIC_KEY_REDACTED]',
  [DetectionType.GITHUB_TOKEN]: '[GITHUB_TOKEN_REDACTED]',
  [DetectionType.STRIPE_KEY]: '[STRIPE_KEY_REDACTED]',
  [DetectionType.SLACK_WEBHOOK]: '[SLACK_WEBHOOK_REDACTED]',
  [DetectionType.TWILIO_AUTH_TOKEN]: '[TWILIO_TOKEN_REDACTED]',
  [DetectionType.HUGGINGFACE_TOKEN]: '[HF_TOKEN_REDACTED]',
  [DetectionType.PRIVATE_SSH_KEY]: '[SSH_KEY_REDACTED]',
  [DetectionType.PRIVATE_PEM]: '[PEM_KEY_REDACTED]',
  [DetectionType.JWT_TOKEN]: '[JWT_REDACTED]',
  [DetectionType.DB_CONNECTION_STRING]: '[DB_CONNECTION_REDACTED]',
  [DetectionType.REDIS_URL]: '[REDIS_URL_REDACTED]',
  [DetectionType.INTERNAL_IP]: '[INTERNAL_IP]',
  [DetectionType.LOCALHOST_ENDPOINT]: '[LOCALHOST]',
  [DetectionType.EMAIL]: 'user@example.com',
  [DetectionType.PHONE_NUMBER]: '[PHONE_REDACTED]',
  [DetectionType.SSN]: '[SSN_REDACTED]',
  [DetectionType.CREDIT_CARD]: '[CC_REDACTED]',
  [DetectionType.PASSPORT]: '[PASSPORT_REDACTED]',
  [DetectionType.HARDCODED_PASSWORD]: '[PASSWORD_REDACTED]',
  [DetectionType.BEARER_TOKEN]: '[BEARER_TOKEN_REDACTED]',
  [DetectionType.BASE64_SECRET]: '[ENCODED_SECRET_REDACTED]',
};
