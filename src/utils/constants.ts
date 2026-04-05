export const EXTENSION_ID = 'promptshield';
export const EXTENSION_NAME = 'PromptShield';

export enum RiskLevel {
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
}

export enum DetectionType {
  // Cloud Credentials
  AWS_ACCESS_KEY = 'AWS Access Key',
  AWS_SECRET_KEY = 'AWS Secret Key',
  GCP_SERVICE_ACCOUNT = 'GCP Service Account',
  AZURE_CONNECTION_STRING = 'Azure Connection String',
  AZURE_CLIENT_SECRET = 'Azure Client Secret',

  // AI / SaaS API Keys
  OPENAI_KEY = 'OpenAI API Key',
  ANTHROPIC_KEY = 'Anthropic API Key',
  GITHUB_TOKEN = 'GitHub Token',
  STRIPE_KEY = 'Stripe Key',
  SLACK_WEBHOOK = 'Slack Webhook',
  TWILIO_AUTH_TOKEN = 'Twilio Auth Token',
  HUGGINGFACE_TOKEN = 'HuggingFace Token',

  // Infrastructure
  PRIVATE_SSH_KEY = 'Private SSH Key',
  PRIVATE_PEM = 'Private PEM Key',
  JWT_TOKEN = 'JWT Token',
  DB_CONNECTION_STRING = 'Database Connection String',
  REDIS_URL = 'Redis URL with Password',
  INTERNAL_IP = 'Internal IP Address',
  LOCALHOST_ENDPOINT = 'Localhost Endpoint',

  // PII
  EMAIL = 'Email Address',
  PHONE_NUMBER = 'Phone Number',
  SSN = 'US Social Security Number',
  CREDIT_CARD = 'Credit Card Number',
  PASSPORT = 'Passport Number',

  // Code Patterns
  HARDCODED_PASSWORD = 'Hardcoded Password',
  BEARER_TOKEN = 'Bearer Token',
  BASE64_SECRET = 'Base64 Encoded Secret',
}

export enum UserAction {
  ALLOW = 'allow',
  SANITIZE = 'sanitize',
  CANCEL = 'cancel',
}

export type PolicyProfile = 'personal' | 'team' | 'enterprise';

export const PLACEHOLDER_PATTERNS = [
  'your-api-key-here',
  'insert_key_here',
  'sk-xxxxxxxxxxxx',
  '<your_token>',
  '[redacted]',
  'example.com',
  'test@test.com',
  'placeholder',
  'dummy',
  'fake',
  'todo',
  'xxx',
  'replace_me',
  'changeme',
  'sample',
];

export const SENSITIVE_FILE_PATTERNS = [
  '.env',
  '.env.local',
  '.env.production',
  'credentials.json',
  'secrets.yaml',
  'secrets.yml',
  '.npmrc',
  '.pypirc',
];
