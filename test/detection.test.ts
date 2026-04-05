import * as assert from 'assert';
import * as fs from 'fs';
import * as path from 'path';
import { scanWithRegex } from '../src/detection/regexDetector';
import { scanWithEntropy } from '../src/detection/entropyDetector';
import { scanForEvasion } from '../src/detection/evasionDetector';
import { scanForPII } from '../src/detection/piiDetector';
import { scan } from '../src/detection';
import { DetectionType, RiskLevel } from '../src/utils/constants';

const fixturesDir = path.join(__dirname, '..', '..', 'test', 'fixtures');

function readFixture(subpath: string): string {
  return fs.readFileSync(path.join(fixturesDir, subpath), 'utf-8');
}

describe('Detection Engine', () => {
  describe('Regex Detector', () => {
    it('should detect AWS access keys', () => {
      const text = 'const key = "AKIAIOSFODNN7EXAMPLE";';
      const results = scanWithRegex(text);
      const aws = results.find(r => r.type === DetectionType.AWS_ACCESS_KEY);
      assert.ok(aws, 'Should detect AWS access key');
      assert.strictEqual(aws.riskLevel, RiskLevel.HIGH);
    });

    it('should detect OpenAI keys', () => {
      const text = 'const key = "sk-proj-abcdef1234567890abcdef1234567890abcdef1234567890";';
      const results = scanWithRegex(text);
      const openai = results.find(r => r.type === DetectionType.OPENAI_KEY);
      assert.ok(openai, 'Should detect OpenAI key');
    });

    it('should detect Anthropic keys', () => {
      const text = 'const key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-abcdefghijklmnopq";';
      const results = scanWithRegex(text);
      const anthropic = results.find(r => r.type === DetectionType.ANTHROPIC_KEY);
      assert.ok(anthropic, 'Should detect Anthropic key');
    });

    it('should detect GitHub tokens', () => {
      const text = 'const token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234";';
      const results = scanWithRegex(text);
      const gh = results.find(r => r.type === DetectionType.GITHUB_TOKEN);
      assert.ok(gh, 'Should detect GitHub token');
    });

    it('should detect JWT tokens', () => {
      const text = 'const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";';
      const results = scanWithRegex(text);
      const jwt = results.find(r => r.type === DetectionType.JWT_TOKEN);
      assert.ok(jwt, 'Should detect JWT token');
    });

    it('should detect database connection strings', () => {
      const text = 'DATABASE_URL=postgres://admin:secret@db.company.com:5432/prod';
      const results = scanWithRegex(text);
      const db = results.find(r => r.type === DetectionType.DB_CONNECTION_STRING);
      assert.ok(db, 'Should detect DB connection string');
    });

    it('should detect private SSH keys', () => {
      const text = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----';
      const results = scanWithRegex(text);
      const ssh = results.find(r => r.type === DetectionType.PRIVATE_SSH_KEY);
      assert.ok(ssh, 'Should detect SSH private key');
    });

    it('should detect hardcoded passwords', () => {
      const text = 'password = "supersecret123"';
      const results = scanWithRegex(text);
      const pwd = results.find(r => r.type === DetectionType.HARDCODED_PASSWORD);
      assert.ok(pwd, 'Should detect hardcoded password');
    });

    it('should detect all secrets in AWS keys fixture', () => {
      const text = readFixture('real_looking_secrets/aws_keys.txt');
      const results = scanWithRegex(text);
      assert.ok(results.length >= 2, `Should detect at least 2 secrets, found ${results.length}`);
    });

    it('should detect all secrets in API keys fixture', () => {
      const text = readFixture('real_looking_secrets/api_keys.txt');
      const results = scanWithRegex(text);
      assert.ok(results.length >= 2, `Should detect at least 2 secrets, found ${results.length}`);
    });

    it('should detect DB connection strings in fixture', () => {
      const text = readFixture('real_looking_secrets/db_strings.txt');
      const results = scanWithRegex(text);
      const dbResults = results.filter(r => r.type === DetectionType.DB_CONNECTION_STRING || r.type === DetectionType.REDIS_URL);
      assert.ok(dbResults.length >= 3, `Should detect at least 3 DB strings, found ${dbResults.length}`);
    });
  });

  describe('PII Detector', () => {
    it('should detect email addresses', () => {
      const text = 'Contact: john.doe@company.com';
      const results = scanForPII(text);
      const email = results.find(r => r.type === DetectionType.EMAIL);
      assert.ok(email, 'Should detect email');
    });

    it('should detect US phone numbers', () => {
      const text = 'Call me at (555) 123-4567';
      const results = scanForPII(text);
      const phone = results.find(r => r.type === DetectionType.PHONE_NUMBER);
      assert.ok(phone, 'Should detect phone number');
    });

    it('should detect SSNs', () => {
      const text = 'SSN: 123-45-6789';
      const results = scanForPII(text);
      const ssn = results.find(r => r.type === DetectionType.SSN);
      assert.ok(ssn, 'Should detect SSN');
    });

    it('should detect credit card numbers', () => {
      const text = 'Card: 4111111111111111';
      const results = scanForPII(text);
      const cc = results.find(r => r.type === DetectionType.CREDIT_CARD);
      assert.ok(cc, 'Should detect credit card (Luhn-valid)');
    });

    it('should reject invalid credit card numbers', () => {
      const text = 'Not a card: 1234567890123456';
      const results = scanForPII(text);
      const cc = results.find(r => r.type === DetectionType.CREDIT_CARD);
      assert.ok(!cc, 'Should not detect invalid credit card');
    });
  });

  describe('Entropy Detector', () => {
    it('should detect high-entropy strings', () => {
      const text = 'const secret = "aB3$xY9!kL2@mN5#pQ8%rT1&vW4*zC7";';
      const results = scanWithEntropy(text);
      assert.ok(results.length > 0, 'Should detect high-entropy string');
    });

    it('should not flag common words', () => {
      const text = 'const message = "Hello World, this is a normal string";';
      const results = scanWithEntropy(text);
      assert.strictEqual(results.length, 0, 'Should not detect normal text');
    });
  });

  describe('Evasion Detector', () => {
    it('should detect base64 encoded AWS keys', () => {
      const text = 'const encoded = "QUtJQUlPU0ZPRE5ON0VYQU1QTEU=";';
      const results = scanForEvasion(text);
      assert.ok(results.length > 0, 'Should detect base64 encoded secret');
    });

    it('should detect env fallback patterns', () => {
      const text = 'const key = process.env.API_KEY || "sk-proj-realkey1234567890abcdef1234567890abcdef12345678";';
      const results = scanForEvasion(text);
      assert.ok(results.length > 0, 'Should detect env fallback with real key');
    });
  });

  describe('Full Scan Orchestrator', () => {
    it('should return results from all detectors', async () => {
      const text = `
        const awsKey = "AKIAIOSFODNN7EXAMPLE";
        const email = "user@company.com";
        const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.abc123def456";
      `;
      const results = await scan(text);
      assert.ok(results.length >= 3, `Should detect at least 3 items, found ${results.length}`);
    });

    it('should deduplicate overlapping detections', async () => {
      const text = 'const key = "AKIAIOSFODNN7EXAMPLE";';
      const results = await scan(text);
      const awsResults = results.filter(r => r.type === DetectionType.AWS_ACCESS_KEY);
      assert.strictEqual(awsResults.length, 1, 'Should have exactly 1 AWS key detection');
    });
  });
});
