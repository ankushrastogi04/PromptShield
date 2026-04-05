import { DetectionType, RiskLevel } from '../../utils/constants';
import { DetectionRule } from '../types';

/**
 * Detection rules for infrastructure secrets, cryptographic material,
 * tokens, connection strings, and internal network references.
 */
export const rules: DetectionRule[] = [
  // -----------------------------------------------------------------------
  // SSH / PEM private keys
  // -----------------------------------------------------------------------
  {
    type: DetectionType.PRIVATE_SSH_KEY,
    // Matches the full PEM-encoded block for RSA, EC, DSA, and OpenSSH
    // private keys.  The dotall flag (s) allows "." to match newlines.
    pattern:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.99,
    description:
      'Private SSH key detected. Exposure of this key compromises every system that trusts the corresponding public key.',
    multiline: true,
  },
  {
    type: DetectionType.PRIVATE_PEM,
    // Generic PKCS#8 private key (no algorithm prefix).
    pattern:
      /-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.99,
    description:
      'Private PEM key detected (PKCS#8). This key material must be kept secret; its exposure compromises all associated TLS/signing operations.',
    multiline: true,
  },

  // -----------------------------------------------------------------------
  // JWT
  // -----------------------------------------------------------------------
  {
    type: DetectionType.JWT_TOKEN,
    // JWTs consist of three base64url-encoded segments separated by dots.
    // The header always starts with "eyJ" (base64url of '{"').  We require
    // each segment to be at least 4 characters to reduce noise.
    pattern: /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}[A-Za-z0-9_-]*/,
    riskLevel: RiskLevel.MEDIUM,
    confidence: 0.7,
    description:
      'JSON Web Token detected. JWTs may contain identity claims or act as bearer credentials; verify that this token is not a live secret.',
  },

  // -----------------------------------------------------------------------
  // Database connection strings
  // -----------------------------------------------------------------------
  {
    type: DetectionType.DB_CONNECTION_STRING,
    // Common database URI schemes.  We capture everything up to the next
    // whitespace character.  Credentials are normally embedded as
    // user:password@host.
    pattern:
      /\b(?:postgres|postgresql|mongodb\+srv|mongodb|mysql|mssql):\/\/[^\s"'`<>{}|\\^]+/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.85,
    description:
      'Database connection string detected. It likely contains embedded credentials that grant direct access to the database.',
  },

  // -----------------------------------------------------------------------
  // Redis URL with password
  // -----------------------------------------------------------------------
  {
    type: DetectionType.REDIS_URL,
    // Redis URIs that include an inline password (redis://:password@host).
    pattern: /\bredis:\/\/:[^\s@"'`]+@[^\s"'`<>{}|\\^]+/,
    riskLevel: RiskLevel.HIGH,
    confidence: 0.9,
    description:
      'Redis URL with embedded password detected. This provides authenticated access to a Redis instance and should be kept secret.',
  },

  // -----------------------------------------------------------------------
  // Internal / private IP addresses (RFC 1918)
  // -----------------------------------------------------------------------
  {
    type: DetectionType.INTERNAL_IP,
    // 10.0.0.0/8
    pattern: /\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/,
    riskLevel: RiskLevel.MEDIUM,
    confidence: 0.5,
    description:
      'Internal IP address detected (10.x.x.x range). Sharing private network addresses may reveal infrastructure topology.',
  },
  {
    type: DetectionType.INTERNAL_IP,
    // 172.16.0.0/12
    pattern: /\b172\.(?:1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}\b/,
    riskLevel: RiskLevel.MEDIUM,
    confidence: 0.5,
    description:
      'Internal IP address detected (172.16-31.x.x range). Sharing private network addresses may reveal infrastructure topology.',
  },
  {
    type: DetectionType.INTERNAL_IP,
    // 192.168.0.0/16
    pattern: /\b192\.168\.\d{1,3}\.\d{1,3}\b/,
    riskLevel: RiskLevel.MEDIUM,
    confidence: 0.5,
    description:
      'Internal IP address detected (192.168.x.x range). Sharing private network addresses may reveal infrastructure topology.',
  },

  // -----------------------------------------------------------------------
  // Localhost endpoints
  // -----------------------------------------------------------------------
  {
    type: DetectionType.LOCALHOST_ENDPOINT,
    // localhost or 127.0.0.1 with a port number.  Low confidence because
    // these appear frequently in documentation and development.
    pattern: /\b(?:localhost|127\.0\.0\.1):\d{1,5}\b/,
    riskLevel: RiskLevel.LOW,
    confidence: 0.4,
    description:
      'Localhost endpoint with port detected. While usually benign, it may expose internal service ports or development configuration details.',
  },
];
