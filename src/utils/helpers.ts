import { PLACEHOLDER_PATTERNS } from './constants';

/**
 * Check if a matched value looks like a known placeholder.
 */
export function isPlaceholder(value: string): boolean {
  const lower = value.toLowerCase();
  return PLACEHOLDER_PATTERNS.some(p => lower.includes(p));
}

/**
 * Try to decode a base64 string. Returns null if invalid.
 */
export function tryDecodeBase64(str: string): string | null {
  try {
    // Quick validity check
    if (!/^[A-Za-z0-9+/]+=*$/.test(str) || str.length < 8) {
      return null;
    }
    const decoded = Buffer.from(str, 'base64').toString('utf-8');
    // Check if the decoded string is mostly printable ASCII
    const printable = decoded.replace(/[^\x20-\x7E]/g, '');
    if (printable.length / decoded.length < 0.8) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

/**
 * Mask a sensitive string, showing only first/last few characters.
 */
export function maskString(value: string, visibleChars = 4): string {
  if (value.length <= visibleChars * 2) {
    return '*'.repeat(value.length);
  }
  const start = value.substring(0, visibleChars);
  const end = value.substring(value.length - visibleChars);
  return `${start}${'*'.repeat(value.length - visibleChars * 2)}${end}`;
}

/**
 * Generate a unique ID for log entries.
 */
export function generateId(): string {
  return `${Date.now()}-${Math.random().toString(36).substring(2, 9)}`;
}

/**
 * Validate a Luhn checksum (for credit card numbers).
 */
export function luhnCheck(numStr: string): boolean {
  const digits = numStr.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }

  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = parseInt(digits[i], 10);
    if (alternate) {
      n *= 2;
      if (n > 9) {
        n -= 9;
      }
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

/**
 * Get the file extension from a path.
 */
export function getFileExtension(filePath: string): string {
  const parts = filePath.split('.');
  return parts.length > 1 ? parts[parts.length - 1] : '';
}

/**
 * Check if a file path matches any of the given glob-like patterns.
 * Simple implementation for common patterns.
 */
export function matchesPattern(filePath: string, patterns: string[]): boolean {
  for (const pattern of patterns) {
    if (pattern.startsWith('**')) {
      const suffix = pattern.substring(2);
      if (filePath.endsWith(suffix) || filePath.includes(suffix.substring(1))) {
        return true;
      }
    } else if (filePath.includes(pattern)) {
      return true;
    }
  }
  return false;
}
