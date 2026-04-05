/**
 * Shannon entropy calculator for detecting high-entropy strings (likely secrets).
 */
export function calculateEntropy(str: string): number {
  if (str.length === 0) {
    return 0;
  }

  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }

  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    if (p > 0) {
      entropy -= p * Math.log2(p);
    }
  }

  return entropy;
}

/**
 * Returns true if the string has high entropy (> threshold bits/char),
 * suggesting it may be a real secret rather than a placeholder.
 */
export function isHighEntropy(str: string, threshold = 4.5): boolean {
  return calculateEntropy(str) > threshold;
}
