import * as assert from 'assert';
import { sanitize } from '../src/sanitization/sanitizer';
import { DetectionResult } from '../src/detection/types';
import { DetectionType, RiskLevel } from '../src/utils/constants';

function makeDetection(overrides: Partial<DetectionResult> = {}): DetectionResult {
  return {
    type: DetectionType.AWS_ACCESS_KEY,
    match: 'AKIAIOSFODNN7EXAMPLE',
    confidence: 0.95,
    riskLevel: RiskLevel.HIGH,
    position: { start: 14, end: 34, line: 1 },
    description: 'AWS Access Key detected',
    contextScore: 0,
    isFalsePositiveCandidate: false,
    ...overrides,
  };
}

describe('Sanitization Engine', () => {
  it('should replace detected secrets with placeholders', () => {
    const text = 'const key = "AKIAIOSFODNN7EXAMPLE";';
    const detections = [makeDetection({ position: { start: 13, end: 33, line: 1 } })];
    const result = sanitize(text, detections);
    assert.ok(result.sanitizedText.includes('[AWS_KEY_REDACTED]'));
    assert.ok(!result.sanitizedText.includes('AKIAIOSFODNN7EXAMPLE'));
  });

  it('should handle multiple detections', () => {
    const text = 'key=AKIAIOSFODNN7EXAMPLE email=user@company.com';
    const detections = [
      makeDetection({
        type: DetectionType.AWS_ACCESS_KEY,
        match: 'AKIAIOSFODNN7EXAMPLE',
        position: { start: 4, end: 24, line: 1 },
      }),
      makeDetection({
        type: DetectionType.EMAIL,
        match: 'user@company.com',
        position: { start: 31, end: 47, line: 1 },
      }),
    ];
    const result = sanitize(text, detections);
    assert.ok(result.sanitizedText.includes('[AWS_KEY_REDACTED]'));
    assert.ok(result.sanitizedText.includes('user@example.com'));
    assert.strictEqual(result.replacements.length, 2);
  });

  it('should preserve surrounding code structure', () => {
    const text = 'const config = {\n  key: "AKIAIOSFODNN7EXAMPLE",\n  region: "us-east-1"\n};';
    const detections = [makeDetection({ position: { start: 24, end: 44, line: 2 } })];
    const result = sanitize(text, detections);
    assert.ok(result.sanitizedText.includes('region: "us-east-1"'));
    assert.ok(result.sanitizedText.includes('const config'));
  });

  it('should track all replacements made', () => {
    const text = 'secret=AKIAIOSFODNN7EXAMPLE';
    const detections = [makeDetection({ position: { start: 7, end: 27, line: 1 } })];
    const result = sanitize(text, detections);
    assert.strictEqual(result.replacements.length, 1);
    assert.strictEqual(result.replacements[0].original, 'AKIAIOSFODNN7EXAMPLE');
    assert.strictEqual(result.replacements[0].replacement, '[AWS_KEY_REDACTED]');
  });

  it('should skip false positive candidates', () => {
    const text = 'placeholder=your-api-key-here';
    const detections = [makeDetection({
      match: 'your-api-key-here',
      position: { start: 12, end: 29, line: 1 },
      isFalsePositiveCandidate: true,
    })];
    const result = sanitize(text, detections);
    assert.strictEqual(result.sanitizedText, text); // unchanged
  });
});
