import * as assert from 'assert';
import { assessRisk, explainDetection, generateExplanation } from '../src/risk/riskScorer';
import { applyContextModifiers, analyzeFileContext } from '../src/risk/contextAnalyzer';
import { DetectionResult } from '../src/detection/types';
import { DetectionType, RiskLevel } from '../src/utils/constants';

function makeDetection(overrides: Partial<DetectionResult> = {}): DetectionResult {
  return {
    type: DetectionType.AWS_ACCESS_KEY,
    match: 'AKIAIOSFODNN7EXAMPLE',
    confidence: 0.95,
    riskLevel: RiskLevel.HIGH,
    position: { start: 0, end: 20, line: 1 },
    description: 'AWS Access Key detected',
    contextScore: 0,
    isFalsePositiveCandidate: false,
    ...overrides,
  };
}

describe('Risk Scorer', () => {
  describe('assessRisk', () => {
    it('should return HIGH when any HIGH detection exists', () => {
      const detections = [
        makeDetection({ riskLevel: RiskLevel.HIGH }),
        makeDetection({ riskLevel: RiskLevel.LOW, type: DetectionType.INTERNAL_IP }),
      ];
      const result = assessRisk(detections);
      assert.strictEqual(result.overallRisk, RiskLevel.HIGH);
      assert.strictEqual(result.highCount, 1);
    });

    it('should return MEDIUM when no HIGH but MEDIUM exists', () => {
      const detections = [
        makeDetection({ riskLevel: RiskLevel.MEDIUM, type: DetectionType.EMAIL }),
      ];
      const result = assessRisk(detections);
      assert.strictEqual(result.overallRisk, RiskLevel.MEDIUM);
    });

    it('should skip false positive candidates', () => {
      const detections = [
        makeDetection({ riskLevel: RiskLevel.HIGH, isFalsePositiveCandidate: true }),
      ];
      const result = assessRisk(detections);
      assert.strictEqual(result.highCount, 0);
    });

    it('should return LOW for empty detections', () => {
      const result = assessRisk([]);
      assert.strictEqual(result.overallRisk, RiskLevel.LOW);
    });
  });

  describe('explainDetection', () => {
    it('should include risk level and confidence', () => {
      const detection = makeDetection();
      const explanation = explainDetection(detection);
      assert.ok(explanation.includes('HIGH'));
      assert.ok(explanation.includes('95%'));
    });

    it('should flag false positives', () => {
      const detection = makeDetection({ isFalsePositiveCandidate: true });
      const explanation = explainDetection(detection);
      assert.ok(explanation.includes('false positive'));
    });
  });

  describe('generateExplanation', () => {
    it('should recommend sanitization for HIGH risk', () => {
      const detections = [makeDetection()];
      const assessment = assessRisk(detections);
      const explanation = generateExplanation(detections, assessment);
      assert.ok(explanation.includes('Sanitize'));
    });
  });
});

describe('Context Analyzer', () => {
  describe('analyzeFileContext', () => {
    it('should identify test files', () => {
      const ctx = analyzeFileContext('/src/auth.test.ts');
      assert.strictEqual(ctx.isTestFile, true);
    });

    it('should identify doc files', () => {
      const ctx = analyzeFileContext('/README.md');
      assert.strictEqual(ctx.isDocFile, true);
    });

    it('should identify config files', () => {
      const ctx = analyzeFileContext('/app/.env.local');
      assert.strictEqual(ctx.isConfigFile, true);
    });

    it('should handle normal source files', () => {
      const ctx = analyzeFileContext('/src/index.ts');
      assert.strictEqual(ctx.isTestFile, false);
      assert.strictEqual(ctx.isDocFile, false);
    });
  });

  describe('applyContextModifiers', () => {
    it('should reduce confidence for test files', () => {
      const detections = [makeDetection({ confidence: 0.9 })];
      const fileContext = analyzeFileContext('/src/auth.test.ts');
      const modified = applyContextModifiers(detections, fileContext, 'const key = "AKIAIOSFODNN7EXAMPLE"');
      assert.ok(modified[0].confidence < 0.9, 'Confidence should be reduced for test files');
    });

    it('should reduce confidence for placeholders', () => {
      const detections = [makeDetection({ match: 'your-api-key-here', confidence: 0.9 })];
      const fileContext = analyzeFileContext('/src/index.ts');
      const modified = applyContextModifiers(detections, fileContext, 'const key = "your-api-key-here"');
      assert.ok(modified[0].isFalsePositiveCandidate, 'Placeholders should be false positive candidates');
    });

    it('should increase confidence near sensitive keywords', () => {
      const detections = [makeDetection({ confidence: 0.5 })];
      const fileContext = analyzeFileContext('/src/index.ts');
      const modified = applyContextModifiers(detections, fileContext, 'const apiKey = "AKIAIOSFODNN7EXAMPLE"; // secret access key');
      assert.ok(modified[0].confidence >= 0.5, 'Confidence should increase near keywords');
    });
  });
});
