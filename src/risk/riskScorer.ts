import { RiskLevel } from '../utils/constants';
import { DetectionResult } from '../detection/types';

export interface RiskAssessment {
  overallRisk: RiskLevel;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  maxConfidence: number;
  summary: string;
}

/**
 * Assess the overall risk level from a set of detection results.
 */
export function assessRisk(detections: DetectionResult[]): RiskAssessment {
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let maxConfidence = 0;

  for (const d of detections) {
    if (d.isFalsePositiveCandidate) {
      continue;
    }
    switch (d.riskLevel) {
      case RiskLevel.HIGH:
        highCount++;
        break;
      case RiskLevel.MEDIUM:
        mediumCount++;
        break;
      case RiskLevel.LOW:
        lowCount++;
        break;
    }
    if (d.confidence > maxConfidence) {
      maxConfidence = d.confidence;
    }
  }

  let overallRisk: RiskLevel;
  if (highCount > 0) {
    overallRisk = RiskLevel.HIGH;
  } else if (mediumCount > 0) {
    overallRisk = RiskLevel.MEDIUM;
  } else if (lowCount > 0) {
    overallRisk = RiskLevel.LOW;
  } else {
    overallRisk = RiskLevel.LOW;
  }

  const parts: string[] = [];
  if (highCount > 0) {
    parts.push(`${highCount} high-risk`);
  }
  if (mediumCount > 0) {
    parts.push(`${mediumCount} medium-risk`);
  }
  if (lowCount > 0) {
    parts.push(`${lowCount} low-risk`);
  }

  const summary = parts.length > 0
    ? `Found ${parts.join(', ')} detection(s)`
    : 'No significant detections';

  return {
    overallRisk,
    highCount,
    mediumCount,
    lowCount,
    maxConfidence,
    summary,
  };
}

/**
 * Generate a human-readable explanation for a detection.
 */
export function explainDetection(detection: DetectionResult): string {
  const riskEmoji = detection.riskLevel === RiskLevel.HIGH ? '🔴'
    : detection.riskLevel === RiskLevel.MEDIUM ? '🟡' : '🟢';

  const confidenceStr = `${Math.round(detection.confidence * 100)}%`;

  let explanation = `${riskEmoji} **${detection.type}** (${detection.riskLevel} risk, ${confidenceStr} confidence)\n`;
  explanation += `${detection.description}\n`;

  if (detection.isFalsePositiveCandidate) {
    explanation += `⚠️ This may be a false positive based on context analysis.\n`;
  }

  return explanation;
}

/**
 * Generate a summary explanation for all detections.
 */
export function generateExplanation(detections: DetectionResult[], assessment: RiskAssessment): string {
  if (detections.length === 0) {
    return 'No sensitive data detected.';
  }

  let explanation = `## ${assessment.summary}\n\n`;

  const significant = detections.filter(d => !d.isFalsePositiveCandidate);
  const falsePositives = detections.filter(d => d.isFalsePositiveCandidate);

  if (significant.length > 0) {
    explanation += '### Detected Sensitive Data\n\n';
    for (const d of significant) {
      explanation += explainDetection(d) + '\n';
    }
  }

  if (falsePositives.length > 0) {
    explanation += `\n### Likely False Positives (${falsePositives.length})\n`;
    explanation += 'These were detected but appear to be non-sensitive based on context.\n';
  }

  if (assessment.overallRisk === RiskLevel.HIGH) {
    explanation += '\n**Recommendation:** Sanitize this content before sharing with an AI assistant.\n';
  } else if (assessment.overallRisk === RiskLevel.MEDIUM) {
    explanation += '\n**Recommendation:** Review detected items before sharing.\n';
  }

  return explanation;
}
