import * as vscode from 'vscode';
import { RiskLevel, UserAction } from '../utils/constants';
import { DetectionResult } from '../detection/types';
import { RiskAssessment } from '../risk/riskScorer';
import { SanitizedOutput } from '../sanitization/sanitizer';
import { maskString } from '../utils/helpers';

export interface InterventionResult {
  action: UserAction;
  justification?: string;
}

/**
 * Show a blocking modal for HIGH risk detections.
 */
export async function showHighRiskModal(
  detections: DetectionResult[],
  assessment: RiskAssessment,
  sanitized: SanitizedOutput,
  requireJustification: boolean,
  allowOverride: boolean
): Promise<InterventionResult> {
  const detectionList = detections
    .filter(d => !d.isFalsePositiveCandidate)
    .map(d => `• ${d.type}: ${maskString(d.match)}`)
    .join('\n');

  const message = `⛔ HIGH Risk Detected\n\n${detectionList}\n\n${assessment.summary}\n\nRecommended: Send sanitized version instead.`;

  const sanitizeBtn = 'Send Sanitized';
  const cancelBtn = 'Cancel';
  const allowBtn = 'Allow Once';

  const buttons: string[] = [sanitizeBtn];
  if (allowOverride) {
    buttons.push(allowBtn);
  }
  buttons.push(cancelBtn);

  const choice = await vscode.window.showWarningMessage(
    message,
    { modal: true },
    ...buttons
  );

  if (choice === sanitizeBtn) {
    return { action: UserAction.SANITIZE };
  }

  if (choice === allowBtn) {
    if (requireJustification) {
      const justification = await vscode.window.showInputBox({
        prompt: 'Please provide a justification for allowing this sensitive data',
        placeHolder: 'e.g., This is a test key, not production',
        ignoreFocusOut: true,
      });
      if (!justification) {
        return { action: UserAction.CANCEL };
      }
      return { action: UserAction.ALLOW, justification };
    }
    return { action: UserAction.ALLOW };
  }

  return { action: UserAction.CANCEL };
}

/**
 * Show a confirmation modal for MEDIUM risk detections.
 */
export async function showMediumRiskModal(
  detections: DetectionResult[],
  assessment: RiskAssessment,
  sanitized: SanitizedOutput
): Promise<InterventionResult> {
  const detectionList = detections
    .filter(d => !d.isFalsePositiveCandidate)
    .map(d => `• ${d.type}: ${maskString(d.match)}`)
    .join('\n');

  const message = `⚠️ Medium Risk Detected\n\n${detectionList}\n\nWould you like to sanitize before sending?`;

  const choice = await vscode.window.showWarningMessage(
    message,
    { modal: true },
    'Send Sanitized',
    'Allow Once',
    'Cancel'
  );

  switch (choice) {
    case 'Send Sanitized':
      return { action: UserAction.SANITIZE };
    case 'Allow Once':
      return { action: UserAction.ALLOW };
    default:
      return { action: UserAction.CANCEL };
  }
}

/**
 * Show a non-blocking info message for LOW risk detections.
 */
export async function showLowRiskBanner(
  detections: DetectionResult[]
): Promise<InterventionResult> {
  const types = detections.map(d => d.type).join(', ');
  const message = `ℹ️ PromptShield: Low-risk items detected (${types})`;

  const choice = await vscode.window.showInformationMessage(
    message,
    'Dismiss',
    'View Details'
  );

  if (choice === 'View Details') {
    return { action: UserAction.CANCEL };
  }

  return { action: UserAction.ALLOW };
}
