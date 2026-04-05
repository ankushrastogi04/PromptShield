import * as vscode from 'vscode';
import { scan } from '../detection';
import { applyContextModifiers, analyzeFileContext } from '../risk/contextAnalyzer';
import { assessRisk } from '../risk/riskScorer';
import { sanitize } from '../sanitization/sanitizer';
import { PolicyEngine } from '../policy/policyEngine';
import { showHighRiskModal, showMediumRiskModal, showLowRiskBanner } from '../ui/modal';
import { updateStatusBar } from '../ui/banner';
import { Logger } from '../logging/logger';
import { RiskLevel, UserAction } from '../utils/constants';
import { maskString } from '../utils/helpers';

export function registerClipboardInterceptor(
  context: vscode.ExtensionContext,
  policyEngine: PolicyEngine,
  logger: Logger
): void {
  // Override the copy command to intercept clipboard
  const copyCommand = vscode.commands.registerCommand(
    'editor.action.clipboardCopyAction',
    async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        await vscode.commands.executeCommand('default:editor.action.clipboardCopyAction');
        return;
      }

      const config = policyEngine.getConfig();
      if (!config.scanClipboard) {
        await vscode.commands.executeCommand('default:editor.action.clipboardCopyAction');
        return;
      }

      const selection = editor.selection;
      const text = editor.document.getText(selection);

      if (!text.trim()) {
        await vscode.commands.executeCommand('default:editor.action.clipboardCopyAction');
        return;
      }

      const result = await handleTextInterception(text, editor, policyEngine, logger);
      if (result === null) {
        // No detections or silent, allow copy
        await vscode.commands.executeCommand('default:editor.action.clipboardCopyAction');
      }
      // If result is handled, the handler already wrote to clipboard or cancelled
    }
  );

  context.subscriptions.push(copyCommand);
}

export async function handleTextInterception(
  text: string,
  editor: vscode.TextEditor,
  policyEngine: PolicyEngine,
  logger: Logger
): Promise<UserAction | null> {
  let detections = await scan(text);

  if (detections.length === 0) {
    return null;
  }

  // Apply context modifiers
  const filePath = editor.document.uri.fsPath;
  const fileContext = analyzeFileContext(filePath);
  detections = applyContextModifiers(detections, fileContext, text);

  // Filter by minimum confidence
  const config = policyEngine.getConfig();
  detections = detections.filter(d => d.confidence >= config.minimumConfidence);

  if (detections.length === 0) {
    return null;
  }

  const assessment = assessRisk(detections);
  const interventionLevel = policyEngine.shouldIntervene(assessment.overallRisk, assessment.maxConfidence);

  if (interventionLevel === 'silent') {
    return null;
  }

  updateStatusBar(detections.length, assessment.overallRisk);

  const sanitized = sanitize(text, detections);

  if (interventionLevel === 'log') {
    await logger.logDetection({
      fileName: filePath,
      fileType: editor.document.languageId,
      detections: detections.map(d => ({
        type: d.type,
        match: maskString(d.match),
        confidence: d.confidence,
        riskLevel: d.riskLevel,
      })),
      overallRiskLevel: assessment.overallRisk,
      userAction: UserAction.ALLOW,
      sanitized: false,
      profile: config.profile,
    });
    return null;
  }

  // Show appropriate modal
  let result;
  if (assessment.overallRisk === RiskLevel.HIGH) {
    result = await showHighRiskModal(
      detections,
      assessment,
      sanitized,
      config.requireJustification,
      policyEngine.canOverride()
    );
  } else if (assessment.overallRisk === RiskLevel.MEDIUM) {
    result = await showMediumRiskModal(detections, assessment, sanitized);
  } else {
    result = await showLowRiskBanner(detections);
  }

  // Handle the user's choice
  switch (result.action) {
    case UserAction.SANITIZE:
      await vscode.env.clipboard.writeText(sanitized.sanitizedText);
      vscode.window.showInformationMessage('PromptShield: Sanitized version copied to clipboard.');
      break;
    case UserAction.ALLOW:
      policyEngine.recordOverride();
      await vscode.env.clipboard.writeText(text);
      break;
    case UserAction.CANCEL:
      vscode.window.showInformationMessage('PromptShield: Copy cancelled.');
      break;
  }

  await logger.logDetection({
    fileName: filePath,
    fileType: editor.document.languageId,
    detections: detections.map(d => ({
      type: d.type,
      match: maskString(d.match),
      confidence: d.confidence,
      riskLevel: d.riskLevel,
    })),
    overallRiskLevel: assessment.overallRisk,
    userAction: result.action,
    sanitized: result.action === UserAction.SANITIZE,
    overrideReason: result.justification,
    profile: config.profile,
  });

  return result.action;
}
