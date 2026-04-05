import * as vscode from 'vscode';
import { scan } from '../detection';
import { applyContextModifiers, analyzeFileContext } from '../risk/contextAnalyzer';
import { assessRisk } from '../risk/riskScorer';
import { sanitize } from '../sanitization/sanitizer';
import { PolicyEngine } from '../policy/policyEngine';
import { showHighRiskModal, showMediumRiskModal } from '../ui/modal';
import { updateStatusBar } from '../ui/banner';
import { Logger } from '../logging/logger';
import { RiskLevel, UserAction } from '../utils/constants';
import { maskString } from '../utils/helpers';

// Known AI assistant commands to intercept
const AI_COMMANDS = [
  'github.copilot.generate',
  'github.copilot.acceptSuggestion',
  'inlineChat.start',
  'workbench.action.chat.open',
  'workbench.action.chat.newChat',
  'aichat.newchataction',
];

export function registerCommandInterceptor(
  context: vscode.ExtensionContext,
  policyEngine: PolicyEngine,
  logger: Logger
): void {
  // Register scan selection command
  const scanSelectionCmd = vscode.commands.registerCommand(
    'promptshield.scanSelection',
    async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage('No active editor');
        return;
      }

      const selection = editor.selection;
      const text = editor.document.getText(selection.isEmpty ? undefined : selection);

      if (!text.trim()) {
        vscode.window.showInformationMessage('No text to scan');
        return;
      }

      await scanAndReport(text, editor, policyEngine, logger);
    }
  );

  // Register scan document command
  const scanDocumentCmd = vscode.commands.registerCommand(
    'promptshield.scanDocument',
    async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showInformationMessage('No active editor');
        return;
      }

      const text = editor.document.getText();
      await scanAndReport(text, editor, policyEngine, logger);
    }
  );

  context.subscriptions.push(scanSelectionCmd, scanDocumentCmd);
}

async function scanAndReport(
  text: string,
  editor: vscode.TextEditor,
  policyEngine: PolicyEngine,
  logger: Logger
): Promise<void> {
  let detections = await scan(text);

  const filePath = editor.document.uri.fsPath;
  const fileContext = analyzeFileContext(filePath);
  detections = applyContextModifiers(detections, fileContext, text);

  const config = policyEngine.getConfig();
  detections = detections.filter(d => d.confidence >= config.minimumConfidence);

  if (detections.length === 0) {
    vscode.window.showInformationMessage('PromptShield: No sensitive data detected.');
    updateStatusBar(0);
    return;
  }

  const assessment = assessRisk(detections);
  updateStatusBar(detections.length, assessment.overallRisk);

  const sanitized = sanitize(text, detections);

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
    vscode.window.showInformationMessage(
      `PromptShield: ${detections.length} low-risk item(s) detected. ${detections.map(d => d.type).join(', ')}`
    );
    return;
  }

  if (result.action === UserAction.SANITIZE) {
    await vscode.env.clipboard.writeText(sanitized.sanitizedText);
    vscode.window.showInformationMessage('PromptShield: Sanitized version copied to clipboard.');
  } else if (result.action === UserAction.ALLOW) {
    policyEngine.recordOverride();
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
}
