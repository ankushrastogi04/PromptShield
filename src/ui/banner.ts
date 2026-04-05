import * as vscode from 'vscode';
import { RiskLevel } from '../utils/constants';
import { DetectionResult } from '../detection/types';

let statusBarItem: vscode.StatusBarItem | undefined;
let diagnosticCollection: vscode.DiagnosticCollection | undefined;

export function initializeStatusBar(context: vscode.ExtensionContext): void {
  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.command = 'promptshield.showDashboard';
  statusBarItem.text = '$(shield) PromptShield';
  statusBarItem.tooltip = 'PromptShield — AI Interaction Firewall';
  statusBarItem.show();
  context.subscriptions.push(statusBarItem);

  diagnosticCollection = vscode.languages.createDiagnosticCollection('promptshield');
  context.subscriptions.push(diagnosticCollection);
}

export function updateStatusBar(detectionCount: number, riskLevel?: RiskLevel): void {
  if (!statusBarItem) {
    return;
  }

  if (detectionCount === 0) {
    statusBarItem.text = '$(shield) PromptShield';
    statusBarItem.backgroundColor = undefined;
    statusBarItem.tooltip = 'No detections — all clear';
    return;
  }

  const icon = riskLevel === RiskLevel.HIGH ? '$(error)'
    : riskLevel === RiskLevel.MEDIUM ? '$(warning)' : '$(info)';

  statusBarItem.text = `${icon} PromptShield (${detectionCount})`;

  if (riskLevel === RiskLevel.HIGH) {
    statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
  } else if (riskLevel === RiskLevel.MEDIUM) {
    statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
  } else {
    statusBarItem.backgroundColor = undefined;
  }

  statusBarItem.tooltip = `${detectionCount} detection(s) found`;
}

export function updateDiagnostics(
  document: vscode.TextDocument,
  detections: DetectionResult[]
): void {
  if (!diagnosticCollection) {
    return;
  }

  const diagnostics: vscode.Diagnostic[] = detections
    .filter(d => !d.isFalsePositiveCandidate)
    .map(d => {
      const startPos = document.positionAt(d.position.start);
      const endPos = document.positionAt(d.position.end);
      const range = new vscode.Range(startPos, endPos);

      const severity = d.riskLevel === RiskLevel.HIGH
        ? vscode.DiagnosticSeverity.Error
        : d.riskLevel === RiskLevel.MEDIUM
          ? vscode.DiagnosticSeverity.Warning
          : vscode.DiagnosticSeverity.Information;

      const diagnostic = new vscode.Diagnostic(range, `${d.type}: ${d.description}`, severity);
      diagnostic.source = 'PromptShield';
      diagnostic.code = d.type;
      return diagnostic;
    });

  diagnosticCollection.set(document.uri, diagnostics);
}

export function clearDiagnostics(document: vscode.TextDocument): void {
  diagnosticCollection?.delete(document.uri);
}
