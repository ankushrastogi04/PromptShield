import * as vscode from 'vscode';
import { scan } from '../detection';
import { applyContextModifiers, analyzeFileContext } from '../risk/contextAnalyzer';
import { assessRisk } from '../risk/riskScorer';
import { PolicyEngine } from '../policy/policyEngine';
import { updateStatusBar, updateDiagnostics, clearDiagnostics } from '../ui/banner';
import { debounce } from '../utils/debounce';

export function registerDocumentInterceptor(
  context: vscode.ExtensionContext,
  policyEngine: PolicyEngine
): void {
  const config = policyEngine.getConfig();

  if (!config.scanOnType) {
    return;
  }

  const debouncedScan = debounce(async (document: vscode.TextDocument) => {
    await scanDocument(document, policyEngine);
  }, 300);

  // Scan on text change (debounced)
  const changeListener = vscode.workspace.onDidChangeTextDocument(event => {
    if (event.contentChanges.length === 0) {
      return;
    }
    debouncedScan(event.document);
  });

  // Scan on document open
  const openListener = vscode.workspace.onDidOpenTextDocument(document => {
    debouncedScan(document);
  });

  // Clear diagnostics when document closes
  const closeListener = vscode.workspace.onDidCloseTextDocument(document => {
    clearDiagnostics(document);
  });

  // Scan active editor on start
  if (vscode.window.activeTextEditor) {
    debouncedScan(vscode.window.activeTextEditor.document);
  }

  context.subscriptions.push(changeListener, openListener, closeListener);
}

async function scanDocument(
  document: vscode.TextDocument,
  policyEngine: PolicyEngine
): Promise<void> {
  // Skip very large files
  const maxSize = 500 * 1024; // 500KB
  if (document.getText().length > maxSize) {
    return;
  }

  // Skip certain schemes
  if (document.uri.scheme !== 'file' && document.uri.scheme !== 'untitled') {
    return;
  }

  const text = document.getText();
  let detections = await scan(text);

  if (detections.length === 0) {
    clearDiagnostics(document);
    updateStatusBar(0);
    return;
  }

  const fileContext = analyzeFileContext(document.uri.fsPath);
  detections = applyContextModifiers(detections, fileContext, text);

  const config = policyEngine.getConfig();
  detections = detections.filter(d => d.confidence >= config.minimumConfidence);

  if (detections.length === 0) {
    clearDiagnostics(document);
    updateStatusBar(0);
    return;
  }

  const assessment = assessRisk(detections);
  updateStatusBar(detections.length, assessment.overallRisk);
  updateDiagnostics(document, detections);
}
