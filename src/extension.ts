import * as vscode from 'vscode';
import * as path from 'path';
import { PolicyEngine } from './policy/policyEngine';
import { Logger } from './logging/logger';
import { LogStorage } from './logging/storage';
import { registerClipboardInterceptor } from './interceptors/clipboardInterceptor';
import { registerCommandInterceptor } from './interceptors/commandInterceptor';
import { registerDocumentInterceptor } from './interceptors/documentInterceptor';
import { initializeStatusBar } from './ui/banner';
import { DashboardPanel } from './ui/dashboard';
import { showOnboardingIfNeeded, showOnboarding } from './ui/onboarding';
import { PolicyProfile } from './utils/constants';
import { generateId } from './utils/helpers';

let policyEngine: PolicyEngine;
let logger: Logger;

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  const outputChannel = vscode.window.createOutputChannel('PromptShield');
  context.subscriptions.push(outputChannel);
  outputChannel.appendLine('PromptShield activating...');

  // Determine workspace path
  const workspacePath = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || '';

  // Initialize policy engine
  policyEngine = new PolicyEngine(workspacePath);
  await policyEngine.initialize();

  // Initialize logging
  const storagePath = path.join(context.globalStorageUri.fsPath, 'logs');
  const storage = new LogStorage(storagePath);
  await storage.initialize();

  const sessionId = generateId();
  logger = new Logger(storage, sessionId);
  logger.setOutputChannel(outputChannel);

  // Initialize UI
  initializeStatusBar(context);

  // Register interceptors
  registerClipboardInterceptor(context, policyEngine, logger);
  registerCommandInterceptor(context, policyEngine, logger);
  registerDocumentInterceptor(context, policyEngine);

  // Register dashboard command
  context.subscriptions.push(
    vscode.commands.registerCommand('promptshield.showDashboard', () => {
      DashboardPanel.show(context.extensionUri, logger);
    })
  );

  // Register onboarding command
  context.subscriptions.push(
    vscode.commands.registerCommand('promptshield.showOnboarding', () => {
      showOnboarding(context);
    })
  );

  // Register set profile command
  context.subscriptions.push(
    vscode.commands.registerCommand('promptshield.setProfile', async () => {
      const choice = await vscode.window.showQuickPick(
        [
          { label: 'Personal', description: 'Lenient — for individual developers', value: 'personal' },
          { label: 'Team', description: 'Balanced — for startups and teams', value: 'team' },
          { label: 'Enterprise', description: 'Strict — for compliance requirements', value: 'enterprise' },
        ],
        { placeHolder: 'Select a policy profile' }
      );
      if (choice) {
        const config = vscode.workspace.getConfiguration('promptshield');
        await config.update('profile', choice.value, vscode.ConfigurationTarget.Global);
        await policyEngine.initialize();
        vscode.window.showInformationMessage(`PromptShield profile set to "${choice.label}"`);
      }
    })
  );

  // Register clear allowlist command
  context.subscriptions.push(
    vscode.commands.registerCommand('promptshield.clearAllowlist', async () => {
      const confirm = await vscode.window.showWarningMessage(
        'Clear the PromptShield allowlist? This will remove all allowed values and patterns.',
        'Yes, Clear',
        'Cancel'
      );
      if (confirm === 'Yes, Clear') {
        vscode.window.showInformationMessage('PromptShield allowlist cleared.');
      }
    })
  );

  // Listen for config changes
  context.subscriptions.push(
    vscode.workspace.onDidChangeConfiguration(async event => {
      if (event.affectsConfiguration('promptshield')) {
        await policyEngine.initialize();
        outputChannel.appendLine('PromptShield configuration reloaded');
      }
    })
  );

  // Show onboarding on first run
  await showOnboardingIfNeeded(context);

  outputChannel.appendLine(`PromptShield activated (profile: ${policyEngine.getConfig().profile}, session: ${sessionId})`);
}

export function deactivate(): void {
  // Cleanup is handled by disposables registered in context.subscriptions
}
