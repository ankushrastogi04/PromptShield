import * as vscode from 'vscode';

const ONBOARDING_SHOWN_KEY = 'promptshield.onboardingShown';

export async function showOnboardingIfNeeded(context: vscode.ExtensionContext): Promise<void> {
  const alreadyShown = context.globalState.get<boolean>(ONBOARDING_SHOWN_KEY, false);
  if (alreadyShown) {
    return;
  }
  await showOnboarding(context);
}

export async function showOnboarding(context: vscode.ExtensionContext): Promise<void> {
  const panel = vscode.window.createWebviewPanel(
    'promptshieldOnboarding',
    'Welcome to PromptShield',
    vscode.ViewColumn.One,
    { enableScripts: true }
  );

  panel.webview.html = getOnboardingHtml();

  panel.webview.onDidReceiveMessage(
    async (message: { command: string; profile?: string }) => {
      if (message.command === 'setProfile' && message.profile) {
        const config = vscode.workspace.getConfiguration('promptshield');
        await config.update('profile', message.profile, vscode.ConfigurationTarget.Global);
        vscode.window.showInformationMessage(`PromptShield profile set to "${message.profile}"`);
      }
      if (message.command === 'done') {
        panel.dispose();
      }
    },
    undefined,
    context.subscriptions
  );

  await context.globalState.update(ONBOARDING_SHOWN_KEY, true);
}

function getOnboardingHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Welcome to PromptShield</title>
  <style>
    body {
      font-family: var(--vscode-font-family);
      color: var(--vscode-foreground);
      background: var(--vscode-editor-background);
      padding: 40px;
      max-width: 700px;
      margin: 0 auto;
    }
    h1 { font-size: 2em; margin-bottom: 8px; }
    .subtitle { color: var(--vscode-descriptionForeground); margin-bottom: 32px; font-size: 1.1em; }
    .step { margin-bottom: 32px; }
    .step h2 { font-size: 1.2em; margin-bottom: 8px; }
    .step p { color: var(--vscode-descriptionForeground); line-height: 1.6; }
    .profiles {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 12px;
      margin: 16px 0;
    }
    .profile-card {
      background: var(--vscode-editor-inactiveSelectionBackground);
      border: 2px solid transparent;
      border-radius: 8px;
      padding: 16px;
      cursor: pointer;
      text-align: center;
      transition: border-color 0.2s;
    }
    .profile-card:hover { border-color: var(--vscode-focusBorder); }
    .profile-card.selected { border-color: var(--vscode-focusBorder); background: var(--vscode-list-activeSelectionBackground); }
    .profile-card h3 { margin: 0 0 8px 0; }
    .profile-card p { font-size: 0.85em; margin: 0; }
    .example-box {
      background: var(--vscode-textCodeBlock-background);
      border-radius: 6px;
      padding: 16px;
      font-family: var(--vscode-editor-font-family);
      font-size: 0.9em;
      margin: 12px 0;
      white-space: pre;
      overflow-x: auto;
    }
    .detection-demo {
      background: var(--vscode-inputValidation-warningBackground);
      border: 1px solid var(--vscode-inputValidation-warningBorder);
      border-radius: 6px;
      padding: 12px;
      margin: 8px 0;
    }
    .btn {
      display: inline-block;
      padding: 10px 24px;
      border-radius: 4px;
      cursor: pointer;
      font-size: 1em;
      border: none;
      margin-top: 16px;
    }
    .btn-primary {
      background: var(--vscode-button-background);
      color: var(--vscode-button-foreground);
    }
    .btn-primary:hover { background: var(--vscode-button-hoverBackground); }
    .features { list-style: none; padding: 0; }
    .features li { padding: 6px 0; }
    .features li::before { content: "\\2713 "; color: #4caf50; font-weight: bold; margin-right: 8px; }
  </style>
</head>
<body>
  <h1>Welcome to PromptShield</h1>
  <p class="subtitle">Your AI Interaction Firewall is now active.</p>

  <div class="step">
    <h2>What PromptShield Protects</h2>
    <ul class="features">
      <li>API keys and cloud credentials</li>
      <li>Database connection strings</li>
      <li>Private keys and tokens</li>
      <li>Personal identifiable information (PII)</li>
      <li>Hardcoded passwords and secrets</li>
    </ul>
  </div>

  <div class="step">
    <h2>Choose Your Profile</h2>
    <p>Select the profile that best fits your workflow.</p>
    <div class="profiles">
      <div class="profile-card" onclick="selectProfile('personal', this)">
        <h3>Personal</h3>
        <p>Lenient warnings. Best for solo developers.</p>
      </div>
      <div class="profile-card" onclick="selectProfile('team', this)">
        <h3>Team</h3>
        <p>Balanced protection. Best for startups.</p>
      </div>
      <div class="profile-card" onclick="selectProfile('enterprise', this)">
        <h3>Enterprise</h3>
        <p>Strict blocking. Best for compliance.</p>
      </div>
    </div>
  </div>

  <div class="step">
    <h2>How It Works</h2>
    <p>When you copy or send code to an AI assistant, PromptShield scans for sensitive data:</p>
    <div class="example-box">const apiKey = "AKIAIOSFODNN7EXAMPLE";
const dbUrl = "postgres://admin:secret@prod-db:5432/app";</div>
    <div class="detection-demo">
      <strong>PromptShield detected:</strong><br>
      - AWS Access Key (HIGH risk)<br>
      - Database Connection String (HIGH risk)<br><br>
      <em>Recommended: Send sanitized version instead</em>
    </div>
  </div>

  <button class="btn btn-primary" onclick="finish()">Got it, I'm protected!</button>

  <script>
    const vscode = acquireVsCodeApi();
    let selectedProfile = 'personal';

    function selectProfile(profile, element) {
      selectedProfile = profile;
      document.querySelectorAll('.profile-card').forEach(el => el.classList.remove('selected'));
      element.classList.add('selected');
      vscode.postMessage({ command: 'setProfile', profile });
    }

    function finish() {
      vscode.postMessage({ command: 'done' });
    }
  </script>
</body>
</html>`;
}
