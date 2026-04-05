import * as vscode from 'vscode';
import { Logger } from '../logging/logger';

export class DashboardPanel {
  private static currentPanel: DashboardPanel | undefined;
  private readonly panel: vscode.WebviewPanel;
  private readonly logger: Logger;
  private disposables: vscode.Disposable[] = [];

  private constructor(panel: vscode.WebviewPanel, logger: Logger) {
    this.panel = panel;
    this.logger = logger;

    this.panel.onDidDispose(() => this.dispose(), null, this.disposables);
    this.update();
  }

  static show(extensionUri: vscode.Uri, logger: Logger): void {
    if (DashboardPanel.currentPanel) {
      DashboardPanel.currentPanel.panel.reveal(vscode.ViewColumn.One);
      DashboardPanel.currentPanel.update();
      return;
    }

    const panel = vscode.window.createWebviewPanel(
      'promptshieldDashboard',
      'PromptShield Dashboard',
      vscode.ViewColumn.One,
      { enableScripts: true }
    );

    DashboardPanel.currentPanel = new DashboardPanel(panel, logger);
  }

  private async update(): Promise<void> {
    const stats = await this.logger.getStats();
    this.panel.webview.html = this.getHtml(stats);
  }

  private getHtml(stats: {
    total: number;
    byRisk: Record<string, number>;
    byAction: Record<string, number>;
    byType: Record<string, number>;
  }): string {
    const riskRows = Object.entries(stats.byRisk)
      .map(([risk, count]) => `<tr><td>${risk}</td><td>${count}</td></tr>`)
      .join('');

    const actionRows = Object.entries(stats.byAction)
      .map(([action, count]) => `<tr><td>${action}</td><td>${count}</td></tr>`)
      .join('');

    const typeRows = Object.entries(stats.byType)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([type, count]) => `<tr><td>${type}</td><td>${count}</td></tr>`)
      .join('');

    const preventionRate = stats.total > 0
      ? Math.round(((stats.byAction['sanitize'] || 0) + (stats.byAction['cancel'] || 0)) / stats.total * 100)
      : 0;

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>PromptShield Dashboard</title>
  <style>
    body {
      font-family: var(--vscode-font-family);
      color: var(--vscode-foreground);
      background: var(--vscode-editor-background);
      padding: 20px;
      max-width: 900px;
      margin: 0 auto;
    }
    h1 { color: var(--vscode-editor-foreground); margin-bottom: 8px; }
    h2 { color: var(--vscode-editor-foreground); margin-top: 24px; }
    .subtitle { color: var(--vscode-descriptionForeground); margin-bottom: 24px; }
    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .stat-card {
      background: var(--vscode-editor-inactiveSelectionBackground);
      border-radius: 8px;
      padding: 16px;
      text-align: center;
    }
    .stat-value {
      font-size: 2em;
      font-weight: bold;
      color: var(--vscode-editor-foreground);
    }
    .stat-label {
      color: var(--vscode-descriptionForeground);
      font-size: 0.9em;
      margin-top: 4px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 8px;
    }
    th, td {
      text-align: left;
      padding: 8px 12px;
      border-bottom: 1px solid var(--vscode-widget-border);
    }
    th {
      color: var(--vscode-descriptionForeground);
      font-weight: 600;
    }
    .risk-high { color: #f44336; }
    .risk-medium { color: #ff9800; }
    .risk-low { color: #4caf50; }
  </style>
</head>
<body>
  <h1>PromptShield Dashboard</h1>
  <p class="subtitle">AI Interaction Firewall — Last 7 days</p>

  <div class="stats-grid">
    <div class="stat-card">
      <div class="stat-value">${stats.total}</div>
      <div class="stat-label">Total Detections</div>
    </div>
    <div class="stat-card">
      <div class="stat-value">${preventionRate}%</div>
      <div class="stat-label">Prevention Rate</div>
    </div>
    <div class="stat-card">
      <div class="stat-value risk-high">${stats.byRisk['HIGH'] || 0}</div>
      <div class="stat-label">High Risk</div>
    </div>
    <div class="stat-card">
      <div class="stat-value risk-medium">${stats.byRisk['MEDIUM'] || 0}</div>
      <div class="stat-label">Medium Risk</div>
    </div>
  </div>

  <h2>By Risk Level</h2>
  <table>
    <tr><th>Risk Level</th><th>Count</th></tr>
    ${riskRows || '<tr><td colspan="2">No data yet</td></tr>'}
  </table>

  <h2>By User Action</h2>
  <table>
    <tr><th>Action</th><th>Count</th></tr>
    ${actionRows || '<tr><td colspan="2">No data yet</td></tr>'}
  </table>

  <h2>Top Detection Types</h2>
  <table>
    <tr><th>Type</th><th>Count</th></tr>
    ${typeRows || '<tr><td colspan="2">No data yet</td></tr>'}
  </table>
</body>
</html>`;
  }

  private dispose(): void {
    DashboardPanel.currentPanel = undefined;
    this.panel.dispose();
    for (const d of this.disposables) {
      d.dispose();
    }
    this.disposables = [];
  }
}
