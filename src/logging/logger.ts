import { generateId, maskString } from '../utils/helpers';
import { LogEntry } from './schema';
import { LogStorage } from './storage';

export class Logger {
  private storage: LogStorage;
  private sessionId: string;
  private outputChannel: any | undefined;

  constructor(storage: LogStorage, sessionId: string) {
    this.storage = storage;
    this.sessionId = sessionId;
  }

  setOutputChannel(channel: any): void {
    this.outputChannel = channel;
  }

  async logDetection(params: {
    fileName: string;
    fileType: string;
    detections: Array<{
      type: string;
      match: string;
      confidence: number;
      riskLevel: string;
    }>;
    overallRiskLevel: string;
    userAction: string;
    sanitized: boolean;
    overrideReason?: string;
    profile: string;
  }): Promise<LogEntry> {
    const entry: LogEntry = {
      id: generateId(),
      timestamp: new Date().toISOString(),
      fileName: params.fileName,
      fileType: params.fileType,
      detections: params.detections.map(d => ({
        type: d.type,
        match: maskString(d.match, 4),
        confidence: d.confidence,
        riskLevel: d.riskLevel,
      })),
      overallRiskLevel: params.overallRiskLevel,
      userAction: params.userAction,
      sanitized: params.sanitized,
      overrideReason: params.overrideReason,
      profile: params.profile,
      sessionId: this.sessionId,
    };

    await this.storage.append(entry);

    if (this.outputChannel) {
      this.outputChannel.appendLine(
        `[PromptShield] ${entry.timestamp} | ${entry.overallRiskLevel} risk | ` +
        `${entry.detections.length} detection(s) in ${entry.fileName} | ` +
        `Action: ${entry.userAction}`
      );
    }

    return entry;
  }

  async getStats(): Promise<{
    total: number;
    byRisk: Record<string, number>;
    byAction: Record<string, number>;
    byType: Record<string, number>;
  }> {
    return this.storage.getStats();
  }
}
