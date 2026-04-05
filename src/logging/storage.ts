import * as fs from 'fs/promises';
import * as path from 'path';
import { LogEntry } from './schema';

export class LogStorage {
  private storagePath: string;

  constructor(storagePath: string) {
    this.storagePath = storagePath;
  }

  async initialize(): Promise<void> {
    await fs.mkdir(this.storagePath, { recursive: true });
  }

  private getLogFileName(date: string): string {
    return path.join(this.storagePath, `logs-${date}.json`);
  }

  private getTodayDate(): string {
    return new Date().toISOString().split('T')[0];
  }

  async append(entry: LogEntry): Promise<void> {
    const date = entry.timestamp.split('T')[0];
    const filePath = this.getLogFileName(date);

    let entries: LogEntry[] = [];
    try {
      const content = await fs.readFile(filePath, 'utf-8');
      entries = JSON.parse(content);
    } catch {
      // File doesn't exist yet; start with empty array
    }

    entries.push(entry);
    await fs.writeFile(filePath, JSON.stringify(entries, null, 2), 'utf-8');
  }

  async getEntries(date?: string): Promise<LogEntry[]> {
    const targetDate = date ?? this.getTodayDate();
    const filePath = this.getLogFileName(targetDate);

    try {
      const content = await fs.readFile(filePath, 'utf-8');
      return JSON.parse(content);
    } catch {
      return [];
    }
  }

  async getRecentEntries(count: number): Promise<LogEntry[]> {
    const files = await this.getLogFilesSorted();
    const allEntries: LogEntry[] = [];

    for (const file of files) {
      if (allEntries.length >= count) {
        break;
      }
      try {
        const content = await fs.readFile(file, 'utf-8');
        const entries: LogEntry[] = JSON.parse(content);
        allEntries.push(...entries);
      } catch {
        // Skip corrupted or unreadable files
      }
    }

    // Sort by timestamp descending and take the most recent N
    allEntries.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
    return allEntries.slice(0, count);
  }

  async getStats(): Promise<{
    total: number;
    byRisk: Record<string, number>;
    byAction: Record<string, number>;
    byType: Record<string, number>;
  }> {
    const stats = {
      total: 0,
      byRisk: {} as Record<string, number>,
      byAction: {} as Record<string, number>,
      byType: {} as Record<string, number>,
    };

    // Collect entries from the last 7 days
    const dates = this.getLastNDays(7);
    for (const date of dates) {
      const entries = await this.getEntries(date);
      for (const entry of entries) {
        stats.total++;

        stats.byRisk[entry.overallRiskLevel] =
          (stats.byRisk[entry.overallRiskLevel] ?? 0) + 1;

        stats.byAction[entry.userAction] =
          (stats.byAction[entry.userAction] ?? 0) + 1;

        for (const detection of entry.detections) {
          stats.byType[detection.type] =
            (stats.byType[detection.type] ?? 0) + 1;
        }
      }
    }

    return stats;
  }

  private getLastNDays(n: number): string[] {
    const dates: string[] = [];
    const now = new Date();
    for (let i = 0; i < n; i++) {
      const d = new Date(now);
      d.setDate(d.getDate() - i);
      dates.push(d.toISOString().split('T')[0]);
    }
    return dates;
  }

  private async getLogFilesSorted(): Promise<string[]> {
    try {
      const dirEntries = await fs.readdir(this.storagePath);
      const logFiles = dirEntries
        .filter(f => f.startsWith('logs-') && f.endsWith('.json'))
        .sort()
        .reverse() // most recent first
        .map(f => path.join(this.storagePath, f));
      return logFiles;
    } catch {
      return [];
    }
  }
}
