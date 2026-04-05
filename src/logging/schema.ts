export interface LogEntry {
  id: string;
  timestamp: string; // ISO 8601
  fileName: string;
  fileType: string;
  detections: Array<{
    type: string;
    match: string; // masked version
    confidence: number;
    riskLevel: string;
  }>;
  overallRiskLevel: string;
  userAction: string;
  sanitized: boolean;
  overrideReason?: string;
  profile: string;
  sessionId: string;
}
