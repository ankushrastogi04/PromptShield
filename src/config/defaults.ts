export const DEFAULT_CONFIG = {
  profile: 'personal' as const,
  enabled: true,
  scanOnType: false,
  scanClipboard: true,
  scanOnAIInvoke: true,
  minimumConfidence: 0.5,
  debounceMs: 300,
  maxFileSizeKb: 500,
  logRetentionDays: 30,
};
