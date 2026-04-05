# PromptShield — AI Interaction Firewall
## Product Requirements Document v2.0

---

# WHAT'S NEW IN v2

This document extends the original PRD with six additions that were absent but would materially affect product success:

1. Threat Model
2. Detection Coverage Expansion
3. False Positive Management System
4. Configuration & Policy Profiles
5. Competitive Positioning
6. Monetization & Go-To-Market
7. Roadmap (IDE portability + JetBrains)
8. Onboarding UX
9. Edge Cases & Evasion Patterns

---

# PART 1 — ORIGINAL PRD (preserved)

## Problem Statement

Developers using AI coding assistants (GitHub Copilot, Claude Code, OpenAI Codex) unintentionally expose API keys, internal endpoints, credentials, PII, and proprietary logic. No real-time safety layer exists inside the IDE to prevent this before data leaves the machine.

## Goal

Build an IDE-native system that:
- Detects sensitive content
- Sanitizes it automatically
- Explains risk clearly
- Allows controlled overrides
- Tracks user decisions

## Non-Goals (MVP)
- Not a full DLP replacement
- Not a repo scanner
- Not dependent on cloud APIs (local-first)

## Target Users
- Individual developers using AI assistants
- Startups adopting AI coding tools
- Enterprise engineering teams with compliance needs

## Core Features
1. Detection Engine (regex → entropy → semantic)
2. Risk Scoring (LOW / MEDIUM / HIGH)
3. Sanitization Engine
4. Intervention Layer (Allow / Sanitize & Send / Cancel)
5. Explanation Engine
6. Logging & Outcome Tracking

---

# PART 2 — ADDITIONS & GAPS ADDRESSED

---

## ADDITION 1: THREAT MODEL

*Why it's missing: without a clear threat model, detection rules get built backwards — reacting to known patterns rather than covering actual attack surfaces.*

### Threat Actors
| Actor | Motivation | Example |
|---|---|---|
| Developer (accidental) | Careless copy-paste | Pastes `.env` file into Copilot |
| Developer (intentional bypass) | "It'll be fine this once" | Clicks Allow Once on HIGH risk |
| Supply chain attacker | Injects prompts into codebase | Malicious comment triggers AI to exfiltrate |
| AI provider (data collection) | Training data harvesting | Your API keys end up in model weights |

### Attack Surfaces
```
1. Prompt injection via code comments
   - Attacker embeds instruction inside code review target
   - AI assistant follows embedded instruction instead of developer intent

2. Context window pollution
   - AI tools pull surrounding file context automatically
   - Sensitive file loaded as context without developer realizing

3. Multi-turn session leakage
   - Developer pastes sanitized version, then pastes raw version in follow-up
   - No cross-turn memory in PromptShield MVP

4. Encoded secrets
   - Base64 encoded API keys bypass regex detectors
   - Must handle: base64, hex, URL-encoded, ROT13 variants
```

### Trust Boundary Diagram
```
[Developer Machine]
      │
      ├── [VS Code]
      │       │
      │       ├── [PromptShield] ← TRUST BOUNDARY
      │       │         │
      │       │         ├── Detection (local, trusted)
      │       │         ├── Logging (local, trusted)
      │       │         └── Sanitization (local, trusted)
      │       │
      │       └── [AI Extension] → [External AI API] ← UNTRUSTED
      │
      └── [Filesystem / .env / config files]
```

**Key insight:** PromptShield must operate entirely inside the left side of this boundary. Any feature that crosses to the right side violates the core security guarantee.

---

## ADDITION 2: DETECTION COVERAGE EXPANSION

*The original PRD listed 7 patterns. Production needs 20+. Missing patterns are the ones most commonly leaked.*

### Complete Detection Rule Set (MVP)

#### Cloud Credentials
| Type | Pattern Notes | Risk |
|---|---|---|
| AWS Access Key | `AKIA[0-9A-Z]{16}` | HIGH |
| AWS Secret Key | 40-char alphanumeric after `aws_secret` | HIGH |
| GCP Service Account | JSON blob with `"type": "service_account"` | HIGH |
| Azure Connection String | `DefaultEndpointsProtocol=https;AccountName=` | HIGH |
| Azure Client Secret | UUID format near `client_secret` keyword | HIGH |

#### AI / SaaS API Keys
| Type | Pattern Notes | Risk |
|---|---|---|
| OpenAI Key | `sk-[A-Za-z0-9]{48}` | HIGH |
| Anthropic Key | `sk-ant-[A-Za-z0-9-]{90+}` | HIGH |
| GitHub Token | `ghp_[A-Za-z0-9]{36}` or `github_pat_` | HIGH |
| Stripe Key | `sk_live_[A-Za-z0-9]{24}` | HIGH |
| Slack Webhook | `hooks.slack.com/services/T.../B.../...` | HIGH |
| Twilio Auth Token | 32-char hex near `TWILIO` keyword | HIGH |
| HuggingFace Token | `hf_[A-Za-z0-9]{34}` | HIGH |

#### Infrastructure
| Type | Pattern Notes | Risk |
|---|---|---|
| Private SSH Key | `-----BEGIN RSA PRIVATE KEY-----` | HIGH |
| Private PEM | `-----BEGIN PRIVATE KEY-----` | HIGH |
| JWT Token | `eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+` | MEDIUM |
| DB Connection String | `postgres://`, `mongodb+srv://`, `mysql://` with credentials | HIGH |
| Redis URL with password | `redis://:password@` | HIGH |
| Internal IP ranges | RFC1918: 10.x, 172.16-31.x, 192.168.x | MEDIUM |
| Localhost endpoints | Internal ports (3306, 5432, 6379, 27017) | LOW |

#### PII
| Type | Pattern Notes | Risk |
|---|---|---|
| Email address | Standard RFC 5322 | MEDIUM |
| US Phone number | E.164 or common formats | MEDIUM |
| US SSN | `\d{3}-\d{2}-\d{4}` | HIGH |
| Credit card number | Luhn-validated, 13-16 digits | HIGH |
| Passport number | Country-specific formats (V1) | HIGH |

#### Code Patterns
| Type | Pattern Notes | Risk |
|---|---|---|
| Hardcoded password | `password = "..."` or `pwd = "..."` | HIGH |
| Bearer token in code | `Authorization: Bearer` followed by token | HIGH |
| Base64 encoded secret | Decoded value matches any above pattern | HIGH |

### Evasion Patterns (detect these too)

```typescript
// Pattern: Variable name obfuscation
const k = "AKIA...";  // variable name doesn't say "key" - still HIGH

// Pattern: String concatenation
const key = "AKIA" + "ABCD1234EFGH";  // must catch split secrets

// Pattern: Template literals
const url = `https://${apiKey}@internal.company.com`;

// Pattern: Base64 encoding
const encoded = "QUtJQUFCQ0QxMjM0RUZHSA==";  // decodes to AWS key

// Pattern: Environment reference with fallback (flag the default value)
const key = process.env.API_KEY || "sk-real-key-here";
```

---

## ADDITION 3: FALSE POSITIVE MANAGEMENT

*This is where most security tools die. If detection is too aggressive, developers disable it within a week.*

### Problem
- `192.168.1.1` appears in network programming tutorials
- `john@example.com` appears in placeholder documentation
- `sk-` prefix appears in non-key contexts

### Solution: Confidence + Context Scoring

```typescript
interface DetectionResult {
  type: string;
  match: string;
  confidence: number;        // 0.0 - 1.0
  contextScore: number;      // modifier based on surrounding code
  fileContext: FileContext;   // test file? config? README?
  isFalsePositiveCandidate: boolean;
}

// Context modifiers (applied to base confidence)
const contextModifiers = {
  inTestFile: -0.3,           // test files commonly have fake data
  inComment: -0.2,            // comments often have examples
  inDocstring: -0.2,
  inReadme: -0.4,             // READMEs commonly show example keys
  variableNameMatchesType: +0.3,  // variable named 'apiKey' near key pattern
  nearKeyword: +0.2,          // 'secret', 'token', 'password' nearby
  highEntropy: +0.2,          // entropy > 4.5 bits/char suggests real secret
  isPlaceholder: -0.8,        // matches known placeholder patterns
};
```

### Known Placeholder Patterns (auto-ignore)
```
your-api-key-here
INSERT_KEY_HERE
sk-XXXXXXXXXXXX
<YOUR_TOKEN>
[REDACTED]
example.com (in emails)
test@test.com
placeholder
dummy
fake
TODO
```

### User Allowlist System
```json
// .promptshield/allowlist.json
{
  "global": [
    "192.168.1.100",
    "admin@company.com"
  ],
  "patterns": [
    "sk-test-.*"
  ],
  "files": [
    "**/*.test.ts",
    "**/__mocks__/**"
  ]
}
```

### Feedback Loop
- When user clicks "Allow Once" → log it
- When same pattern allowed 3+ times → prompt: "Add to allowlist?"
- Report false positive rate in dashboard
- Target: <5% false positive rate

---

## ADDITION 4: CONFIGURATION & POLICY PROFILES

*The original plan has a single policy engine with no configuration surface. Different users need different settings.*

### Policy Profiles

```typescript
type PolicyProfile = 
  | 'personal'     // individual dev, lenient
  | 'team'         // startup, balanced
  | 'enterprise';  // strict, audit trail required

interface PolicyConfig {
  profile: PolicyProfile;
  
  // Per-risk-level behavior
  highRisk: 'block' | 'warn' | 'log';
  mediumRisk: 'warn' | 'log' | 'silent';
  lowRisk: 'log' | 'silent';
  
  // Override controls
  allowOnce: boolean;              // can user override?
  requireJustification: boolean;   // must explain why overriding?
  maxOverridesPerSession: number;  // enterprise: 0 = no overrides
  
  // Scope
  scanClipboard: boolean;
  scanOnType: boolean;
  scanOnAIInvoke: boolean;
  
  // Sensitivity
  minimumConfidence: number;       // 0.0 - 1.0, filter below this
}
```

### Default Profiles

| Setting | Personal | Team | Enterprise |
|---|---|---|---|
| HIGH risk | warn | block | block |
| MEDIUM risk | log | warn | warn |
| Allow Once | yes | yes | no |
| Require justification | no | no | yes |
| Max overrides/session | unlimited | 5 | 0 |
| Scan clipboard | yes | yes | yes |
| Scan on type | no | yes | yes |

### Configuration File
```json
// .promptshield/config.json (project-level, commit to repo for team defaults)
{
  "profile": "team",
  "overrides": {
    "minimumConfidence": 0.7,
    "requireJustification": true
  },
  "allowlist": {
    "files": ["**/*.test.ts"],
    "patterns": ["sk-test-.*"]
  }
}
```

```json
// ~/.promptshield/config.json (user-level, not committed)
{
  "profile": "personal",
  "overrides": {
    "scanOnType": false
  }
}
```

**Merge order:** enterprise policy > project config > user config

---

## ADDITION 5: COMPETITIVE POSITIONING

*The original plan doesn't address what already exists. This matters for differentiation and for not rebuilding what's solved.*

### Existing Tools & Why PromptShield is Different

| Tool | What It Does | Gap |
|---|---|---|
| GitGuardian | Scans git commits and PRs | Post-hoc, not real-time; doesn't intercept AI prompts |
| TruffleHog | Scans git history for secrets | Forensic, not preventive |
| Gitleaks | Pre-commit hook secret detection | Pre-commit, not pre-AI-prompt |
| Semgrep | Static code analysis | Not IDE-real-time; no AI interception |
| VS Code built-in | None for secrets | No detection at all |
| Copilot content filters | Server-side filtering | Happens after data leaves your machine |

### PromptShield Unique Position
```
"The only tool that intercepts secrets before they leave your machine 
 to an AI assistant — not after the fact, not at commit time, 
 but at the exact moment you try to share them."
```

### Differentiators
1. **Pre-flight, not post-mortem** — intercepts before data leaves
2. **AI-context-aware** — specifically designed for the AI coding workflow
3. **Local-first** — data never leaves the machine for detection
4. **Developer UX** — not a compliance tool wearing a developer costume

---

## ADDITION 6: MONETIZATION & GO-TO-MARKET

### Open Source Core (Community)
- Full detection engine
- Basic sanitization
- JSON logging
- Personal policy profile
- MIT license

**Why:** Developer trust requires open source. Security tools closed-source are DOA in developer communities.

### PromptShield Pro ($9/month per developer)
- Dashboard with analytics
- SQLite logging with search
- Team policy sync
- Slack/email alerts on HIGH risk events
- Custom detection rules

### PromptShield Enterprise (seat-based, $25/seat/month)
- Centralized policy management
- SIEM integration (Splunk, Datadog)
- Compliance reports (SOC2, ISO27001 evidence)
- Zero override mode (hard block, no exceptions)
- Audit trail export
- JetBrains support (V2)
- Priority support SLA

### GTM Strategy

**Phase 1 — Community (Month 1-3)**
- Launch on VS Code Marketplace
- Post on HackerNews, r/programming, r/netsec
- Write incident report-style blog: "We almost leaked our API keys to Copilot"
- Target: 1,000 installs

**Phase 2 — Startup Adoption (Month 3-6)**
- Reach out to Y Combinator companies
- Integrate with popular dev newsletters (TLDR, Bytes.dev)
- Create shareable team policy configs for common stacks
- Target: 10,000 installs, 50 Pro subscribers

**Phase 3 — Enterprise (Month 6-12)**
- SOC2 compliance use case positioning
- Direct outreach to DevSecOps teams
- Integration with existing security tooling
- Target: 5 enterprise contracts

---

## ADDITION 7: ROADMAP

### V1.0 — MVP (Weeks 1-4)
- Regex detection (20+ patterns)
- Risk scoring
- Basic sanitization
- Modal UI (HIGH/MEDIUM/LOW)
- JSON logging
- VS Code only

### V1.1 — Reliability (Weeks 5-8)
- Entropy-based detection
- Allowlist system
- False positive feedback loop
- Configuration file support
- Performance optimization (<20ms target)

### V1.2 — Team Features (Weeks 9-12)
- SQLite logging
- Policy profiles
- Team config sync via shared `.promptshield/config.json`
- Analytics dashboard (local webview)

### V2.0 — Platform (Months 4-6)
- JetBrains plugin (IntelliJ, WebStorm, PyCharm)
- Semantic detection (small local model, e.g., phi-3-mini)
- Git pre-commit hook integration
- SIEM export connectors

### V3.0 — Intelligence (Months 7-12)
- Cross-session pattern learning
- Anomaly detection (unusual code sharing patterns)
- AI prompt injection detection
- Team risk scoring and benchmarking

---

## ADDITION 8: ONBOARDING UX

*Most security tools have zero onboarding UX. Developers install, get confused by false positives, uninstall.*

### First Run Experience

```
Step 1: Welcome
  "PromptShield is now protecting your AI prompts.
   Here's what we'll watch for:"
  [Show animated demo of detection flow]
  [Next]

Step 2: Choose your profile
  [Personal] [Team] [Enterprise]
  "You can change this anytime in settings"
  [Continue]

Step 3: Test it
  "Try pasting this into a file:"
  [Shows fake AWS key example]
  "See how PromptShield responds →"
  [Interactive demo in a sandbox buffer]

Step 4: Done
  "You're protected. PromptShield runs silently until it finds something."
  [Open Dashboard] [Got it]
```

### Ongoing Education
- First HIGH risk detection: extra explanation of why it matters
- After first override: "You allowed this — here's how to add it to your allowlist to skip future warnings"
- Weekly summary (opt-in): "This week: 3 detections, 0 exposures"

---

## ADDITION 9: EDGE CASES & TECHNICAL GOTCHAS

*These are the things that will break a naive implementation in production.*

### VS Code API Limitations

**Clipboard interception:**
```typescript
// VS Code does NOT expose a clipboard change event.
// Options:
// 1. Override copy command (breaks if user uses terminal copy)
// 2. Poll clipboard every 500ms (battery drain, feels wrong)
// 3. Intercept via keybinding override (best UX, most reliable)

// Recommended approach: keybinding override
vscode.commands.registerCommand('editor.action.clipboardCopyAction', async () => {
  const selection = editor.selection;
  const text = editor.document.getText(selection);
  
  const result = await detectionEngine.scan(text);
  if (result.riskLevel === 'HIGH') {
    // Show modal before allowing copy
    await showInterventionModal(result);
  } else {
    // Allow copy normally
    await vscode.env.clipboard.writeText(text);
  }
});
```

**AI command interception:**
- Copilot: No public interception hooks exist. Best effort via command override.
- Claude Code: Extension API may expose hooks in future. Track.
- Cursor: Custom AI features have more hook surface area.

### Large File Performance

```typescript
// Problem: scanning 10,000 line file on every keystroke = UI freeze
// Solution: incremental scanning

class IncrementalScanner {
  private lastScannedVersion: number = -1;
  private cachedResults: Map<number, DetectionResult[]> = new Map();

  async scanDocument(document: vscode.TextDocument, change: vscode.TextDocumentChangeEvent) {
    // Only scan changed ranges, not the full document
    for (const change of event.contentChanges) {
      const affectedLines = this.getLinesInRange(change.range);
      const lineResults = await this.scanLines(affectedLines, document);
      this.updateCache(affectedLines, lineResults);
    }
    
    return this.aggregateResults();
  }
}
```

### Multi-line Secret Detection

```typescript
// Problem: some secrets span multiple lines
// -----BEGIN RSA PRIVATE KEY-----
// MIIEowIBAAKCAQEA...
// -----END RSA PRIVATE KEY-----

// Solution: scan raw text blocks, not line-by-line
// Patterns for multi-line should use DOTALL flag equivalent
const privateKeyPattern = /-----BEGIN [A-Z ]+ KEY-----[\s\S]+?-----END [A-Z ]+ KEY-----/gm;
```

### Testing Strategy

```
Test Corpus (include in /test/fixtures/):
├── real_looking_secrets/      # Fake but realistic secrets
│   ├── aws_keys.txt
│   ├── jwt_tokens.txt
│   └── db_strings.txt
├── false_positives/           # Should NOT trigger
│   ├── example_code.ts
│   ├── documentation.md
│   └── test_files.spec.ts
├── edge_cases/
│   ├── base64_encoded.txt
│   ├── split_across_lines.txt
│   └── obfuscated_vars.ts
└── large_files/
    └── 10k_line_file.ts       # Performance test
```

**Performance benchmarks:**
```
Target:
- Single pattern match: <1ms
- Full document scan (1000 lines): <20ms
- Full document scan (10000 lines): <50ms
- Modal render: <16ms (one frame)
```

---

# PART 3 — UPDATED TECHNICAL ARCHITECTURE

## Revised Project Structure

```
promptshield/
│
├── src/
│   ├── extension.ts                    # Entry point, activation
│   │
│   ├── interceptors/
│   │   ├── clipboardInterceptor.ts     # Copy/paste hooks
│   │   ├── commandInterceptor.ts       # AI command interception
│   │   └── documentInterceptor.ts     # On-change scanning (debounced)
│   │
│   ├── detection/
│   │   ├── index.ts                    # Orchestrator
│   │   ├── regexDetector.ts            # Pattern matching
│   │   ├── entropyDetector.ts          # Shannon entropy (V1)
│   │   ├── piiDetector.ts              # PII-specific patterns
│   │   ├── evasionDetector.ts          # Base64, obfuscation (NEW)
│   │   └── rules/
│   │       ├── cloudCredentials.ts     # AWS, GCP, Azure
│   │       ├── aiApiKeys.ts            # OpenAI, Anthropic, etc.
│   │       ├── infrastructure.ts       # SSH, JWT, DB strings
│   │       └── pii.ts                  # Email, phone, SSN, CC
│   │
│   ├── risk/
│   │   ├── riskScorer.ts
│   │   └── contextAnalyzer.ts          # NEW: file context, test vs prod
│   │
│   ├── sanitization/
│   │   ├── sanitizer.ts
│   │   └── placeholders.ts             # NEW: placeholder mappings
│   │
│   ├── policy/
│   │   ├── policyEngine.ts
│   │   ├── profiles.ts                 # NEW: personal/team/enterprise
│   │   └── allowlist.ts                # NEW: allowlist management
│   │
│   ├── ui/
│   │   ├── modal.ts                    # Intervention modal
│   │   ├── banner.ts                   # Low-risk banner
│   │   ├── dashboard.ts                # NEW: analytics webview
│   │   └── onboarding.ts               # NEW: first-run experience
│   │
│   ├── logging/
│   │   ├── logger.ts
│   │   ├── schema.ts
│   │   └── storage.ts                  # JSON (MVP) → SQLite (V1.1)
│   │
│   ├── config/
│   │   ├── configLoader.ts             # NEW: merge user + project config
│   │   └── defaults.ts                 # NEW: default profile values
│   │
│   └── utils/
│       ├── constants.ts
│       ├── helpers.ts
│       ├── debounce.ts                 # NEW: async debounce utility
│       └── entropy.ts                  # NEW: Shannon entropy calculator
│
├── test/
│   ├── fixtures/                       # NEW: test corpus
│   ├── detection.test.ts
│   ├── riskScorer.test.ts
│   ├── sanitizer.test.ts
│   └── performance.test.ts             # NEW: latency benchmarks
│
├── .promptshield/
│   ├── config.json                     # Project-level config (NEW)
│   └── allowlist.json                  # Project allowlist (NEW)
│
├── package.json
├── tsconfig.json
└── README.md
```

---

# PART 4 — UPDATED SUCCESS METRICS

| Metric | MVP Target | V1.1 Target | V2.0 Target |
|---|---|---|---|
| Detection latency | <50ms | <20ms | <10ms |
| False positive rate | <15% | <8% | <5% |
| HIGH risk prevention rate | — | 90% | 95% |
| Override rate | — | <20% | <10% |
| Daily active users (post-launch) | 100 | 1,000 | 10,000 |
| VS Code Marketplace rating | — | 4.0+ | 4.5+ |

---

*PromptShield v2.0 PRD — April 2026*
*Status: Ready for development*
