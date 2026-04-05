can # PromptShield — AI Interaction Firewall

A VS Code extension that detects and sanitizes sensitive data before it reaches AI coding assistants like GitHub Copilot, Claude Code, and OpenAI Codex.

## The Problem

Developers using AI coding assistants unintentionally expose API keys, credentials, PII, and proprietary logic. PromptShield is the only tool that intercepts secrets **before they leave your machine** — not after the fact, not at commit time, but at the exact moment you try to share them.

## Features

- **20+ Detection Patterns** — AWS keys, OpenAI/Anthropic API keys, GitHub tokens, JWTs, database connection strings, PII, and more
- **Multi-Layer Detection** — Regex patterns, entropy analysis, base64 decoding, and evasion detection
- **Smart Risk Scoring** — LOW / MEDIUM / HIGH with context-aware confidence adjustment
- **Automatic Sanitization** — Replaces secrets with safe placeholders while preserving code structure
- **False Positive Management** — Context modifiers reduce noise for test files, documentation, and known placeholders
- **Policy Profiles** — Personal (lenient), Team (balanced), Enterprise (strict/blocking)
- **Clipboard Interception** — Scans content when you copy code
- **Real-time Diagnostics** — Inline warnings in the editor
- **Dashboard** — Analytics showing detection stats over the last 7 days
- **Local-First** — Everything runs on your machine; no data leaves to external services

## Installation

### From Source

```bash
git clone <repo-url>
cd promptshield
npm install
npm run compile
```

Then press `F5` in VS Code to launch the Extension Development Host.

### VS Code Marketplace

Coming soon.

## Usage

### Automatic Protection

PromptShield runs automatically once installed:

1. **Copy Protection** — When you copy code, PromptShield scans it for secrets and shows a modal if sensitive data is found
2. **Document Scanning** — (When enabled) Scans files as you type and shows inline diagnostics
3. **On-Demand Scan** — Use `Cmd+Shift+S` (Mac) or `Ctrl+Shift+S` to scan the current selection

### Commands

| Command | Description |
|---------|-------------|
| `PromptShield: Scan Current Document` | Scan the active file for secrets |
| `PromptShield: Scan Selection` | Scan selected text |
| `PromptShield: Show Dashboard` | Open the analytics dashboard |
| `PromptShield: Show Welcome` | Show the onboarding walkthrough |
| `PromptShield: Set Policy Profile` | Switch between Personal/Team/Enterprise |

### When a Secret is Detected

- **HIGH Risk** — Blocking modal with options: Send Sanitized / Allow Once / Cancel
- **MEDIUM Risk** — Confirmation modal
- **LOW Risk** — Non-blocking info banner

## Configuration

### VS Code Settings

```json
{
  "promptshield.profile": "personal",     // "personal" | "team" | "enterprise"
  "promptshield.enabled": true,
  "promptshield.scanOnType": false,        // Enable real-time document scanning
  "promptshield.scanClipboard": true,
  "promptshield.minimumConfidence": 0.5    // 0.0 - 1.0
}
```

### Project-Level Config

Create `.promptshield/config.json` in your project root:

```json
{
  "profile": "team",
  "overrides": {
    "minimumConfidence": 0.7,
    "requireJustification": true
  }
}
```

### Allowlist

Create `.promptshield/allowlist.json` to suppress known false positives:

```json
{
  "global": ["192.168.1.100", "admin@company.com"],
  "patterns": ["sk-test-.*"],
  "files": ["**/*.test.ts", "**/__mocks__/**"]
}
```

## Detection Coverage

### Cloud Credentials
AWS Access/Secret Keys, GCP Service Accounts, Azure Connection Strings

### AI & SaaS API Keys
OpenAI, Anthropic, GitHub, Stripe, Slack Webhooks, Twilio, HuggingFace

### Infrastructure
SSH/PEM Private Keys, JWT Tokens, Database Connection Strings, Redis URLs, Internal IPs

### PII
Email Addresses, Phone Numbers, SSNs, Credit Card Numbers (Luhn-validated)

### Code Patterns
Hardcoded Passwords, Bearer Tokens, Base64-Encoded Secrets, Environment Variable Fallbacks

## Policy Profiles

| Setting | Personal | Team | Enterprise |
|---------|----------|------|------------|
| HIGH risk | Warn | Block | Block |
| MEDIUM risk | Log | Warn | Warn |
| Allow Override | Yes | Yes | No |
| Require Justification | No | No | Yes |
| Max Overrides/Session | Unlimited | 5 | 0 |

## Architecture

```
src/
├── extension.ts              # Entry point
├── interceptors/             # Clipboard, command, document hooks
├── detection/                # Regex, entropy, evasion, PII detectors
│   └── rules/                # Pattern definitions by category
├── risk/                     # Risk scoring and context analysis
├── sanitization/             # Secret replacement engine
├── policy/                   # Profiles, allowlist, policy engine
├── ui/                       # Modals, banners, dashboard, onboarding
├── logging/                  # Event logging and storage
├── config/                   # Configuration loading and merging
└── utils/                    # Entropy, debounce, helpers
```

## Development

```bash
npm install          # Install dependencies
npm run compile      # Build
npm run watch        # Build in watch mode
npm test             # Run tests
```

## Testing

```bash
npx mocha out/test/**/*.test.js
```

44 tests covering:
- Detection accuracy for all pattern types
- False positive handling
- Risk scoring and context analysis
- Sanitization correctness
- Performance benchmarks (<50ms for 1000-line scans)

## License

MIT
