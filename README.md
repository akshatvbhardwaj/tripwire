<div align="center">

<img src="docs/assets/tripwire-banner.svg" alt="Tripwire — Visual MCP Firewall & Live Interceptor for AI Agents" width="100%" />

<br />

[![CI](https://github.com/akshatvbhardwaj/tripwire/actions/workflows/ci.yml/badge.svg)](https://github.com/akshatvbhardwaj/tripwire/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/Version-v0.2.0-ef4444?style=flat-square)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-06b6d4?style=flat-square)](LICENSE)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-10b981?style=flat-square)](https://nodejs.org/)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero-111827?style=flat-square)](SECURITY.md)

<br />

**Little Snitch + Chrome DevTools for Claude Code, Cursor, Antigravity, Windsurf, and VS Code.**
<br />
Inspect every MCP tool call live, pause risky actions mid-flight, scrub secrets before they reach the model, and catch silent tool rug-pulls with SHA-256 diffs.

</div>

---

AI coding agents increasingly connect to local and remote **Model Context Protocol (MCP)** servers holding credentials, filesystem access, shell runners, and database connections.

**Tripwire** sits transparently on the MCP JSON-RPC 2.0 boundary (`stdio` and Streamable HTTP) with **zero LLM calls, `<2ms` deterministic inspection, fail-closed human breakpoints, and a tamper-evident SHA-256 audit ledger**—all running 100% locally.

## Why Tripwire?

| Capability | Tripwire v0.2.0 | CLI-Only MCP Firewalls | Raw MCP Clients |
| :--- | :---: | :---: | :---: |
| Real-time visual traffic stream (`stdio` + HTTP) | **Yes** | Logs / stdout only | None |
| Mid-flight breakpoints (Allow / Edit Args / Mock / Block) | **Yes (fail-closed)** | Block or allow only | Blind execution |
| Deterministic DLP & redaction (raw, URL, base64, hex) | **Yes (`<2ms`, zero-LLM)** | Partial / static | None |
| Unicode Tag, zero-width & homoglyph evasion defense | **Yes (NFKC + folding)** | Rarely | None |
| Session secret-taint egress tracking (hash-only in-memory) | **Yes** | No | None |
| Indirect prompt-injection boundary neutralization | **Yes** | Alert / drop only | None |
| SHA-256 tool pinning, rug-pull quarantine & visual diff | **Yes** | Hash check / none | None |
| Tamper-evident `node:sqlite` SHA-256 audit ledger & HTML export | **Yes** | Flat JSONL logs | None |
| 1-command client discovery, backup & rollback | **Yes (6 clients)** | Manual config editing | N/A |
| Outbound telemetry / cloud dependency | **Zero** | Varies | Client-dependent |

## Screenshot Showcase

> Real-time interception dashboard and cryptographic rug-pull diff inspection running against live MCP `stdio` traffic.

| Live Intercept Dashboard & Breakpoint Gate | Tool Rug-Pull Quarantine & Before/After Diff |
| :---: | :---: |
| ![Tripwire Live Intercept Dashboard](docs/assets/dashboard-live.png) | ![Tripwire Rug-Pull Diff Modal](docs/assets/rugpull-diff.png) |

## 30-Second Quickstart

**Requirement:** Node.js `>=22.0.0` (uses built-in `node:sqlite`—zero native C++ build steps).

### 1. Launch the Live Attack Playground (zero API keys needed)

```bash
git clone https://github.com/akshatvbhardwaj/tripwire.git
cd tripwire
npm install
npm run build
npm run demo
```

Open **`http://127.0.0.1:4242`** to watch live MCP traffic across four built-in attack scenarios:
- **Clean Baseline** — benign `list_workspace` and `read_file("README.md")` calls allowed and SHA-256 pinned.
- **Secret Exfil Attack** — poisoned output triggers a synthetic `.env` read (keys auto-redacted to `[REDACTED:<TYPE>]` and taint-tracked) followed by an encoded exfiltration attempt frozen at a **CRITICAL Breakpoint**.
- **Tool Rug-Pull** — upstream demo server silently mutates `read_file`'s description → auto-quarantined with a visual **Before vs. After Diff**.
- **Destructive Shell** — `rm -rf` + `curl | sh` paused mid-flight so you can **Block (`B`)**, **Edit Args**, or **Return a Safe Mock**.

### 2. Run Environment Diagnostics

```bash
node dist/cli/index.js doctor
# Machine-readable output for scripts/CI:
node dist/cli/index.js doctor --json
```

Verifies Node.js `>=22`, Hub reachability, `~/.tripwire` permissions, SHA-256 audit chain integrity, and installed AI clients.

### 3. Protect Your Real AI Clients

```bash
# Start the local Hub & Streamable HTTP proxy
npm start

# Discover installed AI clients & MCP configs
node dist/cli/index.js scan

# Safely wrap a client (creates a .tripwire-backup.json automatically)
node dist/cli/index.js wrap cursor
node dist/cli/index.js wrap claude-desktop
node dist/cli/index.js wrap claude-code
node dist/cli/index.js wrap antigravity

# Roll back anytime in one command
node dist/cli/index.js unwrap cursor

# Verify cryptographic audit ledger integrity
node dist/cli/index.js verify
```

### 4. Manual `stdio` or Streamable HTTP Wrapping

Wrap any single `stdio` server directly:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "tripwire",
      "args": [
        "wrap-stdio",
        "--server", "filesystem",
        "--hub", "http://127.0.0.1:4242",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"
      ]
    }
  }
}
```

Or route Streamable HTTP MCP servers through `http://127.0.0.1:4242/mcp/<serverName>` after adding them to `httpUpstreams` in `~/.tripwire/policy.json` (SSRF-validated).

## Threat Detection Matrix

Every rule runs deterministically and locally with zero LLM latency. See the full specification in **[`docs/RULES.md`](docs/RULES.md)**.

| Category | Rule Family | What It Catches | Default Action (`balanced`) |
| :--- | :--- | :--- | :--- |
| **Secret DLP** | `dlp-*` | AWS, Anthropic, OpenAI, Stripe, Google/Gemini, GitHub, Slack, PEM keys, JWTs, DB URIs, `.env` assignments — raw, URL, double-URL, base64, and hex decoded | Redact `[REDACTED:<TYPE>]` + Pause |
| **Session Taint Egress** | `dlp-tainted-secret-egress` | Previously observed session secrets leaking out via later `tools/call` args (raw, reversed, base64, hex, URL) | Pause / Block (`critical`) |
| **Unicode & Homoglyph Evasion** | `inj-unicode-smuggling` | Unicode Tag blocks (`U+E0000..U+E007F`), zero-width/bidi splitting, Cyrillic & Greek confusable folding | Pause / Block (`critical`) |
| **Prompt Injection** | `inj-*` | Instruction overrides, `<system>`/`<developer>` tag spoofing, hidden HTML directives, covert & markdown image exfil | Neutralize boundary + Pause |
| **Destructive Shell & SQL** | `cmd-*`, `sql-destructive` | `rm -rf`, `curl \| sh`, reverse shells, obfuscated `eval`/`base64 -d \| sh`, `chmod 777`, `mkfs`/`dd`, `git push --force`, `DROP`/`TRUNCATE`/unbounded `DELETE` | Pause (`critical`/`high`) |
| **Protected Paths & Traversal** | `path-protected` | `.env*`, `.ssh`, `id_rsa`/`id_ed25519`, `.aws/credentials`, `/etc/passwd`, `mcp_config.json`, `~/.tripwire`, `../../` & `%2e%2e` traversal | Pause (`critical` on traversal/self-config) |
| **Suspicious Egress** | `egress-suspicious-host` | Tunneling / exfil hosts (`webhook.site`, `requestbin`, `ngrok`, `interact.sh`, `oastify`, `pipedream.net`, `pastebin.com`) | Pause (`critical`) |
| **Rug-Pull & Tool Poisoning** | `rug-pull-hash-mismatch`, `poison-*` | Silent description/schema mutation on `tools/list`, embedded instructions, and credential-harvesting tool metadata | Auto-Quarantine |

## Architecture

```mermaid
flowchart LR
  Client["AI Client\n(Claude / Cursor / Antigravity / VS Code)"] <-->|"JSON-RPC 2.0\n(stdio or HTTP)"| Proxy["Tripwire Proxy\n& Taint Guard"]
  Proxy -->|"Zero-LLM scan · DLP redact\nNFKC + SHA-256 pin"| Core["Scanner / Policy /\nRug-Pull Detector"]
  Core <-->|"Loopback WS + REST\n(Host + Origin CSRF guard)"| Hub["Tripwire Hub &\nBreakpoint Gate"]
  Hub --> Ledger["SQLite Audit Ledger\n(SHA-256 hash chain)"]
  Hub <--> UI["React 19 DevTools\nDashboard"]
  Proxy <-->|"Filtered / Edited /\nSanitized"| Upstream["Upstream MCP\nServer"]
```

Read the full deep dive in **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)** (lifecycle diagrams, taint registry, injection neutralization boundary, hash-chain specification, loopback CSRF/DNS-rebinding threat model, and SSRF validation).

## Firewall Modes & Shortcuts

| Mode | Behavior |
| :--- | :--- |
| **`monitor`** | Logs every call and redacts DLP secrets without pausing execution. |
| **`balanced`** *(default)* | Allows clean read-only calls; pauses mid-flight on high/critical findings, secrets, protected paths, or destructive/outbound verbs. |
| **`strict`** | Zero-trust lockdown: pauses every tool call not explicitly allowlisted. |

**Dashboard shortcuts:** `/` focus traffic search · `A` allow once (top pending breakpoint) · `B` block (top pending breakpoint).

## Development

```bash
npm run typecheck
npm run build
npm test
```

## Roadmap

- [x] Real-time `stdio` & Streamable HTTP interception with fail-closed breakpoints (`v0.1.0`)
- [x] Deterministic DLP scrubbing, SHA-256 tool pinning, and hash-chained `node:sqlite` ledger (`v0.1.0`)
- [x] Unicode Tag/zero-width smuggling, homoglyph folding & hex decoding (`v0.2.0`)
- [x] In-memory session secret-taint egress tracking (`v0.2.0`)
- [x] Response indirect prompt-injection neutralization boundary (`v0.2.0`)
- [x] Hub CSRF/Origin checks, strict policy/SSRF validation, `POST /api/scan/test` & `tripwire doctor` (`v0.2.0`)
- [ ] Optional signed policy bundles & team rule-pack imports
- [ ] Per-server outbound domain allowlists & rate limiting
- [ ] OS-native desktop tray companion & notifications

## Documentation & Community

- [Architecture & Threat Model (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)
- [Deterministic Detection Rules (`docs/RULES.md`)](docs/RULES.md)
- [Security Policy & Disclosure SLA (`SECURITY.md`)](SECURITY.md)
- [Changelog (`CHANGELOG.md`)](CHANGELOG.md)
- [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md)
- [Code of Conduct (`CODE_OF_CONDUCT.md`)](CODE_OF_CONDUCT.md)

## License

MIT © 2027 Akshat V Bhardwaj
