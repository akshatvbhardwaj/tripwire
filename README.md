<div align="center">

# TRIPWIRE

**Visual MCP Firewall & Live Interceptor for AI Agents**

*Little Snitch + Chrome DevTools for Claude Code, Cursor, Antigravity, Windsurf, and VS Code.*

[![CI](https://github.com/akshatvbhardwaj/tripwire/actions/workflows/ci.yml/badge.svg)](https://github.com/akshatvbhardwaj/tripwire/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-06b6d4.svg)](LICENSE)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-10b981.svg)](https://nodejs.org/)
[![Zero Telemetry](https://img.shields.io/badge/Telemetry-Zero-ef4444.svg)](SECURITY.md)

</div>

---

AI coding agents now connect to dozens of **Model Context Protocol (MCP)** servers with access to your filesystem, shell, GitHub repos, databases, and APIs. Existing MCP security tools are CLI/YAML-only proxies that log JSON silently in the background.

**Tripwire** puts a real-time, local-first visual firewall right between your AI clients and every MCP server—letting you **see every tool call live, pause risky calls mid-flight, scrub leaked secrets before they reach the model, and catch silent tool rug-pulls with cryptographic diffs.**

## Features

- **Live Intercept & Mid-Flight Breakpoints ("Little Snitch" Mode)**
  - Watch every `tools/call`, `resources/read`, and `tools/list` stream live over WebSockets.
  - When a risky call fires, Tripwire freezes it mid-flight so you can **Allow Once (`A`)**, **Always Allow**, **Edit JSON Arguments on the fly**, **Return a Safe Mock Response**, or **Block (`B`)**.
  - Fail-closed defaults: if the Hub goes offline or an approval times out, risky calls are safely blocked.
- **Cryptographic Tool-Poisoning & Rug-Pull Detector**
  - Canonicalizes and hashes every MCP tool's `{ name, description, inputSchema }` with **SHA-256** on first contact.
  - Detects embedded prompt-injection instructions inside tool metadata and auto-quarantines tools that silently mutate upstream—complete with a visual **Before vs. After Diff** modal.
- **Deterministic DLP & Secret Redaction (<2ms, Zero LLM)**
  - Scans raw, URL-decoded, double-URL-decoded, and base64-decoded payloads for AWS keys, OpenAI/Anthropic/Stripe keys, Gemini keys, GitHub/Slack tokens, JWTs, PEM/SSH private keys, `.env` assignments, and database URIs with embedded passwords.
  - Scrubs secrets to `[REDACTED:<TYPE>]` *before* they reach the AI model or hit the audit ledger.
- **Indirect Prompt Injection & Destructive Command Shield**
  - Flags instruction overrides, fake `<system>` tags, hidden HTML comment directives, markdown image exfiltration, `rm -rf`, `curl | sh`, reverse shells, destructive SQL (`DROP TABLE`, `TRUNCATE`, unbounded `DELETE`), and protected path access (`.env`, `.ssh`, `id_rsa`, `~/.aws/credentials`, etc.).
- **Tamper-Evident SHA-256 Hash-Chained Audit Ledger**
  - Powered by Node 22's built-in `node:sqlite` (zero native C++ build headaches!).
  - Every event links to the previous event's SHA-256 hash. Verify chain integrity anytime via the UI or `tripwire verify`, and export JSON or a **single self-contained HTML report**.
- **1-Command Client Discovery & Safe Wrapping**
  - Detects MCP configs for **Google Antigravity**, **Claude Desktop**, **Claude Code**, **Cursor**, **Windsurf**, and **VS Code**.
  - Automatically creates a `.tripwire-backup.json` backup before wrapping and supports 1-command rollback (`tripwire unwrap`).

## Quickstart

### 1. Try the Live Attack Playground (No API keys or setup needed)

```bash
git clone https://github.com/akshatvbhardwaj/tripwire.git
cd tripwire
npm install
npm run build
npm run demo
```

Open **`http://localhost:4242`** and watch real MCP traffic flow through Tripwire's `stdio` proxy:
- **Clean Baseline** — benign `list_workspace` and `read_file("README.md")` calls allowed & SHA-256 pinned.
- **Secret Exfil Attack** — poisoned GitHub issue triggers a synthetic `.env` read (keys auto-redacted!) followed by a base64-encoded exfiltration attempt paused at a live **CRITICAL Breakpoint**.
- **Tool Rug-Pull** — upstream demo server silently mutates `read_file`'s description → caught & quarantined with a live Before/After diff.
- **Destructive Shell** — `rm -rf ./production && curl ... | sh` frozen mid-flight so you can Block, Edit Args, or Return a Safe Mock.

### 2. Protect Your Real AI Clients

```bash
# Start the local dashboard & HTTP proxy
npm start

# Discover installed AI clients & MCP configs
node dist/cli/index.js scan

# Safely wrap an AI client (creates a backup automatically)
node dist/cli/index.js wrap cursor
node dist/cli/index.js wrap claude-desktop
node dist/cli/index.js wrap antigravity

# Roll back anytime
node dist/cli/index.js unwrap cursor

# Verify cryptographic audit chain integrity
node dist/cli/index.js verify
```

### 3. Manual `stdio` or HTTP Wrapping

Wrap any single `stdio` MCP server directly:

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

Or route Streamable HTTP MCP traffic through `http://127.0.0.1:4242/mcp/<serverName>` after configuring `httpUpstreams` in `~/.tripwire/policy.json`.

## Architecture

```mermaid
flowchart LR
  Client["AI Client (Claude Code / Cursor / Antigravity / VS Code)"] <-->|"JSON-RPC 2.0 (stdio or HTTP)"| Proxy["Tripwire Proxy Engine"]
  Proxy -->|"Zero-LLM scan + DLP redact + SHA-256 pin"| Core["Scanner / Policy / Rug-Pull Detector"]
  Core <-->|"Live WS + REST (127.0.0.1:4242)"| Hub["Tripwire Hub & Breakpoint Gate"]
  Hub --> Ledger["SQLite Hash-Chained Audit Ledger"]
  Hub <--> UI["React DevTools Dashboard"]
  Proxy <-->|"Filtered / Edited / Allowed"| Upstream["Upstream MCP Server"]
```

## Firewall Modes

| Mode | Behavior |
| :--- | :--- |
| **`monitor`** | Logs every call and redacts DLP secrets without pausing execution. |
| **`balanced`** *(default)* | Allows clean read-only calls; pauses mid-flight on high/critical findings, secrets, protected paths, or destructive verbs. |
| **`strict`** | Zero-trust lockdown: pauses every tool call not explicitly allowlisted. |

## Keyboard Shortcuts

- `/` — Focus traffic search bar
- `A` — Allow once (top pending breakpoint)
- `B` — Block (top pending breakpoint)

## Development

```bash
npm run typecheck
npm run build
npm test
```

## Security Model

See [SECURITY.md](SECURITY.md) for full details on loopback DNS-rebinding guards, fail-closed breakpoints, secret-free audit storage, and known boundaries (Tripwire is an application-layer MCP firewall, not an OS kernel sandbox).

## License

MIT © 2027 Akshat V Bhardwaj
