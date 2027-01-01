# Changelog

All notable changes to **Tripwire** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2027-01-01

### Added
- **Unicode, Homoglyph & Hex Evasion Hardening (`src/core/scanner.ts`):**
  - NFKC normalization and stripping of zero-width, bidi override, and Unicode Tag block characters (`U+E0000..U+E007F`, `U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+206F`, `U+FEFF`), emitting critical finding `inj-unicode-smuggling`.
  - Cyrillic and Greek Latin-confusable homoglyph folding prior to prompt-injection matching.
  - Hex-encoded payload decoding (32+ even hex characters decoding to printable ASCII) alongside raw, URL-decoded, double-URL-decoded, and base64-decoded inspection.
  - `path.posix.normalize` traversal detection catching patterns such as `../../.env`, `%2e%2e/.ssh/id_rsa`, `file:///etc/passwd`, and `~/.tripwire/policy.json` (elevating traversal and self-config access to `critical` severity).
- **Session Secret-Taint Egress Guard (`src/core/taint.ts`):**
  - In-memory, bounded per-session taint registry storing SHA-256 hashes and short masked prefixes only (never raw secrets, never persisted to disk).
  - Detects outbound `tools/call` exfiltration of previously observed secrets across raw, reversed, base64, hex, and URL-encoded forms, emitting critical finding `dlp-tainted-secret-egress`.
- **Response Prompt-Injection Neutralization (`src/proxy/stdio-proxy.ts`, `src/proxy/http-proxy.ts`):**
  - Controlled by `policy.sanitizePromptInjection` (default `true`).
  - Wraps flagged response text in an explicit untrusted-data boundary (`[TRIPWIRE UNTRUSTED DATA — INDIRECT PROMPT INJECTION NEUTRALIZED]`) and neutralizes embedded HTML comment directives and spoofed `<system>` / `<developer>` / `<assistant_override>` tags.
- **Interactive Scan Test & Demo Reset APIs (`src/server/hub.ts`):**
  - `POST /api/scan/test` for testing arbitrary payloads against the live scanner (`request`, `response`, or `tool_definition`) without touching upstream servers.
  - `POST /api/demo/reset` to cleanly clear pending demo breakpoints and reset demo rug-pull lock entries while preserving audit ledger hash-chain integrity.
- **Critical Alert Webhooks:**
  - Optional `policy.webhookUrl` sending non-blocking JSON alerts (3s timeout) on critical threat findings and rug-pull alerts, guarded against SSRF.
- **CLI Diagnostics (`tripwire doctor`):**
  - New `tripwire doctor [--json]` command checking Node.js `>=22`, Hub reachability, `~/.tripwire` permissions, SHA-256 audit ledger integrity, and detected AI clients.
- **Repository Presence & Automation:**
  - Custom tactical dark-mode SVG hero banner (`docs/assets/tripwire-banner.svg`).
  - Deep engineering documentation: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/RULES.md`](docs/RULES.md).
  - Structured GitHub issue templates, PR template, weekly Dependabot config, and `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1).
- **Expanded Adversarial Test Suite:** 25+ automated tests covering evasion vectors, session taint egress, injection neutralization, CSRF/Origin checks, SSRF validation, invalid JSON handling, and proxy crash resilience.

### Changed
- **Hardened Loopback Hub Security:**
  - Strict `Origin` validation on mutating `/api/*` (`POST`/`PUT`/`DELETE`) requests and `/ws` WebSocket upgrades — allows missing `Origin` (CLI/`curl`) and loopback origins only, rejecting cross-site origins with `403`.
  - Strict schema validation on `PUT /api/policy` (modes, `breakpointTimeoutMs` bounds `5000..600000`, rule shapes, and SSRF validation rejecting `169.254.169.254`, `metadata.google.internal`, `0.0.0.0`, and non-HTTP(S) schemes in `httpUpstreams` and `webhookUrl`), returning `400 Bad Request` on invalid JSON or schema errors.
- **Hardened GitHub Actions CI (`.github/workflows/ci.yml`):** Explicit `permissions: { contents: read }`, concurrency cancellation, job timeout, and informational `npm audit --audit-level=high`.
- **Upgraded Documentation:** Expanded `README.md`, `SECURITY.md`, and `CONTRIBUTING.md`.

### Fixed
- Eliminated `inFlight` map leaks and hung clients in `stdio-proxy.ts` when an upstream MCP child process exits unexpectedly: Tripwire now immediately sends JSON-RPC error responses for all orphaned request IDs and clears the map.
- Handled malformed JSON request bodies in Hub routes with clean `400 Bad Request` responses instead of `500` errors.

## [0.1.0] - 2027-01-01

### Added
- **Live MCP Interceptor & Breakpoints:** Real-time `stdio` (`tripwire wrap-stdio`) and Streamable HTTP (`/mcp/<serverName>`) reverse proxies with fail-closed mid-flight approvals (`Allow Once`, `Always Allow`, `Edit Args`, `Mock Response`, `Block`).
- **Deterministic DLP Scanner & Redactor:** Zero-LLM detection and `[REDACTED:<TYPE>]` scrubbing across raw, URL-decoded, double-URL-decoded, and base64-decoded payloads (AWS, Anthropic, OpenAI, Stripe, Google/Gemini, GitHub, Slack, PEM private keys, JWTs, database URIs, and `.env` secret assignments).
- **Indirect Prompt Injection & Destructive Command Shield:** Detection for instruction overrides, role hijack/tag spoofing, hidden HTML directives, covert/markdown image exfiltration, `rm -rf`, `curl | sh`, reverse shells, obfuscated exec, `chmod 777`, `mkfs`/`dd`, `git push --force`, destructive SQL, and protected path access.
- **Cryptographic Tool-Poisoning & Rug-Pull Detector:** Canonical SHA-256 pinning of `{ name, description, inputSchema }` on `tools/list` with automatic quarantine and visual Before/After diffing.
- **Tamper-Evident Audit Ledger:** Node 22 built-in `node:sqlite` database with SHA-256 hash chaining, CLI verification (`tripwire verify`), and JSON/self-contained HTML export.
- **AI Client Discovery & Safe Wrapping:** Auto-detection, automatic `.tripwire-backup.json` backups, and 1-command rollback for Google Antigravity, Claude Desktop, Claude Code, Cursor, Windsurf, and VS Code.
- **React DevTools Dashboard & Live Attack Playground:** Real-time WebSocket traffic inspector with four built-in demo scenarios (`benign`, `secret-exfil`, `rugpull`, `destructive-shell`).
- **Initial Loopback Protections:** `127.0.0.1` binding by default, HTTP `Host` header DNS-rebinding guard, and JSON-RPC batch array rejection.

[0.2.0]: https://github.com/akshatvbhardwaj/tripwire/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/akshatvbhardwaj/tripwire/releases/tag/v0.1.0
