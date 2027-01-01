# Security Policy

Tripwire is a local-first security firewall for Model Context Protocol (MCP) traffic between AI coding clients and MCP tool servers. Because Tripwire sits directly on a trust boundary, we treat bypasses, evasion techniques, secret-redaction misses, and local Hub vulnerabilities with high priority.

## Supported Versions

| Version | Status | Security Fixes |
| :--- | :--- | :--- |
| `0.2.x` | Active | Yes |
| `0.1.x` | Maintenance | Critical fixes only — upgrade to `0.2.x` recommended |

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities, evasion bypasses, or secret-redaction misses.**

Instead, report responsibly via:

1. **GitHub Private Security Advisory (Preferred):**
   [https://github.com/akshatvbhardwaj/tripwire/security/advisories/new](https://github.com/akshatvbhardwaj/tripwire/security/advisories/new)

### What to Include
- Tripwire version (`tripwire --version`) and Node.js version (`node --version`)
- MCP transport (`stdio` via `wrap-stdio`, Streamable HTTP via `/mcp/<serverName>`, or Hub API/UI)
- Minimal reproduction steps using **synthetic credentials only** (never include live API keys or private data)
- Expected vs. actual verdict, HTTP status, or redacted output
- Potential impact (e.g., DLP bypass, CSRF, SSRF, taint evasion, audit ledger tampering)

### Disclosure & Response SLA
- **Acknowledgment:** Within **48 hours**
- **Initial triage & severity assessment:** Within **5 business days**
- **Fix target (Critical / High):** Within **14 days** (best-effort for open-source maintenance)
- **Fix target (Medium / Low):** Scheduled for the next minor release
- **Coordinated disclosure:** We appreciate a 90-day disclosure window (or until a patched release is published) and will gladly credit reporters in release notes unless anonymity is requested.

## Threat Model & Security Guarantees

Tripwire protects against threats traversing the MCP boundary between an AI client and upstream MCP servers:

| Threat | Mitigation |
| :--- | :--- |
| **Secret leakage to LLM / logs** | Deterministic DLP scanning and `[REDACTED:<TYPE>]` scrubbing across raw, URL, double-URL, base64, and hex variants *before* returning to the AI client or writing to SQLite. |
| **Encoded / indirect secret exfiltration** | In-memory session secret-taint registry (SHA-256 hashes + short masked prefixes only; never written to disk) flags tainted secrets leaving on subsequent `tools/call` requests. |
| **Unicode / homoglyph prompt-injection evasion** | NFKC normalization, zero-width/bidi/Unicode Tag block stripping, and Cyrillic/Greek confusable folding run prior to rule evaluation. |
| **Indirect prompt injection in tool outputs** | Flagged response text is wrapped in an explicit untrusted-data boundary and embedded directive tags (`<!-- ... -->`, `<system>`, `<developer>`, `<assistant_override>`) are neutralized when `sanitizePromptInjection` is enabled. |
| **Silent tool rug-pulls & metadata poisoning** | Canonical SHA-256 pinning of `{ name, description, inputSchema }` on `tools/list`; mutations and poisoned tool definitions are auto-quarantined. |
| **Audit log tampering** | Node 22 `node:sqlite` WAL database with sequential SHA-256 hash chaining (`prev_hash` → `event_hash`) verifiable via `tripwire verify`. |
| **Browser DNS rebinding & CSRF against local Hub** | Default bind to `127.0.0.1`, strict loopback `Host` header validation, and strict `Origin` header enforcement on mutating `/api/*` requests and `/ws` upgrades (`403` on cross-site origins). |
| **SSRF via policy configuration** | `httpUpstreams` and `webhookUrl` reject non-HTTP(S) schemes and cloud metadata / wildcard targets (`169.254.169.254`, `metadata.google.internal`, `0.0.0.0`). |
| **Fail-closed approvals & JSON-RPC smuggling** | Breakpoint timeouts, Hub disconnects, and shutdown resolve to `block`. JSON-RPC batch arrays and `tools/call` notifications without an `id` are rejected. |
| **Data exfiltration by Tripwire itself** | Zero telemetry, zero cloud calls, zero LLM API calls. The only outbound network calls Tripwire makes are to upstream MCP servers and any user-configured `webhookUrl`. |

## Explicit Non-Goals & Known Boundaries

Tripwire is an **application-layer MCP firewall**, not a general-purpose containment sandbox:

- **Not an OS kernel / container sandbox:** Tripwire cannot intercept actions taken by an AI agent outside the proxied MCP channel (e.g., direct shell tools not routed through Tripwire, IDE built-ins, or child processes spawning independent network sockets).
- **Not immune to privileged local attackers:** Any process running as the same OS user can read or modify `~/.tripwire/policy.json`, `~/.tripwire/tool-locks.json`, or `~/.tripwire/audit.db` directly (though modifying historical audit rows breaks the SHA-256 chain check).
- **Heuristic boundaries:** Deterministic rules are fast (`<2ms`) and predictable, but novel obfuscation, multi-stage split-payload encoding, or semantic prompt injections without known patterns may bypass static detection. Use least-privilege MCP server permissions and `strict` mode for sensitive environments.
- **No multi-user auth / TLS termination:** Tripwire Hub is designed for local loopback use (`127.0.0.1`). Do **not** expose the Hub directly to untrusted LANs or the public internet without an authenticating reverse proxy and TLS.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/RULES.md`](docs/RULES.md) for full engineering details.
