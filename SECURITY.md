# Security Policy

## Reporting a Vulnerability

Tripwire is a local-first security tool designed to protect AI agent workflows over the Model Context Protocol (MCP). If you discover a bypass, injection evasion, secret-redaction miss, or proxy vulnerability, please report it responsibly:

- Open a private security advisory on GitHub Security Advisories for `akshatvbhardwaj/tripwire`, or contact the maintainer directly before posting public exploit details.
- Include the Tripwire version, MCP transport (`stdio` or Streamable HTTP), reproduction steps, and expected vs. actual verdict.

## Security Model & Known Boundaries

- **Application-layer mediation:** Tripwire enforces policies on MCP traffic routed through its `stdio` or HTTP proxy. It is not an OS kernel sandbox and cannot intercept tools that bypass the proxy.
- **Loopback binding & DNS rebinding protection:** The local Hub binds to `127.0.0.1` by default and validates the HTTP `Host` header against loopback hosts.
- **Fail-closed defaults:** When an interactive breakpoint times out without human approval, Tripwire defaults to `block`.
- **No raw secrets in audit storage:** All request/response previews written to the SQLite audit ledger pass through deterministic DLP redaction before hashing and persistence.
- **Deterministic scanner:** Threat and DLP checks run locally with zero LLM calls and zero outbound telemetry.
