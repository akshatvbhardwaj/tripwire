# Contributing to Tripwire

Thank you for helping make Model Context Protocol (MCP) agent workflows safer, faster, and more transparent.

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## Architecture Map

```text
tripwire/
├── src/
│   ├── core/
│   │   ├── scanner.ts      # Deterministic DLP, normalization, homoglyphs, injection & cmd rules
│   │   ├── taint.ts        # In-memory session secret-taint egress registry (hash-only)
│   │   ├── policy.ts       # Firewall modes (monitor/balanced/strict), rule matching & SSRF validation
│   │   ├── rugpull.ts      # Canonical SHA-256 tool pinning, poisoning checks & quarantine state
│   │   ├── audit.ts        # node:sqlite SHA-256 hash-chained audit ledger
│   │   ├── paths.ts        # ~/.tripwire resolution & atomic 0600 file writes
│   │   └── types.ts        # Shared TypeScript contracts
│   ├── proxy/
│   │   ├── stdio-proxy.ts  # JSON-RPC 2.0 stdio wrapper + crash-safe in-flight tracking
│   │   └── http-proxy.ts   # Streamable HTTP (/mcp/<serverName>) reverse proxy
│   ├── server/
│   │   └── hub.ts          # Loopback HTTP + WebSocket Hub, CSRF/Host guards, REST API, HTML export
│   ├── cli/
│   │   ├── index.ts        # CLI commands (start, demo, wrap-stdio, scan, wrap, unwrap, verify, doctor)
│   │   └── config-manager.ts # AI client discovery, backup & safe wrapping
│   └── demo/               # Simulated rogue MCP server & Live Attack Playground scenarios
├── ui/                     # React 19 + Vite + Tailwind CSS v4 DevTools Dashboard
├── tests/                  # Vitest unit, adversarial evasion & E2E proxy tests
└── docs/                   # Architecture spec, deterministic rule catalog & visual assets
```

## Local Development Setup

**Prerequisites:** Node.js `>=22.0.0` (required for built-in `node:sqlite`) and `npm`.

```bash
git clone https://github.com/akshatvbhardwaj/tripwire.git
cd tripwire
npm install
npm run typecheck
npm run build
npm test
```

### Live Development Loop

```bash
# Watch server & UI together (Hub on http://127.0.0.1:4242)
npm run dev

# Or run the built Live Attack Playground
npm run build && npm run demo
```

## High-Impact Contribution Areas

1. **Deterministic Detection Rules (`src/core/scanner.ts`):**
   - Propose a rule via the [Detection Rule Proposal](.github/ISSUE_TEMPLATE/detection_rule.yml) issue template or open a PR.
   - Ensure regexes are linear-time (no nested quantifiers / ReDoS risks).
   - Add **both** true-positive and benign false-positive tests in `tests/scanner.test.ts`.
   - Document the rule ID, category, severity, and encoding coverage in [`docs/RULES.md`](docs/RULES.md).
2. **AI Client Config Detectors (`src/cli/config-manager.ts`):**
   - Add config paths for macOS, Linux, and Windows while preserving automatic `.tripwire-backup.json` backups and clean `tripwire unwrap` rollback.
3. **Proxy & Transport Hardening (`src/proxy/*`):**
   - Preserve fail-closed behavior and keep `stdio` and Streamable HTTP interception semantics aligned.
4. **Dashboard UX (`ui/src/`):**
   - Preserve keyboard accessibility, `prefers-reduced-motion`, dark tactical contrast, and zero external runtime trackers/CDNs.

## Security & Hygiene Rules for Contributors

- **Synthetic fixtures only:** Never commit real API keys, tokens, cookies, or private keys in tests, docs, or PR descriptions. Use clearly synthetic values (e.g., `AKIAIOSFODNN7EXAMPLE` or fake prefixed strings).
- **Zero telemetry:** Do not add analytics, crash reporting, remote font/script CDNs, or outbound network calls unrelated to proxied MCP upstreams or user-configured webhooks.
- **Minimal runtime dependencies:** Tripwire intentionally relies on Node.js 22 built-ins (`node:sqlite`, `node:crypto`, `node:http`) plus only `commander` and `ws`. Avoid adding runtime dependencies without a strong rationale.
- **Atomic writes & hash safety:** Persist config/lock updates via `writeFileAtomic` (`0o600`), never write raw secrets to disk, and never break audit hash-chain determinism.

## Pull Request Workflow

1. Fork the repository and create a branch from `main` (e.g., `feat/rule-gcp-sa-key` or `fix/stdio-timeout`).
2. Keep PRs focused and logically scoped.
3. Update relevant documentation (`README.md`, `docs/RULES.md`, `docs/ARCHITECTURE.md`, or `CHANGELOG.md`).
4. Verify locally before pushing:
   ```bash
   npm run typecheck
   npm run build
   npm test
   ```
5. Complete the checklist in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).

## Reporting Security Issues

Do **not** report security bypasses in public PRs or issues. Follow our coordinated disclosure process in [SECURITY.md](SECURITY.md).
