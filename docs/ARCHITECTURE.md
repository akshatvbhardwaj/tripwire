# Tripwire Architecture

This document describes the system design, interception lifecycles, cryptographic guarantees, and local security boundaries of **Tripwire v0.2.0**.

## High-Level System Design

Tripwire is a **local-first, application-layer MCP firewall** built on Node.js 22 with minimal runtime dependencies (`commander` and `ws`). All storage, cryptography, and HTTP/WebSocket serving use Node.js built-ins (`node:sqlite`, `node:crypto`, `node:http`, `node:child_process`).

```mermaid
flowchart TB
  subgraph ClientLayer["AI Client Layer"]
    Client["Claude Code / Cursor / Antigravity / Windsurf / VS Code"]
  end

  subgraph ProxyLayer["Interception Layer"]
    Stdio["stdio Proxy\n(tripwire wrap-stdio)"]
    Http["Streamable HTTP Proxy\n(POST /mcp/:serverName)"]
  end

  subgraph CoreLayer["Deterministic Security Core (<2ms, Zero-LLM)"]
    Scanner["Scanner & Redactor\n(NFKC · homoglyphs · hex/b64/URL)"]
    Taint["Session Secret-Taint Registry\n(In-memory SHA-256 hashes)"]
    Policy["Policy Engine\n(monitor / balanced / strict + SSRF guard)"]
    RugPull["Rug-Pull Detector\n(Canonical SHA-256 tool lockfile)"]
  end

  subgraph HubLayer["Tripwire Hub (127.0.0.1:4242)"]
    Gate["Loopback Guard\n(Host + Origin CSRF checks)"]
    BP["Live Breakpoint Gate\n(Fail-closed timeout)"]
    WS["WebSocket Stream (/ws)"]
    API["REST API (/api/*)"]
    Ledger["AuditLedger\n(node:sqlite WAL + SHA-256 chain)"]
    Webhook["Optional Webhook Alerting\n(SSRF-guarded, 3s timeout)"]
  end

  subgraph UILayer["Control Plane"]
    UI["React 19 DevTools Dashboard"]
  end

  subgraph UpstreamLayer["Upstream MCP Servers"]
    UpStdio["Local stdio MCP Process"]
    UpHttp["Remote / Local HTTP MCP Server"]
  end

  Client <-->|"JSON-RPC 2.0 (stdio)"| Stdio
  Client <-->|"JSON-RPC 2.0 (HTTP POST)"| Gate
  Gate --> Http

  Stdio --> Scanner
  Stdio --> Taint
  Stdio --> Policy
  Stdio --> RugPull
  Stdio <-->|"REST /api/internal/*"| Gate
  Stdio <-->|"Filtered JSON-RPC"| UpStdio

  Http --> Scanner
  Http --> Taint
  Http --> Policy
  Http --> RugPull
  Http <--> BP
  Http --> Ledger
  Http <-->|"Filtered HTTP POST"| UpHttp

  Gate --> API
  API --> BP
  API --> Ledger
  API --> Webhook
  BP --> WS
  Ledger --> WS
  WS <--> UI
  UI -->|"REST /api/*"| Gate
```

### Design Principles

1. **Zero-LLM hot path:** Every request/response inspection uses deterministic normalization, decoding, regex matching, and SHA-256 hashing. Typical overhead is under `2ms` with zero token cost and zero outbound model calls.
2. **Fail-closed mediation:** If an approval breakpoint times out, the Hub goes offline during an `ask` decision, or the Hub shuts down mid-flight, Tripwire resolves the call to `block`.
3. **Secret-free persistence:** Raw secrets are never written to SQLite, tool lockfiles, or the session taint registry.
4. **Atomic local state:** Configuration (`~/.tripwire/policy.json`) and tool pins (`~/.tripwire/tool-locks.json`) are written via temp-file + `fs.renameSync` with `0o600` permissions inside a `0o700` `TRIPWIRE_HOME` directory.

---

## JSON-RPC 2.0 Interception Lifecycle

Tripwire enforces identical security semantics across both supported MCP transports: **stdio** (`src/proxy/stdio-proxy.ts`) and **Streamable HTTP** (`src/proxy/http-proxy.ts`).

### Guardrails Applied Before Routing

- **Invalid JSON rejection:** Malformed payloads fail cleanly (`-32700` on stdio, HTTP `400` on HTTP proxy).
- **JSON-RPC batch blocking:** Batch arrays (`[...]`) are rejected (`-32600`) to prevent policy smuggling inside mixed batches.
- **Notification dropping (stdio):** `tools/call` and `resources/read` messages omitting an `id` are dropped because they cannot be reliably audited or answered with a synthetic error.

### Request & Response Sequence

```mermaid
sequenceDiagram
  autonumber
  participant C as AI Client
  participant P as Tripwire Proxy
  participant S as Scanner & Taint
  participant Pol as Policy & Locks
  participant H as Hub Breakpoint Gate
  participant U as Upstream MCP Server
  participant A as SQLite Audit Ledger

  C->>P: JSON-RPC tools/call (or resources/read)
  P->>Pol: Check tool quarantine status
  P->>S: scanRequest(args) + check tainted secret egress
  S-->>P: ThreatFinding[] + max severity
  P->>Pol: evaluate(server, tool, findings, isQuarantined)

  alt verdict == block
    P->>A: appendEvent(decision="block", redacted previews)
    P-->>C: result: { isError: true, content: "[Tripwire Blocked] ..." }
  else verdict == ask
    P->>H: Create pending breakpoint (timeout -> block)
    H-->>P: allow_once | allow_always | edit_args | mock_response | block
    Note over P,H: Hub offline or timeout => fail-closed block
  end

  opt allowed or edited
    P->>U: Forward original (or edited) JSON-RPC request
    U-->>P: JSON-RPC response
    P->>S: scanResponse(result)
    P->>S: Extract detected secrets into in-memory Taint Registry
    P->>S: redactPayload(result) -> [REDACTED:TYPE]
    P->>S: Neutralize indirect prompt injection (if enabled)
    P->>A: appendEvent(decision, findings, redacted previews)
    P-->>C: Sanitized / redacted JSON-RPC response
  end
```

### `tools/list` Pinning & Rug-Pull Detection

When an upstream server responds to `tools/list`:

1. Tripwire canonicalizes each tool definition by recursively sorting object keys across `{ name, description, inputSchema }` and hashing the serialized JSON with **SHA-256** (`hashToolDefinition` in `src/core/rugpull.ts`).
2. `scanToolDefinition` inspects descriptions and JSON schemas for embedded prompt-injection directives (`poison-inj-*`) and secret-harvesting instructions (`poison-secret-harvest`).
3. First contact: clean tools are pinned as `trusted`; poisoned tools are pinned as `poisoned` (and stripped from the returned `tools/list` when `autoQuarantineRugPulls` is `true`).
4. Subsequent contact: if the computed hash differs from the pinned hash, the tool transitions to `quarantined` with a full `RugPullDiff` (`previousHash`, `newHash`, `previousDescription`, `newDescription`, `previousSchema`, `newSchema`). Quarantined tools are omitted from `tools/list` and blocked on direct `tools/call` invocation until a human clicks **Trust Update** or **Keep Quarantined**.

### Stdio Proxy Crash Safety & In-Flight Hygiene

In `stdio-proxy.ts`, every forwarded request requiring a response is tracked in an `inFlight` map keyed by JSON-RPC `id`. If the upstream MCP child process crashes or exits unexpectedly while requests remain pending, Tripwire immediately emits JSON-RPC error responses for every orphaned request ID and clears the `inFlight` map—preventing hung AI clients and memory leaks.

---

## Session Secret-Taint Egress Tracking

Static DLP catches known token formats on egress, but cannot recognize arbitrary high-entropy secrets read from a local file unless it remembers what entered the session. Tripwire's **Session Secret-Taint Registry** (`src/core/taint.ts`) closes that gap without persisting sensitive material:

1. **Taint ingestion (inbound responses):** When `scanResponse` detects secrets inside a `tools/call` or `resources/read` response (e.g., reading `.env`), extracted secret values are hashed with SHA-256 and recorded in a bounded, in-memory `SessionTaintRegistry` (max `500` entries) alongside only a 4-character prefix and secret type. **Raw secret values are never stored in the registry or written to disk.**
2. **Egress inspection (outbound requests):** On every subsequent `tools/call`, Tripwire inspects outbound argument strings across normalized/decoded forms:
   - Raw value
   - Reversed string (and reversed decoded variants)
   - Base64-decoded payload (including shorter `>= 12` char chunks)
   - Hex-decoded payload (including shorter `>= 16` char chunks)
   - URL-decoded / double-URL-decoded payload
   - Unicode Tag-decoded & NFKC/confusable-normalized payloads
3. **Verdict:** Any match against a tainted hash emits the **critical** finding `dlp-tainted-secret-egress`, triggering immediate human review or auto-blocking (if `blockOnCritical` is enabled).

---

## Response Prompt-Injection Neutralization Boundary

Even when Tripwire detects indirect prompt injection inside a tool output (such as a poisoned GitHub issue, web page, or README), dropping the entire response can break legitimate agent workflows—while returning raw instructions can hijack the LLM.

When `policy.sanitizePromptInjection !== false` and `scanResponse` flags a `prompt-injection` finding:

1. Potentially authoritative directive markup is neutralized (Unicode Tag/bidi chars stripped; raw HTML comments `<!-- ... -->` replaced with `[neutralized comment]`; spoofed `<system>`, `<developer>`, `<assistant_override>`, and `<instructions>` tags rewritten to `[neutralized-*-tag]`).
2. Returned text content is wrapped inside explicit untrusted-data boundary markers:

```text
[TRIPWIRE UNTRUSTED DATA — INDIRECT PROMPT INJECTION NEUTRALIZED]
<neutralized tool output>
[END TRIPWIRE UNTRUSTED DATA]
```

3. The event decision is recorded as `redact` (if originally `allow`), surfaced visibly in the dashboard stream, and appended to the audit ledger.

---

## SHA-256 Hash-Chain Audit Ledger Specification

The audit ledger (`src/core/audit.ts`) uses Node.js 22's built-in `node:sqlite` (`DatabaseSync`) in **WAL (Write-Ahead Logging)** mode at `~/.tripwire/audit.db` (overridable via `TRIPWIRE_HOME`).

### Pre-Persistence Redaction

Before hashing or inserting any row, `AuditLedger.appendEvent()` passes both `requestPreview` and `responsePreview` through `redactPayload()`. Raw credentials matching DLP rules are replaced with `[REDACTED:<TYPE>]` prior to serialization and hashing.

### Chain Material & Formula

- **Genesis hash (`seq = 1`):** 64 zero characters (`"0".repeat(64)`).
- **Per-event hash:** SHA-256 hex digest of pipe-delimited (`|`) UTF-8 canonical fields:

```text
event_hash = SHA256(
  prev_hash
  | id
  | timestamp
  | server_name
  | method
  | tool_name
  | direction
  | decision
  | severity
  | latency_ms
  | findings_json
  | request_preview
  | response_preview
  | secrets_redacted
  | secret_types_json
  | rule_matched
)
```

### Verification Algorithm

`AuditLedger.verifyChain()` (invoked by `GET /api/audit/verify` and `tripwire verify`) iterates all rows in `ORDER BY seq ASC`:

1. Confirms `row.prev_hash === expectedPrev` (detects deletions, insertions, or reordering).
2. Recomputes `SHA256(material)` and confirms equality with `row.event_hash` (detects in-place modification of any audited field).
3. Advances `expectedPrev = row.event_hash`.

If verification fails, Tripwire returns `{ valid: false, brokenAtSeq, expectedHash, actualHash, latestHash, checkedAt }`, and `tripwire verify` exits with code `1`.

### Exports

`GET /api/audit/export?format=json|html` exports either structured JSON (including the live `verification` object) or a **single self-contained HTML report** with all dynamic fields HTML-escaped and zero external asset dependencies.

---

## Hub Security Model: Loopback CSRF, DNS Rebinding & SSRF

Because Tripwire Hub listens on localhost and exposes powerful controls (policy updates, breakpoint approvals, tool trust overrides), it treats any browser tab on the user's machine as a potential adversary.

### 1. Loopback Binding & DNS-Rebinding Guard

- Defaults to binding strictly on `127.0.0.1` (`port 4242`).
- Every HTTP request validates the `Host` header against exact loopback values (`localhost`, `127.0.0.1`, `[::1]`, with or without port). Any other `Host` header returns `403 Forbidden`.

### 2. Cross-Origin CSRF & WebSocket Origin Guard

- On mutating `/api/*` requests (`POST`, `PUT`, `DELETE`) and WebSocket `/ws` upgrade requests:
  - Missing `Origin` header is **allowed** so local CLI tools, `stdio-proxy` processes, and `curl` continue working.
  - Present `Origin` header must match a loopback HTTP origin (`http://localhost[:port]`, `http://127.0.0.1[:port]`, `http://[::1][:port]`).
  - Any cross-site `Origin` (e.g., `https://evil.example`) is rejected with `403 Forbidden`.

### 3. Request Validation & Body Limits

- `readBody()` caps request bodies at `5 MiB` to protect against memory exhaustion.
- Invalid JSON payloads return `400 Bad Request` (never `500`).
- `PUT /api/policy` validates every field:
  - `mode`: `'monitor' | 'balanced' | 'strict'`
  - `breakpointTimeoutMs`: numeric range `5_000` to `600_000`
  - Boolean toggles (`dlpRedaction`, `blockOnCritical`, `blockPromptInjection`, `autoQuarantineRugPulls`, `sanitizePromptInjection`)
  - `rules` entries (valid `server`, `tool`, `action`)
  - `httpUpstreams` & `webhookUrl` (SSRF validation below)

### 4. SSRF Validation (`httpUpstreams` & `webhookUrl`)

Policy-supplied URLs are validated before saving:

- **Allowed schemes:** `http:` and `https:` only (rejects `file:`, `ftp:`, `gopher:`, `javascript:`, etc.).
- **Blocked destinations:** Cloud instance metadata endpoints, link-local ranges, wildcard bind addresses, and IPv4-mapped IPv6 bypasses are explicitly rejected:
  - `169.254.169.254`, `169.254.170.2`, and the entire `169.254.*` link-local range
  - `metadata.google.internal`, `metadata.goog`, `metadata`
  - `fd00:ec2::254` (AWS IPv6 IMDS)
  - `0.0.0.0`, `::`, `::0`
  - IPv4-mapped IPv6 forms (`::ffff:169.254.*`, `::ffff:a9fe:*`, `::ffff:0.0.0.0`, `::ffff:0:0`)
- **`webhookUrl` restriction:** Must use `https://` for remote destinations, or loopback `http://127.0.0.1` / `http://localhost` / `http://[::1]` for local receivers.
- **Non-blocking delivery:** Critical finding and rug-pull webhook notifications use a `3s` abort timeout and swallow network errors so a slow or dead receiver never stalls proxy forwarding or crashes the Hub.

---

## Policy Evaluation Precedence

`PolicyEngine.evaluate()` resolves verdicts in strict deterministic order:

1. **Quarantine guard:** Quarantined or poisoned tools always return `block` (`quarantine-guard`).
2. **Explicit `block` rule:** Matching `server`/`tool` rule with `action: "block"` always wins.
3. **`monitor` mode:** Logs findings and redacts secrets, returning `allow` (`mode:monitor`).
4. **Hard critical block:** If `hasCritical && policy.blockOnCritical`, returns `block` (`critical-auto-block`).
5. **Explicit `ask` rule:** Pauses via breakpoint gate.
6. **Explicit `allow` rule:** Allows clean/non-critical calls; **still overrides to `ask` if a `critical` finding is present** (`critical-override`).
7. **`strict` mode:** Pauses every un-allowlisted call (`mode:strict`).
8. **`balanced` mode defaults:** Pauses on `critical`/`high` findings (`threat-detection`) or destructive/outbound tool names (`destructive-verb`); otherwise allows (`mode:balanced`).

---

## HTTP API Surface

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Liveness check, active URL, and firewall mode |
| `GET` | `/api/stats` | Aggregated call counts, redacted secret totals, lock counts, chain status |
| `GET` | `/api/events` | Filtered audit event query (`search`, `server`, `severity`, `decision`, `limit`) |
| `GET` | `/api/pending` | Currently paused mid-flight breakpoints |
| `POST` | `/api/pending/:id/resolve` | Resolve a breakpoint (`allow_once`, `allow_always`, `edit_args`, `mock_response`, `block`) |
| `GET` | `/api/policy` | Read active policy configuration |
| `PUT` | `/api/policy` | Validate and atomically update policy (with SSRF validation) |
| `POST` | `/api/scan/test` | Dry-run payload scanner (`request`, `response`, or `tool_definition`) |
| `GET` | `/api/locks` | List all SHA-256 tool lock entries and rug-pull diffs |
| `GET` | `/api/alerts` | Recent rug-pull and tool-poisoning alerts |
| `POST` | `/api/locks/:server/:tool/trust` | Accept updated tool hash and clear quarantine |
| `POST` | `/api/locks/:server/:tool/quarantine` | Manually quarantine a tool |
| `GET` | `/api/audit/verify` | Verify SHA-256 hash chain integrity |
| `GET` | `/api/audit/export?format=json\|html` | Download JSON or self-contained HTML audit report |
| `GET` | `/api/clients/discover` | Auto-discover local AI client MCP configs |
| `POST` | `/api/demo/run/:scenario` | Trigger Live Attack Playground scenario (`benign`, `secret-exfil`, `rugpull`, `destructive-shell`) |
| `POST` | `/api/demo/reset` | Clear pending demo breakpoints and reset demo lock entries (preserving audit chain) |
| `POST` | `/mcp/:serverName` | Streamable HTTP MCP reverse proxy endpoint |
| `WS` | `/ws` | Live event, breakpoint, lock, policy, and stats stream |

Internal endpoints used by `stdio-proxy` processes: `POST /api/internal/breakpoint`, `POST /api/internal/event`, and `POST /api/internal/tools-list`.

---

## See Also

- [Detection Rules Catalog (`docs/RULES.md`)](RULES.md)
- [Security Policy & Threat Model (`../SECURITY.md`)](../SECURITY.md)
- [Contributing Guide (`../CONTRIBUTING.md`)](../CONTRIBUTING.md)
