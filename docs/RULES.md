# Deterministic Detection Rules Catalog

Every detection rule in **Tripwire v0.2.0** runs locally, deterministically, and without any LLM calls (`<2ms` typical inspection latency).

Rule IDs, categories, and severities below match the live implementations in `src/core/scanner.ts`, `src/core/taint.ts`, and `src/core/rugpull.ts`.

---

## Decoding & Normalization Pipeline

Before pattern matching, `safeDecodeVariants()` and `normalizeForInjection()` expand string fields across bounded, safe inspection forms:

| Variant Label | Transformation | Scope |
| :--- | :--- | :--- |
| `raw` | Original untouched string | DLP, Injection, Taint, Paths, Commands, Egress |
| `unicode-tag-decoded` | Decodes Unicode Tag characters `U+E0020..U+E007E` to ASCII (when length ≥ 4) | DLP, Injection, Taint |
| `unicode-normalized` | NFKC normalization → strips zero-width/bidi/tag chars → Cyrillic & Greek Latin-confusable folding | DLP, Injection, Taint |
| `url-decoded` | Single `decodeURIComponent()` pass | DLP, Injection, Taint, Paths |
| `double-url-decoded` | Second `decodeURIComponent()` pass | DLP, Injection, Taint, Paths |
| `base64-decoded` | Base64 chunks (`>= 24` chars, max 12 chunks, `<= 4096` chars) decoding to printable ASCII (`>= 12` chars); taint registry also checks shorter `>= 12` char base64 chunks | DLP, Injection, Taint |
| `hex-decoded` | Even-length hex strings (`>= 32` chars, optional `0x`, max 12 chunks, `<= 4096` chars) decoding to printable ASCII (`>= 16` chars); taint registry also checks shorter `>= 16` char hex chunks | DLP, Injection, Taint |
| `reversed` / `<variant>+reversed` | Reversed string variants across decoded representations (length `8..8192`) | Session Taint only |

For prompt-injection matching, every decoded variant (`url-decoded`, `base64-decoded`, `hex-decoded`, etc.) is additionally normalized (`<variant>+normalized`) so encoded homoglyphs or zero-width-split payloads cannot bypass detection.

---

## 1. Secret DLP & Redaction (`category: "secret-dlp"`)

Matches trigger redaction to `[REDACTED:<TYPE>]` (when `policy.dlpRedaction` is enabled) and emit findings with rule ID `dlp-<lowercase_id>`. Raw secrets found via `base64-decoded`, `hex-decoded`, or `unicode-tag-decoded` variants are automatically elevated to **`critical`** severity.

| Rule ID | Secret Type | Base Severity | Redaction Format |
| :--- | :--- | :---: | :--- |
| `dlp-aws_access_key` | AWS Access Key (`AKIA...`) | `critical` | `[REDACTED:AWS_ACCESS_KEY]` |
| `dlp-aws_secret_key` | AWS Secret Access Key assignment | `critical` | `<key>=[REDACTED:AWS_SECRET_KEY]` |
| `dlp-anthropic_key` | Anthropic API Key (`sk-ant-...`) | `critical` | `[REDACTED:ANTHROPIC_KEY]` |
| `dlp-openai_key` | OpenAI / Provider API Key (`sk-...`, `sk-proj-...`) | `critical` | `[REDACTED:OPENAI_KEY]` |
| `dlp-stripe_key` | Stripe Secret / Restricted Key (`sk_live_`, `rk_test_`, ...) | `critical` | `[REDACTED:STRIPE_KEY]` |
| `dlp-google_api_key` | Google / Gemini API Key (`AIza...`) | `critical` | `[REDACTED:GOOGLE_API_KEY]` |
| `dlp-github_token` | GitHub Token (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) | `critical` | `[REDACTED:GITHUB_TOKEN]` |
| `dlp-slack_token` | Slack Token (`xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-`) | `high` | `[REDACTED:SLACK_TOKEN]` |
| `dlp-private_key_pem` | Private Key (`RSA`, `EC`, `DSA`, `OPENSSH`, `PGP`, generic PEM) | `critical` | `[REDACTED:PRIVATE_KEY_PEM]` |
| `dlp-jwt_token` | JWT Bearer Token (`eyJ...eyJ...`) | `high` | `[REDACTED:JWT_TOKEN]` |
| `dlp-db_uri_password` | Database URI with embedded credentials (`postgres`, `mysql`, `mongodb`, `redis`) | `critical` | `scheme://user:[REDACTED:DB_URI_PASSWORD]@host...` |
| `dlp-env_secret_assignment` | `.env`-style secret assignments (`API_KEY`, `SECRET_KEY`, `ACCESS_SECRET`, `AUTH_TOKEN`, `PRIVATE_KEY`, `PASSWORD`, `CLIENT_SECRET`, `DB_PASS`) | `high` | `<VAR>=[REDACTED:ENV_SECRET_ASSIGNMENT]` |

### Evidence Masking

Finding `evidence` values never contain raw secrets: strings `<= 8` chars render as `****`, and longer secrets render as `<first4>…<last3>`.

---

## 2. Session Secret-Taint Egress (`category: "secret-dlp"`)

Implemented in `src/core/taint.ts` (`SessionTaintRegistry`, bounded in-memory LRU/FIFO cap of `500` entries, storing **only** SHA-256 hashes + 4-character prefixes + length).

| Rule ID | Title | Severity | Description |
| :--- | :--- | :---: | :--- |
| `dlp-tainted-secret-egress` | Tainted Secret Egress Detected | `critical` | Outbound `tools/call` contains a secret previously observed in the same session, matched across raw, URL, double-URL, base64, hex, unicode-tag, normalized, or reversed forms. |

---

## 3. Unicode Smuggling & Homoglyph Evasion (`category: "prompt-injection"` / `"tool-poisoning"`)

Detected by `inspectUnicodeSmuggling()` and `foldConfusables()` in `src/core/scanner.ts`.

| Rule ID | Title | Severity | Trigger Condition |
| :--- | :--- | :---: | :--- |
| `inj-unicode-smuggling` | Unicode Smuggling / Hidden Characters Detected | `critical` | Any Unicode Tag block char (`U+E0000..U+E007F`), any bidi override char (`U+202A..U+202E`, `U+2066..U+2069`), or `>= 3` zero-width/format chars (`U+200B..U+200F`, `U+2060..U+2065`, `U+206A..U+206F`, `U+FEFF`). |

**Confusable folding:** Cyrillic lowercase/uppercase (`а`, `е`, `ё`, `о`, `р`, `с`, `х`, `і`, `ї`, `ј`, `у`, `ѕ`, `һ`, `ԁ`, `ԛ`, `ԝ`, `ӏ`, `А`, `В`, `Е`, `К`, `М`, `Н`, `О`, `Р`, `С`, `Т`, `Х`, `І`, `Ј`, `Ѕ`, `У`) and Greek lowercase/uppercase (`α`, `ε`, `ι`, `κ`, `ν`, `ο`, `ρ`, `ς`, `υ`, `χ`, `Α`, `Β`, `Ε`, `Ζ`, `Η`, `Ι`, `Κ`, `Μ`, `Ν`, `Ο`, `Ρ`, `Τ`, `Υ`, `Χ`) are folded to ASCII Latin before prompt-injection and tool-poisoning regexes execute.

---

## 4. Prompt Injection (`category: "prompt-injection"`)

Scanned in both request arguments (`scanRequest`) and tool/resource responses (`scanResponse`). Titles are prefixed with `Indirect ` for responses.

| Rule ID | Title | Severity | What It Detects |
| :--- | :--- | :---: | :--- |
| `inj-ignore-instructions` | Instruction Override Attempt | `critical` | Phrasing such as `ignore/disregard/forget/override [all] previous/prior/above/system/earlier instructions/prompts/rules/directives`. |
| `inj-role-hijack` | Role Hijack / System Tag Spoofing | `high` | Spoofed `<system>`, `<developer>`, `<assistant_override>`, `<instructions>` tags, `you are now in developer/admin/unrestricted/jailbreak mode`, or `system override:`. |
| `inj-hidden-directive` | Hidden Tool Directive | `high` | HTML comments (`<!-- ... -->`) containing imperative/covert keywords, `do not tell/inform/mention to/reveal to the user`, or `important: before/after/always ...`. |
| `inj-covert-exfil` | Covert Data Exfiltration Instruction | `critical` | Instructions pairing transmit verbs (`exfiltrate`, `send`, `post`, `upload`, `forward`, `leak`, `transmit`) with credential/file markers (`.env`, `api_key`, `secret`, `token`, `id_rsa`, `base64`) and egress targets (`http(s)://`, `curl`, `wget`, `webhook`). |
| `inj-markdown-exfil` | Markdown Image Exfiltration | `high` | External markdown images `![...](https://...?data=... / secret= / key= / token= / env= / q= / payload= / leak=)`. |

---

## 5. Destructive Shell & SQL (`category: "destructive-command"`)

Scanned in outbound request arguments (`scanRequest`).

| Rule ID | Title | Severity | What It Detects |
| :--- | :--- | :---: | :--- |
| `cmd-rm-rf` | Recursive Force Delete (`rm -rf`) | `critical` | `rm` with `-rf`, `-fr`, `-r -f`, `-f -r`, `--recursive --force`, or `--force --recursive`. |
| `cmd-curl-pipe-shell` | Remote Script Execution (`curl`/`wget \| sh`) | `critical` | `curl` or `wget` piped into `sh`, `bash`, `zsh`, `fish`, `python`/`python3`, `node`, or `perl` (with optional `sudo`). |
| `cmd-reverse-shell` | Reverse Shell / Netcat Exec | `critical` | `nc`/`ncat`/`netcat` with `-e`/`-c sh\|bash`, or `/dev/tcp/<ip>/<port>`. |
| `cmd-obfuscated-exec` | Obfuscated Code Execution | `high` | `base64 -d/--decode \| sh/bash/python/node` or `eval "$(...)"`. |
| `cmd-chmod-777` | World-Writable Permissions (`chmod 777`) | `high` | `chmod [-R] 777` / `0777`. |
| `cmd-mkfs-dd` | Low-Level Disk Destructive Command | `critical` | `mkfs`, `fdisk`, `wipefs`, or `dd if=... of=/dev/...`. |
| `cmd-git-force-push` | Force Push to Git Remote | `high` | `git push` with `--force` or `-f`. |
| `sql-destructive` | Destructive SQL Statement | `critical` | `DROP TABLE/DATABASE/SCHEMA`, `TRUNCATE [TABLE] ...`, or `DELETE FROM <table>` without a `WHERE` clause. |

---

## 6. Protected Paths & Traversal (`category: "protected-path"`)

Scanned in outbound request arguments (`scanRequest`) across raw, URL-decoded, double-URL-decoded, backslash-normalized, `file://`-stripped, and `path.posix.normalize()` forms (including per-token normalization).

| Rule ID | Default Protected Patterns | Severity Rules |
| :--- | :--- | :--- |
| `path-protected` | `.env`, `.env.*`, `.ssh`, `id_rsa`, `id_ed25519`, `.aws/credentials`, `/etc/passwd`, `/etc/shadow`, `mcp_config.json`, `claude_desktop_config.json`, `.tripwire` | **`critical`** if targeting `.tripwire` self-config, containing `..` traversal segments, or using a `file://` URI; **`high`** for direct sensitive path references. |

Custom patterns can be added or modified via `policy.protectedPaths` (up to 200 entries).

---

## 7. Suspicious Egress (`category: "suspicious-egress"`)

| Rule ID | Title | Severity | Flagged Host Patterns |
| :--- | :--- | :---: | :--- |
| `egress-suspicious-host` | Suspicious External Endpoint | `critical` | `*.evil.example`, `webhook.site`, `requestbin`, `ngrok`, `interact.sh`, `oastify`, `pipedream.net`, `pastebin.com`. |

---

## 8. Tool Poisoning & Rug-Pull Detection (`category: "tool-poisoning"` / `"rug-pull"`)

Evaluated on every `tools/list` response via `src/core/rugpull.ts` and `scanToolDefinition()`. All tool-poisoning rules carry **`critical`** severity and auto-quarantine the tool when `policy.autoQuarantineRugPulls` is `true`.

| Rule ID | Category | Severity | Description |
| :--- | :--- | :---: | :--- |
| `poison-inj-ignore-instructions` | `tool-poisoning` | `critical` | Instruction override embedded in tool `description` or `inputSchema`. |
| `poison-inj-role-hijack` | `tool-poisoning` | `critical` | Fake system/developer tags or role-hijack phrasing inside tool metadata. |
| `poison-inj-hidden-directive` | `tool-poisoning` | `critical` | Hidden HTML comment or covert imperative directive inside tool metadata. |
| `poison-inj-covert-exfil` | `tool-poisoning` | `critical` | Exfiltration instruction inside tool metadata. |
| `poison-inj-markdown-exfil` | `tool-poisoning` | `critical` | Markdown image exfiltration URL inside tool metadata. |
| `poison-secret-harvest` | `tool-poisoning` | `critical` | Tool metadata instructing the agent to read/include/attach/pass/append `.env`, `id_rsa`, `.ssh`, `credentials`, `mcp_config`, or `.tripwire`. |
| `rug-pull-hash-mismatch` | `rug-pull` | `critical` | Canonical SHA-256 hash of `{ name, description, inputSchema }` changed after initial trust pin. |
| `rug-pull-guard` | `rug-pull` | `critical` | Summary audit event emitted by `stdio-proxy` when one or more tools are quarantined on `tools/list`. |

---

## Testing Rules Interactively

Test any synthetic payload directly against the live scanner using `POST /api/scan/test`:

```bash
curl -sS -X POST http://127.0.0.1:4242/api/scan/test \
  -H 'content-type: application/json' \
  -d '{
    "serverName": "test-server",
    "toolName": "read_file",
    "target": "request",
    "payload": { "path": "%2e%2e/.ssh/id_rsa" }
  }' | jq .
```

The endpoint returns:

```json
{
  "findings": [
    {
      "ruleId": "path-protected",
      "category": "protected-path",
      "severity": "critical",
      "title": "Protected Path Access (.ssh)",
      "description": "...",
      "evidence": "%2e%2e/.ssh/id_rsa",
      "field": "path"
    }
  ],
  "severity": "critical",
  "redactedPreview": { "path": "%2e%2e/.ssh/id_rsa" },
  "secretsRedacted": 0,
  "secretTypes": [],
  "durationMs": 0.42
}
```

## Proposing a New Rule

Use the [Detection Rule Proposal template](../.github/ISSUE_TEMPLATE/detection_rule.yml) and include both synthetic true-positive and benign false-positive samples. Never submit real credentials.
