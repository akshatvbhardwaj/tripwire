# Contributing to Tripwire

Thanks for helping make AI agents safer and more transparent!

## Quick Setup

```bash
git clone https://github.com/akshatvbhardwaj/tripwire.git
cd tripwire
npm install
npm run build
npm test
```

## Running the Live Demo

```bash
npm run demo
```

Open `http://localhost:4242` to inspect intercepted calls, live breakpoints, rug-pull diffs, and the SHA-256 audit ledger.

## Contribution Ideas

- New deterministic DLP / prompt-injection rules with unit tests in `src/core/scanner.ts`
- Additional AI client config detectors in `src/cli/config-manager.ts`
- Improved visual diffing or keyboard shortcuts in `ui/src/`
- Real-world MCP server compatibility tests

## Pull Request Checklist

1. Run `npm run typecheck`, `npm run build`, and `npm test`.
2. Never include real API keys or tokens in tests or fixtures (use synthetic tokens).
3. Keep runtime dependencies minimal and preserve zero-telemetry local-first behavior.
