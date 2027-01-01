## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- Link any related issue, e.g. Fixes #123 -->

## Change Type

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature (non-breaking change adding functionality)
- [ ] Detection rule / scanner hardening (DLP, injection, evasion, taint)
- [ ] Security fix or threat-model hardening
- [ ] UI / UX improvement
- [ ] Documentation / CI / maintenance

## Verification Checklist

- [ ] `npm run typecheck` passes with zero errors
- [ ] `npm run build` succeeds (`build:server` and `build:ui`)
- [ ] `npm test` passes (new tests added for behavior changes or rule additions)
- [ ] No real API keys, tokens, or credentials committed (synthetic fixtures only)
- [ ] Zero outbound telemetry and minimal runtime dependencies preserved
- [ ] Documentation updated (`README.md`, `docs/RULES.md`, `docs/ARCHITECTURE.md`, or `CHANGELOG.md`) if behavior or rules changed

## Security & Compatibility Notes

<!-- Call out any policy schema changes, API contract updates, migration notes, or transport differences (stdio vs Streamable HTTP). -->
