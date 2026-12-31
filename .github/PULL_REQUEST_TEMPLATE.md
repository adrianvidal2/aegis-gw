## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Security fix / hardening
- [ ] Feature / protocol support
- [ ] Maintainability / refactor (no behavior change)
- [ ] Documentation / benchmarks

## Verification Checklist

- [ ] `cargo test --locked --workspace` passes (all unit & E2E suites)
- [ ] `cargo clippy --locked --workspace --all-targets -- -D warnings` passes with zero warnings
- [ ] `node --check crates/aegis-proxy/src/ui/app.js` passes (if UI changed; zero external CDNs / zero npm)
- [ ] `aegis-gw check-config` passes on `config/aegis-gw.example.toml`, `config/aegis-gw.production.example.toml`, and `deploy/quickstart.toml`
- [ ] `aegis-gw redteam --fail-on-bypass` passes with `ASR = 0.0%` and `FPR = 0.0%`
- [ ] No `unsafe` code introduced; fail-closed invariants preserved
