# vitna-mandate

Python runtime for the **Agent Mandate Protocol v1 (`am/1`)**: a fail-closed caveat-lattice and budget enforcement engine for Google AP2, OpenAI/Stripe ACP, Stripe/Tempo MPP, and HTTP 402/x402.

Licensed under Apache-2.0. Wire-compatible with `@vitna/mandate` (TypeScript/Node.js) and verified against the shared conformance vectors in [`convexityos/agent-mandate`](https://github.com/convexityos/agent-mandate).

## Install

```bash
pip install vitna-mandate
```

Requires Python 3.10+ and `cryptography>=41.0.0`.

## Highlights

- **RFC 8785 canonical JSON & Ed25519 JWS (`did:key`):** deterministic signing and verification for `am/1` mandate chains.
- **Exact 9-dp `Decimal` money arithmetic:** floats are rejected fail-closed.
- **Caveat lattice (`narrows`, `meet_caveats`, `fold_meet`):** strict monotonic attenuation across delegated agent chains.
- **Durable `SqliteStore` & `Ledger`:** transactional spend reservation, velocity/burn-rate/task-ceiling/novel-merchant circuit breakers, and idempotent settlement.
- **Protocol interop adapters:** `vitna_mandate.interop.ap2`, `vitna_mandate.interop.acp`, `vitna_mandate.interop.mpp`, and `vitna_mandate.interop.x402`.
