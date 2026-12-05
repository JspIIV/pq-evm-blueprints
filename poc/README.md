# PqPrivacyPool8288 recipient binding: proof of concept

Runs the pinned `PqPrivacyPool8288.sol` (byte-identical to `MuncleUscles/pq-evm-blueprints@228432a`,
`baselines/evm-leanpcs-verifier/contracts/`) in an in-process Cancun EVM (`@ethereumjs/vm` 8) and shows that a
spend whose proof is valid can be copied with a different `feeRecipient` and still settle.

```sh
npm ci
node poc.mjs
```

Expected output: on the pinned pool the copier's transaction succeeds (+1 ETH) and the honest one reverts with
`NullifierAlreadySpent`; on `PqPrivacyPool8288Fixed.sol` (recipient bound into `preimageHash`) the copier's
transaction reverts with `ClaimNotApproved` and the honest one succeeds (+1 ETH). Exit code 0 means all six
assertions held.

Files:

- `src/PqPrivacyPool8288.sol`: copy of the baseline (SHA-256 `d81eaa93e4f7a72d...`).
- `src/PqPrivacyPool8288Fixed.sol`: the baseline with `feeRecipient` added to `encodeSpendDepClaim96` and the
  `msg.sender` fallback replaced by `InvalidRecipient`.
- `src/Harness.sol`: `MockVerifier` (a sound stand-in: it accepts only the proof bytes registered for a
  `depsHash` and writes the same transient slots `0x8288`/`0x8289` as `LeanPcs8288Verifier`) and `Settler`
  (verify then spend in one transaction, the pattern the pool requires).
- `poc.mjs`: compiles with solc 0.8.30 (via-IR, optimizer 200, `cancun`), deploys, runs both scenarios.
