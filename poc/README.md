# HybridPq4337Account ERC-1271 replay PoC

`HybridPq4337Account.isValidSignature(hash, sig)` checks both keys over the raw application `hash`, with no
account address or chain id in the signed message. A signature the owner gives for one account is therefore
valid for every account that has the same keys, before and after the ECDSA sunset.

`poc.mjs` compiles the unmodified baseline (`src/PqSeedRatchetAndHybridAccount.sol`, identical to
`main@80798fa`) and a fixed copy (`src/HybridPq4337AccountFixed.sol`, which checks
`keccak256(abi.encode(ERC1271_DOMAIN, block.chainid, address(this), hash))`), deploys two accounts with the
same keys, and has the owner sign one Permit2-style `permitTransferFrom` of 100 tokens from account A to
Bob. Bob submits it for A, then resubmits the same signature with `owner = B`.

```sh
npm ci && node poc.mjs   # exit code 0
```

| account | phase | intended pull from A | replay against B | Bob gains |
| --- | --- | --- | --- | ---: |
| baseline | hybrid (ECDSA + PQ) | succeeds | succeeds | 200 |
| baseline | after `sunsetEcdsa` (PQ only) | succeeds | succeeds | 200 |
| fixed | hybrid | succeeds | reverts `bad sig` | 100 |
| fixed | PQ only | succeeds | reverts `bad sig` | 100 |

The PQ verifier is a sound stand-in that accepts only what the key holder signed; ECDSA is real
(`ecrecover`). The spender follows Permit2's signature-transfer layout, whose signed struct omits the owner.
