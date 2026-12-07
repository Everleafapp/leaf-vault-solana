# Audit preparation

The Solana Leaf Vault has **not** been audited. This folder is the pack for a reviewer: what is in scope, the
properties the code must keep, and the threats we considered. It was written by the authors, so treat it as a map,
not as evidence.

| file | contents |
|---|---|
| [SCOPE.md](SCOPE.md) | files, lines, build, how to run every test, what is out of scope |
| [INVARIANTS.md](INVARIANTS.md) | the properties the program must keep, each with the code that enforces it and the test that checks it |
| [THREAT-MODEL.md](THREAT-MODEL.md) | actors, assets, attacks and the answer to each, and open questions |

Dated 2026-12-07, at the commit that adds this folder.
