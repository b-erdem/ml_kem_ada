# ml_kem_ada

[![CI](https://github.com/b-erdem/ml_kem_ada/actions/workflows/ci.yml/badge.svg)](https://github.com/b-erdem/ml_kem_ada/actions/workflows/ci.yml) [![License: GPL-3.0-only / commercial](https://img.shields.io/badge/license-GPL--3.0--only%20%7C%20commercial-blue.svg)](COMMERCIAL-LICENSE.md) [![SPARK: 2121/2121 proved](https://img.shields.io/badge/SPARK%20proof-2121%2F2121%20VCs%2C%200%20assume-brightgreen.svg)](SECURITY.md)

A ML-KEM ([FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf))
implementation for Ada 2022, formally verified with
[SPARK](https://www.adacore.com/about-spark).

The SPARK contracts cover properties such as bounds, overflow and
serialization round trips. NIST sample vectors exercise the KEM outputs.
An open bounded-sampling conformance issue and device-specific assurance
requirements are documented in [SECURITY.md](SECURITY.md). See the
[November 2026 implementation review](docs/FIPS203-review.md) for the findings
and verification scope.

## Key properties

- **ML-KEM-768 proof evidence** — 2121 checks at level 2, 0 unproved, 0 `pragma Assume`
- **All three FIPS 203 parameter sets** (selected at build time via the
  `parameter_set` Alire crate configuration variable; default ML-KEM-768):
  - **ML-KEM-512** — NIST Category I
  - **ML-KEM-768** — NIST Category III (default)
  - **ML-KEM-1024** — NIST Category V
- **Built on [sha3_ada](https://github.com/b-erdem/sha3_ada)** for SHA-3, SHAKE128, SHAKE256
- **No heap allocation** — `pragma Pure`, stack-only
- **Test coverage** includes arithmetic boundary checks and NIST ACVP sample vectors
  for key generation, encapsulation, decapsulation and input key checks.

## Status

| Property | Status |
|---|---|
| Type safety (overflow, range, bounds) | ✅ Proved (SPARK level 2, 2121/2121 VCs) |
| Termination | See the termination obligations and stated contracts in the proof evidence. |
| Functional correctness vs FIPS 203 | NIST sample projections pass for all three sets. The bounded sampler reports exhaustion through a uniform exception. |
| Constant-time execution | AArch64 reference measurements are in the review. Deployment targets require separate evaluation. |
| FIPS 203 §§7.2–7.3 input checks | `Encapsulate_Checked` and `Decapsulate_Checked` |
| All FIPS 203 parameter sets | ✅ ML-KEM-512 / 768 / 1024 |
| FIPS 140-3 validated | ❌ Not validated |

## Installation

```toml
[[depends-on]]
ml_kem = "~1.0"
sha3       = "~1.0.1"

[[pins]]
ml_kem = { url = "https://github.com/b-erdem/ml_kem_ada" }
sha3       = { url = "https://github.com/b-erdem/sha3_ada" }
```

## Quick start

```ada
with ML_KEM;
with ML_KEM.KEM;

--  The caller supplies fresh bytes from its cryptographic random generator
--  for each operation and handles generator failures before calling Demo.
procedure Demo (Seed : ML_KEM.Byte_Array_64; M : ML_KEM.Byte_Array_32) is
   PK   : ML_KEM.Byte_Array (0 .. ML_KEM.PK_Bytes - 1);
   SK   : ML_KEM.Byte_Array (0 .. ML_KEM.SK_Bytes - 1);

   Ok   : Boolean;
   CT   : ML_KEM.Byte_Array (0 .. ML_KEM.CT_Bytes - 1);
   SS_A : ML_KEM.Byte_Array_32;
   SS_B : ML_KEM.Byte_Array_32;
begin
   --  Bob:
   ML_KEM.KEM.KeyGen (PK, SK, Seed);

   --  Alice:
   ML_KEM.KEM.Encapsulate_Checked (CT, SS_A, Ok, PK, M);
   if not Ok then
      raise Constraint_Error with "invalid encapsulation key";
   end if;

   --  Bob:
   ML_KEM.KEM.Decapsulate_Checked (SS_B, Ok, CT, SK);
   if not Ok then
      raise Constraint_Error with "invalid decapsulation input";
   end if;

   --  SS_A = SS_B (32-byte shared secret).
end Demo;
```

A sampling-limit failure propagates as `ML_KEM.Sampling_Error` from key
generation, encapsulation or decapsulation. Discard every output of that
call. A correctly sized modified ciphertext under a checked key uses normal
implicit rejection and returns a shared secret.

## Building & testing

```bash
alr build
cd tests && alr build && ./bin/test_ml_kem
```

## Formal verification

```bash
cd tests
alr build
alr exec -- gnatprove -P ../ml_kem_ada.gpr -j2 --level=2 \
  --prover=z3,cvc5,altergo --timeout=50 --checks-as-errors=on
```

The default ML-KEM-768 build discharged 2121 checks at level 2. The
per-parameter evidence is recorded in [the review](docs/FIPS203-review.md).

## Proof techniques

[PROOF_NOTES.md](PROOF_NOTES.md) documents the ten proof techniques used,
including:

- Type-level bounds for the precomputed `Zetas` table.
- Bound tracking via a regular `I16` variable across NTT layers.
- The 6-piece segment invariant for distinguishing pending vs. processed
  positions inside butterfly loops.
- Helper `Butterfly` / `InvButterfly` procedures with framing conditions.
- Disjoint-bit OR rewritten as ADD for `Decompress` proofs.
- Lemma functions for bit-packing primitives.

These techniques are reusable for other lattice or NTT-based primitives.

## License

Dual-licensed:

- **GPL-3.0-only** — see [LICENSE](LICENSE). Free for open-source use;
  distributed derivative works must be GPL-licensed too.
- **Commercial license** for proprietary/closed-source products —
  see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) or contact
  <brserdem@proton.me>.
