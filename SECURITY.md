# Security Policy & Threat Model

## Reporting Vulnerabilities

Report security issues privately via GitHub Security Advisories or email
`brserdem@proton.me`. Do not open public issues for vulnerabilities.

Disclosure SLA: acknowledgement within 7 days, fix or mitigation within 90
days for high-severity issues.

## Supported Versions

| Version | Supported |
|---|---|
| 1.x | ✅ |

## Threat Model

`ml_kem_ada` implements ML-KEM (all three FIPS 203 parameter sets:
ML-KEM-512, ML-KEM-768, ML-KEM-1024), a lattice-based key
encapsulation mechanism. The trust boundary is the public key:
`Decapsulate` may be called on adversarially-chosen ciphertexts.

### What SPARK proves (level 2)

The proof results in `proof/` cover the stated Ada contracts, including
array bounds, arithmetic ranges and initialization, for calls satisfying
their preconditions. Serialization also has functional round-trip lemmas.
NIST test vectors provide separate evidence for the byte-level KEM outputs.
Target timing, stack capacity, randomness quality and physical erasure
require separate evaluation.

### Out of scope

#### Constant-time execution

The historical timing and cache measurements in [CT_AUDIT.md](CT_AUDIT.md)
predate the rejection and arithmetic corrections. On AArch64 with GNAT
15.2 and the library's release switches, the earlier signed rounding
corrections compiled to conditional branches on coefficient data. The
revised reduction routines remove those corrections. Review the complete
generated binary and repeat timing measurements on each intended target.
The measurements on earlier binaries do not qualify this revision.

#### FIPS 140-3

Not FIPS 140-3 validated. CAVP / CMVP validation paths available under
separate engagement.

#### FIPS 203 §7.2 input validation

`ML_KEM.KEM.Valid_Encaps_Key (PK)` performs the modulus check required
by FIPS 203 §7.2 — every decoded polynomial coefficient must be < Q.
The check runs in constant time over the whole PK byte string (no
early exit on the first invalid coefficient), so timing observation
of the validator does not leak position information about a malformed
key. Wrong-length inputs are also rejected.

`Encapsulate` itself does not invoke `Valid_Encaps_Key` automatically
(this preserves the original wire-compatible API). Callers receiving
a public key from an untrusted source should use
`ML_KEM.KEM.Encapsulate_Checked` instead — the FIPS-conforming
variant that calls `Valid_Encaps_Key` first and, on failure, zeros
both ciphertext and shared-secret outputs and returns `Ok = False`
without touching the IndCPA path. The split lets safety-critical
callers pick the variant that matches their threat model without
breaking existing code.

A malformed public key that decodes to coefficient values ≥ q will
still produce *some* ciphertext when fed directly to `Encapsulate`
(the IndCPA arithmetic remains type-safe), but the ciphertext is not
guaranteed to behave correctly under decapsulation; treat it as
undefined.

#### FIPS 203 §7.3 input validation and implicit rejection

Use `Decapsulate_Checked` with received ciphertexts and imported keys.
It checks the ciphertext length, key length and stored hash of the embedded
public key. A structural failure produces `Ok = False` and a zero output.
For a structurally valid input, `Ok = True` for both successful decapsulation
and implicit rejection. The fallback is the 32-byte SHAKE256 output over the
secret rejection value followed by the entire received ciphertext.

Callers using `Decapsulate` must enforce its size and indexing contract
on each input and establish the key hash check before use. An immutable
key may be checked once with `Valid_Decaps_Key`. The checked routines
accept zero-based Ada buffers. Seeded key generation and encapsulation
require fresh random input from the caller's cryptographic random generator.

#### Bounded matrix sampling

Each matrix entry has a limit of 256 SHAKE128 blocks, or 14,336 three-byte
draws. An entry filled on the last block is valid. Exhaustion clears the partial
row, partial product, XOF buffers and live operation temporaries, then propagates
`ML_KEM.Sampling_Error` with a fixed message from the raw and checked APIs.
Callers discard all outputs on exceptional return. This condition depends on
the public matrix seed. Ciphertext mismatch uses normal implicit rejection.
The isolated test sampler exercises both sides of the final-block boundary.

[FIPS 203 Appendix B](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=55)

### Runtime hardening

The library GPR enables:
- `-gnato` — overflow checks (defense-in-depth beyond SPARK proofs)
- `-gnatVa` — validity checks on all parameters
- `-fstack-usage` — emits per-function `.su` files alongside object
  files; cost-free at runtime, useful for sizing stacks in
  resource-constrained deployments.

The default build uses SPARK contracts as proof assumptions at routine
entry. To exercise contracts at runtime, rebuild the library and caller
with assertions enabled. Use the checked KEM routines at trust boundaries.

### Stack budget

The release build generates the matrix one row at a time, packs the
ciphertext directly and uses views into the decapsulation key. Compiler
frame sizes from GNAT 15.2.0 on Linux AArch64 are shown in bytes.

| Set | Decapsulate | Encrypt | Matrix_Product | Sample_Entry | Four live frames |
|---|---:|---:|---:|---:|---:|
| 512 | 1,296 | 6,128 | 1,120 | 448 | 8,992 |
| 768 | 1,616 | 8,128 | 1,632 | 448 | 11,824 |
| 1024 | 2,096 | 10,176 | 2,144 | 448 | 14,864 |

These sums are lower bounds on the sampled call chain. The reference
probe also measures actual native thread-stack use, including deeper
calls and pthread startup. Device stack limits depend on the linked
runtime, caller storage, interrupts, task configuration and the separate
GNAT secondary stack. [Reference measurements](docs/FIPS203-review.md)

## Known limitations

- **No domain separation between use cases.** Higher-level protocols
  (TLS 1.3 hybrid, CSfC) typically combine ML-KEM with a classical KEM
  via concatenation; that combination is the protocol's responsibility,
  not this library's.
- **Secret erasure.** The KEM clears the re-encryption result, comparison
  flag, secret polynomial accumulation and packing scratch. The reviewed
  SHA3 dependency clears one-shot sponge and Keccak scratch storage.
  Physical erasure of compiler copies, registers and spills requires
  analysis of the deployed binary.
- **Validation coverage.** CI compares all three builds to the pinned NIST
  ACVP sample projections. Accredited module validation is a separate process.
- **No `pragma Inspection_Point` barriers.** See constant-time note above.
