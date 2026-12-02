# DEC-005 — Fail closed on ML-KEM matrix sampling exhaustion

**Status:** PROPOSED
**Date:** 2026-11-30

## Context

The bounded matrix sampler could return an incomplete coefficient vector. FIPS
203 Appendix B requires destruction of intermediates and a consistent failure
outcome whenever an implementation reaches its sampling limit. Both existing
raw and checked Ada interfaces are in use in the library. The checked
decapsulation flag also has a security-sensitive meaning for callers.

## Decision

Keep the existing limit of 256 SHAKE128 blocks per entry. Accept an entry that
fills on the last block. On exhaustion clear intermediate buffers and propagate
`ML_KEM.Sampling_Error` with a fixed message through key generation, encryption
and re-encryption. Callers discard all outputs on exceptional return.
Generate the public matrix one row at a time. The SHA3 dependency clears its
own one-shot sponge and permutation scratch, including for callers outside ML-KEM.

## Alternatives considered

An unbounded sampler would follow the preferred scheme when execution time
can be unbounded. Embedded integrations may need a deterministic draw limit.
Returning a zero shared secret would give an ambiguous success value. Routing
this error through the checked input-validation flag would give raw and
checked operations different failure contracts.

## Consequences

Existing signatures and ordinary implicit rejection are preserved. Applications
using runtimes with restricted exception propagation must evaluate that
constraint during integration. The fixed cap bounds sampler iterations. Each
deployment still needs evidence for its scheduler, stack and actual binary.

## Constitutional principles touched

- **P5** advances boundary validation and fail-closed behavior.
- **P7** scopes the assurance claim to the measured compiler and device.
- **P8** records the new exceptional case on existing public routines.
- **P9** ties the consumer to a SHA3 version containing the erasure changes.

## Re-evaluation triggers

Revisit the error interface if a supported target requires a no-exceptions
profile, or if NIST changes the bounded-sampling requirements.

## References

[FIPS 203 Appendix B](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=55).
The implementation and verification record is in the [ML-KEM implementation review](FIPS203-review.md).
