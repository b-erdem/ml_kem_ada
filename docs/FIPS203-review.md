# ML-KEM implementation review · 30 November 2026

**Disposition.** Hold safety-critical integration pending independent review of the corrections, a bounded-sampler failure contract and evidence from the intended device. This is a maintainer review of source and local builds. The only direct dependency found in the sibling top-level Alire manifests was the workspace timing harness. Field deployment and downstream protocol behavior are unknown.

## Findings and disposition

| Finding | Evidence and consequence | Disposition |
|---|---|---|
| Repeated rejection secret | The KEM passed a fixed nonce to the noise PRF. Every rejected ciphertext under one key selected the same secret. The call is present in all eight locally available release tags, v0.1.0 through v1.0.0 inclusive of v0.3.0-pre. | Fixed on the review branch. The KEM absorbs the secret prefix and complete ciphertext into one SHAKE256 state before constant-time selection. |
| One-bit coefficient rounding | Message recovery placed the transition one residue too early for coefficient 832 modulo 3329. This can change the recovered plaintext bit and the subsequent decapsulation decision at that boundary. | Fixed against FIPS 203 equation 4.7. An independent threshold test covers all 65,536 signed coefficient representations. |
| Input validation | Imported decapsulation keys had no API for checking the stored hash of the embedded public key. The checked encapsulation routine also required the very public-key length it promised to validate. An assertion-enabled caller could receive an exception instead of the documented failure. | Added a decapsulation-key validator and checked decapsulation. Relaxed the checked encapsulation input-length precondition. The raw routines require validated inputs. |
| Secret-dependent compiled branches | GNAT 15.2.0 on AArch64 emitted conditional jumps on coefficient-dependent arithmetic signs in the original modular reductions. The historical constant-time text generalized from different builds. | Rewrote the signed corrections. In the two revised reduction functions the remaining conditional jumps implement range and overflow traps excluded by the input bounds. Exploitability and complete-device timing remain unassessed. |
| Matrix sampling can silently truncate | The 256-block limit allows the sampler to return a partially filled polynomial. A proof that coefficients lie in range admits a zero-filled suffix. Appendix B requires destruction of intermediate results and uniform failure on exhaustion. | **Open conformance defect.** Keep the bounded execution requirement explicit. Carry failure through key generation, encryption and re-encryption, clear intermediates, and exercise cleanup with a controlled sampler in a unit test. |
| Secret erasure | The old KEM classified its re-encrypted comparison ciphertext as public and omitted a wipe for the match flag. The SHA3 dependency also keeps local sponge and Keccak scratch data without explicit wipes on some secret-bearing paths. | Added wipes for the KEM comparison, flag and rejection sponge. Dependency temporaries, compiler copies and machine-level erasure remain open. |
| Embedded stack budget | The documented 15 KB decapsulation estimate missed simultaneously live frames. Two frames alone consume 12,160 / 18,112 / 25,504 bytes on the reviewed 512 / 768 / 1024 builds. | Corrected the estimates in SECURITY.md. Each device still needs its complete nested-call and interrupt budget. |
| Low-level decoder semantics | The exported ByteDecode12 unpacks raw 12-bit words up to 4095. FIPS Algorithm 6 defines reduction modulo q for width 12. Canonical encapsulation keys pass the separate modulus check and the KEM vector results agree. | The raw helper contract remains for compatibility. Callers needing canonical residues must reduce explicitly. Direct use of the helper does not validate a received key. |
| Randomness and API examples | The deterministic entry points take caller-supplied randomness. The old example initialized the seed and message to zero and called unchecked operations. Copying it verbatim would repeat keys and encapsulation randomness. | The example now requires fresh random inputs and demonstrates checked operations. Random-generator strength, health and failure handling belong to the integrating module. |

## Verification

The review started at GitHub main `fde1628be2d84a89642c11bb9d91ceff0080ffdb` with the declared SHA3 pin `dd0b8954860bf488a196f6e2ddc374a3ba9cf6dd`. Functional builds used the Alire GNAT 15.2.1 distribution (compiler 15.2.0) on AArch64 Linux. Each parameter set was compiled with the project switches and separately with runtime contracts enabled.

| Check | Coverage | Outcome |
|---|---|---|
| Published ACVP sample projections | 75 key generation, 75 encapsulation, 30 decapsulation, 30 encapsulation-key checks and 30 decapsulation-key checks | All 240 pass in each build mode. The 30 decapsulations include 15 modified ciphertexts. |
| Repository suite | 62 checks per parameter set, including all signed inputs for one-bit decoding and centered reduction and 196,608 Montgomery congruence checks | All pass in both modes. Two transform round-trip tests now reduce before invoking the inverse transform as its contract requires. |
| NTT constants | Recomputed all 128 Montgomery-domain twiddle factors from root 17 and seven-bit index reversal modulo 3329 | All match. |
| Compiled-code and stack inspection | Selected arithmetic and selection functions, plus compiler-emitted frame sizes for the three sets | Target-scoped evidence. Complete timing evaluation, worst-case execution time and stack high-water testing remain open. |

### SPARK evidence

All three final source trees matched the review branch byte for byte. Each
had its own generated parameter selection. GNATprove (Alire 15.1.0) ran the
complete library project at level 2 with Z3, CVC5 and Alt-Ergo, a 50-second
per-prover timeout and unproved checks treated as errors. Each configuration
discharged 2,210 checks, with zero justified or unproved checks. The project
contains statically unreachable parameter-specific branches in each individual
build. Running all three configurations covers the alternate selections.

[ML-KEM-512 proof output](../proof/gnatprove-512.out) · [ML-KEM-768 proof output](../proof/gnatprove.out) · [ML-KEM-1024 proof output](../proof/gnatprove-1024.out)

The test harness reads public vectors from the pinned NIST corpus and checks their SHA-256 digests. Key generation and encapsulation compare complete output byte arrays. Checked decapsulation compares the output key and checks that the status flag does not expose implicit rejection. NIST sample coverage and the formal Ada contracts answer different questions. Neither establishes a certified module or a device safety case.

The published FIPS 203 potential updates concern the Appendix A twiddle-table explanation and an Algorithm 15 comment. Neither changes the algorithm requirements used in these findings.

[Final FIPS 203 and potential updates](https://csrc.nist.gov/pubs/fips/203/final) · [NIST key generation samples](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-keyGen-FIPS203) · [NIST encapsulation, decapsulation and key-check samples](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-encapDecap-FIPS203)
