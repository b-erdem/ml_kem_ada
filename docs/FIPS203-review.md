# ML-KEM implementation review · 30 November 2026

**Disposition.** Hold safety-critical integration pending independent review of the corrections and qualification on the intended device. This is a maintainer review of source and local builds. The only direct dependency found in the sibling top-level Alire manifests was the workspace timing harness. Field deployment and downstream protocol behavior are unknown.

## Findings and disposition

| Finding | Evidence and consequence | Disposition |
|---|---|---|
| Repeated rejection secret | The KEM passed a fixed nonce to the noise PRF. Every rejected ciphertext under one key selected the same secret. The call is present in all eight locally available release tags, v0.1.0 through v1.0.0 inclusive of v0.3.0-pre. | Fixed on the review branch. The KEM absorbs the secret prefix and complete ciphertext into one SHAKE256 state before constant-time selection. |
| One-bit coefficient rounding | Message recovery placed the transition one residue too early for coefficient 832 modulo 3329. This can change the recovered plaintext bit and the subsequent decapsulation decision at that boundary. | Fixed against FIPS 203 equation 4.7. An independent threshold test covers all 65,536 signed coefficient representations. |
| Input validation | Imported decapsulation keys had no API for checking the stored hash of the embedded public key. The checked encapsulation routine also required the very public-key length it promised to validate. An assertion-enabled caller could receive an exception instead of the documented failure. | Added a decapsulation-key validator and checked decapsulation. Relaxed the checked encapsulation input-length precondition. The raw routines require validated inputs. |
| Secret-dependent compiled branches | GNAT 15.2.0 on AArch64 emitted conditional jumps on coefficient-dependent arithmetic signs in the original modular reductions. The historical constant-time text generalized from different builds. | Rewrote the signed corrections. In the two revised reduction functions the remaining conditional jumps implement range and overflow traps excluded by the input bounds. Exploitability and complete-device timing remain unassessed. |
| Matrix sampling can silently truncate | At the 256-block limit the original sampler could return a partially filled polynomial. A proof that coefficients lie in range admits a zero-filled suffix. Appendix B requires destruction of intermediate results and uniform failure on exhaustion. | Fixed. The caller receives one named exception with the same message after cleanup. Seven raw and checked entry points are exercised with a controlled sampler at the block limit. |
| Secret erasure | The old KEM classified its re-encrypted comparison ciphertext as public and omitted a wipe for the match flag. The original SHA3 pin also retained local sponge and Keccak scratch data on secret-bearing paths. | The KEM wipes comparison state, polynomial multiplication and packing scratch. SHA3 clears the one-shot sponge and the three Keccak scratch arrays. AArch64 object and LTO checks retained the clears. Register and compiler-spill residue still needs target analysis. |
| Embedded stack budget | The documented 15 KB decapsulation estimate missed simultaneously live frames. Two frames alone consume 12,160 / 18,112 / 25,504 bytes on the reviewed 512 / 768 / 1024 builds. | The implementation now holds one matrix row and uses key and ciphertext slices. Measured native stack use is recorded below. |
| Low-level decoder semantics | The exported ByteDecode12 unpacks raw 12-bit words up to 4095. FIPS Algorithm 6 defines reduction modulo q for width 12. Canonical encapsulation keys pass the separate modulus check and the KEM vector results agree. | K-PKE now uses ByteDecode12_Mod_Q for Algorithm 6. The raw helper remains available. The modulus check still reads the original key encoding before any reduction. |
| Randomness and API examples | The deterministic entry points take caller-supplied randomness. The old example initialized the seed and message to zero and called unchecked operations. Copying it verbatim would repeat keys and encapsulation randomness. | The example now requires fresh random inputs and demonstrates checked operations. Random-generator strength, health and failure handling belong to the integrating module. |

## Verification

The review started at GitHub main `fde1628be2d84a89642c11bb9d91ceff0080ffdb` with the declared SHA3 pin `dd0b8954860bf488a196f6e2ddc374a3ba9cf6dd`. Functional builds used the Alire GNAT 15.2.1 distribution (compiler 15.2.0) on AArch64 Linux. Each parameter set was compiled with the project switches and separately with runtime contracts enabled.

| Check | Coverage | Outcome |
|---|---|---|
| Published ACVP sample projections | 75 key generation, 75 encapsulation, 30 decapsulation, 30 encapsulation-key checks and 30 decapsulation-key checks | All 240 pass in each build mode. The 30 decapsulations include 15 modified ciphertexts. |
| Repository suite | 63 checks per parameter set, including all signed inputs for one-bit decoding and centered reduction and 196,608 Montgomery congruence checks, plus all 4,096 possible 12-bit words in both packed positions | All pass in both modes. Two transform round-trip tests now reduce before invoking the inverse transform as its contract requires. |
| NTT constants | Recomputed all 128 Montgomery-domain twiddle factors from root 17 and seven-bit index reversal modulo 3329 | All match. |
| Compiled-code and stack inspection | Selected arithmetic and selection functions, emitted frame sizes, native thread-stack watermarks and same-key timing | AArch64 reference evidence. Deployment qualification and worst-case execution time remain open. |

### Bounded sampling and erasure

The [proposed sampling decision](DEC-005-fail-closed-on-matrix-sampling-exhaustion.md) explains the error contract and alternatives.

The production cap remains 256 SHAKE128 blocks per entry. The isolated
`tests/boundary` project builds a substitute sampler. In one build it
delivers exactly 256 coefficients on the final permitted block. In the
other it stalls at 255. PKE key generation and encryption, KEM key
generation, and raw and checked encapsulation and decapsulation were all
exercised in both modes for each parameter set. The failing calls propagate
the same exception and message. The production build contains no fault switch.
Source review and the SPARK contracts cover the cleanup path. The functional
test observes the public outcome.

The dependency review commit is `f81c47ce051793e768dd9992b861d13094bd718e`.
GNAT 15.2.0 AArch64 disassembly showed four one-shot sponge-clear calls
and three Keccak scratch-clear calls in both the default build and the
separately linked LTO test executable. The callees store zeros or tail-call
zero-fill. The canonical decoder uses subtraction and masking in the
default binary. Its only data-range branches lead to bounds traps excluded
by the decoder contract. A prototype wipe of the 16-byte coefficient packing
buffer passed the value in registers and left its source stack slot intact.
The final Ada formal requires by-reference passing. The emitted wipe now
stores two zero registers through the caller's address in the default build
and in the linked ML-KEM-1024 LTO executable. That LTO build passed all
63 local checks and its 80 ACVP cases. The 35 SHA3 tests passed in both
default and LTO builds.

### Linux AArch64 reference measurements

The same stack probe ran against `be56781` with its original SHA3 pin and
the hardened revision with its new pin. Both used GNAT 15.2.0, release
switches and the same AArch64 Linux VM. Each operation ran on a fresh
256 KiB painted pthread stack with a protected guard page. Caller buffers
were allocated outside it. An empty thread touched 7,920 bytes. The figures
include startup and the linked runtime. They describe observed writes for
one deterministic key and ciphertext. Interrupts, target-specific exception
paths, secondary stack use and worst-case depth need a deployment budget.

| Set | Key generation before → after | Encapsulation before → after | Decapsulation before → after |
|---|---:|---:|---:|
| 512 | 13,728 → 11,776 B | 16,656 → 14,384 B | 19,328 → 15,456 B |
| 768 | 18,160 → 13,744 B | 21,520 → 16,896 B | 25,280 → 18,288 B |
| 1024 | 23,648 → 15,792 B | 27,664 → 19,456 B | 32,656 → 21,328 B |

For timing, each run made 30,000 decapsulations in balanced pairs with
pseudorandom order. The two classes used the same key, buffer addresses
and call site. One ciphertext was valid, the other differed in its last
byte. The driver verified both outcomes before measuring, warmed the code
and timed only decapsulation using the Linux monotonic raw clock. A
separate container was pinned to one VM CPU with build jobs restricted
to the other three. Host scheduling and virtualization still affect the sample.

| Set | Welch t, run 1 | Run 2 | Run 3 |
|---|---:|---:|---:|
| 512 | −0.104 | 1.271 | −2.102 |
| 768 | −0.793 | 1.042 | 0.289 |
| 1024 | 0.073 | −1.475 | 0.665 |

All nine runs fell below the diagnostic threshold of absolute t = 4.5.
This comparison covers one fixed key and two ciphertexts per set.
Deployment timing, other input classes and worst-case execution time
remain open.

The Linux probe can be rebuilt from a configured `tests` checkout:

```sh
alr exec -- gprbuild -p -P reference/reference.gpr
LD_BIND_NOW=1 reference/bin/reference_check 15000
```

The normal Alire consumer builds selected SHA3 1.0.1 and passed the local,
ACVP and sampler-boundary suites for all three parameter sets. The review
used a private Git mirror containing the pinned dependency commit. For a
public release, make that SHA3 revision available and release the dependency
before publishing ML-KEM. The minimum dependency version in the manifest
also applies to consumers whose package manager strips development pins.

### SPARK evidence

In the 30 November run, all three source trees matched the review branch byte for byte. Each
had its own generated parameter selection. GNATprove (Alire 15.1.0) ran the
complete library project at level 2 with Z3, CVC5 and Alt-Ergo, a 50-second
per-prover timeout and unproved checks treated as errors. Each configuration
discharged 2,103 checks, with zero justified or unproved checks. The project
contains statically unreachable parameter-specific branches in each individual
build. Running all three configurations covers the alternate selections.

On 1 December, the first hosted x86_64 proof run could not establish the
four-bit serialization lemma for odd coefficient indices. The revised ghost
lemma proves the low and high nibbles of one byte and then extends the
result to every coefficient. The encoder, decoder and their public
contracts are unchanged. Each parameter set discharged 2,121 checks on AArch64
with zero justified or unproved checks. The hosted x86_64 proof jobs also
passed for all three parameter sets.

[ML-KEM-512 proof output](../proof/gnatprove-512.out) · [ML-KEM-768 proof output](../proof/gnatprove.out) · [ML-KEM-1024 proof output](../proof/gnatprove-1024.out)

The test harness reads public vectors from the pinned NIST corpus and checks their SHA-256 digests. Key generation and encapsulation compare complete output byte arrays. Checked decapsulation compares the output key and checks that the status flag does not expose implicit rejection. NIST sample coverage and the formal Ada contracts answer different questions. Neither establishes a certified module or a device safety case.

The published FIPS 203 potential updates concern the Appendix A twiddle-table explanation and an Algorithm 15 comment. Neither changes the algorithm requirements used in these findings.

[Final FIPS 203 and potential updates](https://csrc.nist.gov/pubs/fips/203/final) · [NIST key generation samples](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-keyGen-FIPS203) · [NIST encapsulation, decapsulation and key-check samples](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-encapDecap-FIPS203)

Standalone Linux CI uses the in-repository reference driver for all three
parameter sets. It records 15,000 timing pairs and separate Callgrind cache
profiles for valid and modified ciphertexts. The cache profiles cover one
decapsulation after setup. A successful job means that both measurements
ran and produced readable counters. The uploaded profiles and timing
statistic describe that runner, build and pair of inputs.
