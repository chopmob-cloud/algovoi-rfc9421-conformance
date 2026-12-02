# algovoi-rfc9421-conformance

[![12-way consensus](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/consensus.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/consensus.yml) [![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE) [![algovoi-jcs-conformance-vectors](https://img.shields.io/badge/algovoi--jcs--conformance--vectors-8A2BE2)](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors) [![algovoi-keyhygiene-conformance](https://img.shields.io/badge/algovoi--keyhygiene--conformance-8A2BE2)](https://github.com/chopmob-cloud/algovoi-keyhygiene-conformance)
[![Web Bot Auth](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/webbotauth.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/webbotauth.yml)
[![FAPI 2.0](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/fapi.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/fapi.yml)
[![Structured Fields](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/sfv.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/sfv.yml)
[![SFV interop](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/sfv-interop.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/sfv-interop.yml)
[![JWS](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/jws.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/jws.yml)
[![JWS interop](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/jws-interop.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/jws-interop.yml)
[![COSE](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/cose.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/cose.yml)
[![COSE interop](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/cose-interop.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/cose-interop.yml)
[![ML-DSA](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/pqc.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/pqc.yml)
[![ACVP interop](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/acvp.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/acvp.yml)
[![security](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/security.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/security.yml)
[![integrity](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/integrity.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/integrity.yml)
[![RFC 9421 App-B interop](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/rfc9421-appb-interop.yml/badge.svg)](https://github.com/chopmob-cloud/algovoi-rfc9421-conformance/actions/workflows/rfc9421-appb-interop.yml)
[![RFC 9421](./assets/badges/rfc9421.svg)](https://www.rfc-editor.org/rfc/rfc9421.html)
[![Cross-validated](./assets/badges/languages.svg)](#cross-implementation-validation-matrix)
[![Cases](./assets/badges/cases.svg)](#the-seven-sections)
[![Algorithms](./assets/badges/algorithms.svg)](#cross-implementation-validation-matrix)
[![Apache 2.0](./assets/badges/license.svg)](./LICENSE)

A signed, cross-language conformance battery for RFC 9421 HTTP Message
Signatures. **12-way byte-for-byte consensus:** twelve independent
implementations, in twelve programming languages, each consuming one frozen,
signed corpus and producing byte-identical verdicts, per case: reject every
negative, accept every positive control. This is the property a
two-implementation corpus (reference plus one recompute) cannot express, and the
one that matters, because a verdict only carries assurance when genuinely
independent implementations concur on it. The suite is algorithm-pluggable — it covers Ed25519, ECDSA P-256/P-384 and RSA (PSS + PKCS#1 v1.5), validating the crypto-native and the RSA-dominant regulated worlds alike.

Three batteries, each a signed strict superset of the last: **`rfc9421_negative_v1`**
(78 cases, the frozen CORE layer), **`rfc9421_negative_v2`** (89 cases; adds the
fail-closed signing-base error paths and Ed25519/ECDSA range negatives from
security review), and **`rfc9421_negative_v3`** (96 cases, the default; adds the
`rsa_verify` section for rsa-pss-sha512 and rsa-v1_5-sha256). Every verdict is
computed from the reference implementation and frozen; authoritative counts live
in each corpus's signed `manifest.json`.

Twelve languages: **python, typescript, go, rust, c, java, kotlin, scala,
dotnet, ruby, php, elixir**. The python/typescript/go/rust runners drive the published AlgoVoi
verifiers; the other eight are self-contained ports of the same verdict surface,
each backed by that language's own crypto stack.

Beyond the negative battery, the repo carries two **named industry profiles** on
the same signed, 12-way machinery, each its own signed corpus with a sealed 12-way
receipt: **[Web Bot Auth](#profile-web-bot-auth-webbotauth_v0)**
(`webbotauth_v0`, the Cloudflare/IETF agentic-web bot-authentication standard) and
**[FAPI 2.0 Message Signing](#profile-fapi-20-message-signing-fapi_messagesigning_v0)**
(`fapi_messagesigning_v0`, the OpenID Foundation financial-grade profile). They
test the *enforcement semantics* a real deployment must get right (covered-component
completeness, freshness/replay, Content-Digest body binding, Signature-Agent SSRF,
algorithm restriction), not just whether one signature is valid. See the Profile
sections below.

The same twelve-language substrate is a bridge across the whole signing flow, not
only RFC 9421. Three standard-stage corpora extend it to the neighbouring stages,
each frozen, signed, 12-way and sealed like the rest:
**[Structured Field Values](#corpus-structured-field-values-sfv_v0)**
(`sfv_v0`, RFC 8941, the parse and canonical-serialization stage that sits
underneath Signature-Input and Content-Digest),
**[JSON Web Signature](#corpus-json-web-signature-jws_v0)**
(`jws_v0`, RFC 7515 / 7518 / 8037, the JOSE sign-and-verify stage, carrying the
`alg=none`, algorithm-confusion and `crit` negatives), and
**[CBOR Object Signing](#corpus-cbor-object-signing-cose_v0)**
(`cose_v0`, RFC 9052 / 9053 / 8949, the CBOR counterpart to JOSE: COSE_Sign1 over
deterministic CBOR, the sign-and-verify stage for the WebAuthn / IoT / mdoc world),
and **[post-quantum ML-DSA](#corpus-post-quantum-ml-dsa-pqc_mldsa_v0)**
(`pqc_mldsa_v0`, NIST FIPS 204, the sign-and-verify stage carried forward to the
post-quantum migration). The first three are independence-checked against a
separate third-party implementation of their own standard (`http_sfv`, `jwcrypto`,
`pycose`) before the language fan-out; the ML-DSA corpus is validated across all
twelve languages, backed by six distinct FIPS-204 implementations (ruby, php and
elixir bind the liboqs C reference directly, since no mature pure library exists
for their runtimes yet). See the Corpus sections below.

## Who this is for

**You are writing a signature library** (an RFC 9421 verifier, an SFV parser, a
JOSE or COSE verifier) in any of the twelve languages. Drop your implementation
into the runner slot and get two things at once: a conformance oracle over the
security edges that actually break verifiers (alg=none, key/algorithm confusion,
small-order keys, ECDSA malleability, non-canonical base64, duplicate-key
canonicalisation), and interop against each standards body's own published vectors
without assembling them yourself. The duplicate-key positioning bug this suite
caught was latent in eight of twelve mature implementations; yours may have one it
finds too.

**You run an agent-payment or agentic-web platform** (x402, A2A, AP2, Web Bot
Auth). These rails rest on RFC 9421 signatures over JCS-canonical bytes, and the
failure that breaks them in production is cross-vendor signature divergence: one
side signs, the other cannot verify, because their canonical bytes differ by a
duplicate key or an escaped character. This is the neutral, signed conformance bar
several implementations can certify against so their signatures actually
interoperate.

**You are migrating to post-quantum signatures.** The ML-DSA corpus catches the
FIPS-204-versus-round-3-Dilithium interop trap and the context/domain-separation
confusions, cross-checked against NIST ACVP across six independent implementation
families, so a library swap does not silently stop verifying a partner's
signatures.

**You audit or certify signing systems.** The negative battery is a threat
catalogue: every case is a real bypass class, run fail-closed. The EdDSA-sealed,
hermetic, re-verifiable receipts (one KAF identity per frozen version) make this
usable as the technical backbone of a "certified interoperable" mark for the agent
signing stack, in the spirit of the OpenID FAPI conformance suite but spanning the
whole flow.

Scope, stated plainly: this is a verification-side conformance and interop battery
(negative cases and vector reproduction, not a full signer-generator TCK). HMAC,
multi-signature and external-`mu` paths are out of scope, and the JWS external
coverage outside RS256 rests on the RFC 7515/8037 appendix vectors.

## The battery

```
corpus/
  rfc9421_negative_v1/   frozen CORE battery, 78 cases, 6 sections (signed)
  rfc9421_negative_v2/   strict superset, 89 cases (signing-base + ecdsa/ed25519 edges)
  rfc9421_negative_v3/   strict superset, 96 cases, 7 sections (default corpus; adds rsa_verify)
    *.json               the battery
    *.manifest.json      signed corpus head (JCS + EdDSA compact JWS)
    *.provenance.json    hash-chained provenance log
    kat_anchors_v1.json  independent, no-library known-answer anchors
  webbotauth_v0/         Web Bot Auth profile, 31 cases, 6 sections (signed + sealed)
  fapi_messagesigning_v0/  FAPI 2.0 Message Signing profile, 27 cases, 6 sections (signed + sealed)
  sfv_v0/                Structured Field Values, RFC 8941, 71 cases, 6 sections (signed + sealed; httpwg interop)
  jws_v0/                JSON Web Signature, RFC 7515/7518/8037, 29 cases, 8 sections (signed + sealed)
  cose_v0/               CBOR Object Signing, RFC 9052/9053/8949, 26 cases, 7 sections (signed + sealed)
  pqc_mldsa_v0/          post-quantum ML-DSA-65, NIST FIPS 204, 21 cases, 2 sections (signed + sealed, full 12-way; domain-sep + structural adversarial)
vectors/                 frozen public test material (fapi/jws/cose/pqc_mldsa _material_v0.json: public keys + signatures/messages only)
runners/{python,typescript,go,rust,c,java,kotlin,scala,dotnet,ruby,php,elixir}/
  verify_{wba,fapi,sfv,jws,cose}.*  the profiles' and standard corpora's per-language runners (rust-{wba,fapi,sfv,jws,cose}/, dotnet-{wba,fapi,sfv,jws,cose}/)
tools/
  run_consensus.sh       N-way consensus gate (fail-closed --require)
  check_kat.py           KAT integrity gate (signed-head signature + anchors)
  stack_verify.py        stack-level gate (every corpus head + provenance + receipt under one KAF identity)
  check_reproducibility.py  determinism gate (regenerate each corpus, assert byte-identical)
  mutation_test.sh       proves the gate is not vacuous
  gen_negative_v1/v2/v3.py   regenerate the corpus from the reference
  sign_negative_v1/v2/v3.py  sign + version via algovoi-corpus-cm
  {oracle,gen,sign,check_kat,run_consensus}_{wba,fapi,sfv,jws,cose}*  each corpus's oracle / generator / signer / KAT gate / driver
kaf/                     hermetic runtime cells + EdDSA sealed assurance receipts
  run_cells_{wba,fapi,sfv,jws,cose}.sh, seal_receipt_{wba,fapi,sfv,jws,cose}.py, receipts/  per-corpus cells + seals
assets/  LICENSE  NOTICE  CONTRIBUTING.md
```

## The seven sections

| Section | What it exercises |
|---|---|
| `signing_base` | exact signing-base bytes, both `algovoi-v0` and `rfc9421` modes; **v2** adds the fail-closed error paths (missing @-component / header / `created`, unsupported derived component) |
| `signature_input_parse` | well-formed accepted, malformed rejected (fail-closed) |
| `signature_value_parse` | canonical base64 accepted; non-canonical (non-zero pad bits), wrong length, non-colon-wrapped rejected |
| `keygate` | small-order / non-canonical Ed25519 public keys rejected fail-closed |
| `ed25519_verify` | tamper + byte-level malleability (non-canonical S, wrong length, all-zero); **v2** adds S = 0 |
| `ecdsa_verify` | P-256 / P-384 tamper, off-curve, r/s range, wrong width, high-s under strict-low-s; **v2** adds s = 0 and the r = n / s = n upper bound |
| `rsa_verify` | **v3**: `rsa-pss-sha512` and `rsa-v1_5-sha256` verify (SPKI key) — valid control, tampered base, tampered signature, wrong key |

Every verdict is computed from the reference implementation, never hand-asserted.

## The assurance stack

Four axes, each a runnable gate that fails closed:

1. **Agreement** - `tools/run_consensus.sh --require 12` runs all twelve runners
   against the one corpus; because the frozen corpus is the shared oracle,
   all-pass = all twelve agree byte-for-byte. A missing toolchain shrinks N below
   `--require` and fails closed; any disagreeing runner fails the gate.
2. **KAT** - `tools/check_kat.py` verifies the corpus is the exact signed
   artifact: the **head_jws EdDSA signature** under the signer's JWK (not just a
   digest compare, so a re-digested tampered manifest still fails), and that the
   signing bases match anchors hand-derived from the RFC without the reference
   code (catching a systematic error shared by the generator and every runner).
   It runs as a fail-closed pre-gate inside `run_consensus.sh`.
3. **Cells** - `kaf/run_cells.sh` re-runs each runner inside its pinned Docker
   image, so the verdicts are shown to hold in twelve clean, independent runtimes.
4. **Seal** - `kaf/seal_receipt.py` binds the three above into one EdDSA-signed,
   re-verifiable receipt (`kaf/kaf_verify.py`); the seal secret is held off-repo.

`tools/mutation_test.sh` flips one expected verdict per section and requires the
consensus to go red each time - proving the runners compute verdicts rather than
echo the corpus (no fail-open runner).

Two stack-level gates prove the whole repository, not just one corpus.
`tools/stack_verify.py` verifies every corpus in one command: each file sha256
equals its signed head, each `head_jws` EdDSA signature and provenance chain
verifies, and every sealed receipt is valid under the one KAF seal identity.
`tools/check_reproducibility.py` regenerates each corpus from its generator and
asserts byte-identical output, so a frozen corpus cannot silently drift from the
code that produced it. Both run in CI (`integrity.yml`), and `security.yml` runs
the fail-closed scanner suite (gitleaks, bandit, shellcheck, pip-audit,
cargo-audit) on every push.

## External interoperability: RFC 9421 Appendix B.2

The 12-way consensus proves twelve of our runners agree on our crafted battery;
this proves our verifier reproduces **RFC 9421's own worked examples**. Every
standard-stage corpus has an external interop gate that reproduces the standards
body's own vectors, and the L2 core is anchored the same way. `vectors/rfc9421_appendix_b_v0.json`
carries one worked example per RFC 9421 asymmetric algorithm from Appendix B, public
test keys only: **B.2.1** (rsa-pss-sha512), **B.2.4** (ecdsa-p256-sha256) and
**B.2.6** (ed25519). `tools/check_rfc9421_appendix_b.py` (CI: `rfc9421-appb-interop.yml`)
checks each **two-sided, fail-closed**: `build_signing_base(...)` rebuilds the exact
signature base the RFC prints (byte-for-byte, from the covered components and message
inputs), and our verifier accepts the RFC's own signature over it under the RFC's
key. Rebuilding the RFC's base *and* accepting the RFC's signature is interoperability
with the standard's own vectors. (B.2.5 hmac-sha256 is symmetric and out of scope.)

Together with the per-stage external gates -- **NIST ACVP** (ML-DSA), the **httpwg
structured-field-tests** (SFV), the **cose-wg** examples (COSE) and the **RFC 7520
cookbook** + RFC 7515/8037 appendices (JWS) -- every standard the substrate touches
is validated against its own standards body's published vectors, not only against
our own runners.

## Running

```bash
# the whole gate in one command (KAT -> 12-way consensus, fail-closed)
bash tools/run_consensus.sh --require 12
```

Set `ALGOVOI_NEGATIVE_V1` (or pass a path) to run any runner or gate against a
specific corpus; the default is the v3 superset. Individual runners live under
`runners/<lang>/` and each exits 0 iff every case matches.

## Cross-implementation validation matrix

Twelve independent implementations, each with its own crypto backend, reproduce
every case byte-for-byte (v1 78/78, v2 89/89, v3 96/96):

| Language | Runner | Ed25519 + key gate | ECDSA P-256/P-384 | RSA (PSS / PKCS1) |
|---|---|---|---|---|
| Python | published `algovoi-rfc9421-verifier` | PyNaCl / libsodium | `cryptography` | `cryptography` |
| TypeScript | published `@algovoi/rfc9421-verifier` | `@noble/ed25519` | `@noble/curves` | `node:crypto` |
| Go | `algovoi-rfc9421-verifier-go` (in-tree test) | Go stdlib `crypto/ed25519` | Go stdlib `crypto/ecdsa` | Go stdlib `crypto/rsa` |
| Rust | `algovoi-rfc9421-verifier-rs` (in-tree test) | `ed25519-dalek` | RustCrypto `p256`/`p384` | RustCrypto `rsa` |
| C | self-contained | OpenSSL EVP + BIGNUM key gate | OpenSSL EC | OpenSSL EVP |
| Java | self-contained | Bouncy Castle | JDK `java.security` | JDK `RSASSA-PSS` |
| Kotlin | self-contained | Bouncy Castle | JDK `java.security` | JDK `RSASSA-PSS` |
| Scala | self-contained | Bouncy Castle | JDK `java.security` | JDK `RSASSA-PSS` |
| .NET | self-contained | Bouncy Castle | `System.Security.Cryptography` | `RSA` (Pss/Pkcs1) |
| Ruby | self-contained | OpenSSL (SPKI-DER) | OpenSSL | OpenSSL `verify_pss` |
| PHP | self-contained | ext-sodium + ext-gmp | OpenSSL | OpenSSL + manual EMSA-PSS |
| Elixir | self-contained | Erlang `:crypto` | Erlang `:crypto` | Erlang `:crypto` |

The small-order / non-canonical Ed25519 key gate is ported into each
self-contained runner directly from RFC 8032 Appendix A arithmetic in that
language's big-integer type, so its correctness is validated by the same
byte-for-byte consensus, not assumed.

## Cell / KAF: hermetic runs, sealed offline

Each runner is re-run inside its pinned Docker image (`kaf/cells.json`), building
or installing deps fresh in-container, so the byte-for-byte verdict is shown to
hold in twelve clean, independent runtimes rather than only on the build host.
The per-cell image digests and the consensus are bound into one EdDSA-signed,
re-verifiable receipt (`kaf/receipts/`), which refuses to attest a partial or
unverified run. See [`kaf/README.md`](./kaf/README.md).

## Comparison with the JCS conformance corpus

This corpus and [algovoi-jcs-conformance-vectors](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors)
are complementary layers of the same deterministic-interop vertical, built to the
same assurance discipline. JCS is **L1** - the RFC 8785 canonicalisation that a
signing base and a receipt are canonicalised with; this repo is **L2** - the RFC
9421 HTTP-signature verdict over those bytes. Beneath both sits **L0**, [algovoi-keyhygiene-conformance](https://github.com/chopmob-cloud/algovoi-keyhygiene-conformance), the RSA/EC key-hygiene and primality soundness floor (is the key or prime sound at all, before you sign with it). The three read: is the key sound (L0) → canonicalise (L1) → sign → verify (L2).

| | [JCS conformance vectors](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors) (L1) | rfc9421-conformance (L2, this repo) |
|---|---|---|
| Standard | RFC 8785 (JCS) canonicalisation | RFC 9421 (+ RFC 9530) HTTP Message Signatures |
| What a case tests | the canonical bytes / hash of a JSON value | the accept/reject verdict over signing-base bytes + keys |
| Independent implementations | 10 languages, 10 distinct JCS libraries | **12 languages**, per-language crypto stacks |
| Consensus property | N-way agreement on the canonical hash + a divergence hazard map | N-way agreement on the crypto verdict |
| Corpus | 374 vectors across 45 anchor sets | 78 / 89 / 96 cases (v1/v2/v3) across 7 sections |
| Adversarial focus | Unicode / number-form / duplicate-key canonicalisation hazards | signature malleability, small-order keys, ECDSA range / off-curve |
| Algorithm coverage | one primitive (JCS) | **Ed25519 · ECDSA P-256/P-384 · RSA-PSS · RSA-PKCS1** (algorithm-pluggable) |
| Assurance axes (KAF) | Agreement · Strata · Cells · Seal | Agreement · KAT · Cells · Seal |
| Hermetic cells + signed receipt | yes | yes |

The vector counts differ by design: canonicalisation has a broad input space
(strata sampled into many vectors), while the signature surface is a small, sharp
set of primitives where the value is N-way agreement on each verdict, not count.
Together the two corpora cover canonicalise → sign → verify end to end. And where JCS is one narrow primitive, RFC 9421 signatures are a general request/response authenticity primitive: adding algorithm families (RSA joined Ed25519/ECDSA in v3) is how this repo grows past payment rails into the RSA-dominant regulated industries — open banking, eIDAS/government, healthcare — without changing the assurance machinery.

## Profile: Web Bot Auth (`webbotauth_v0`)

The same machinery instantiates a named industry profile. **Web Bot Auth**
(`draft-meunier-web-bot-auth-architecture` plus the HTTP Message Signatures
directory draft) is how an automated agent authenticates itself to an origin: it
signs its HTTP request with **Ed25519** under RFC 9421, carrying a
`Signature-Agent` header (a URL to a directory of the agent's public keys), the
`tag="web-bot-auth"` label, and `created`/`expires` bounds. The origin resolves
the key from that directory by `keyid`, enforces freshness, and checks that the
security-critical components are actually covered. This is the emerging standard
for agentic-web traffic (Cloudflare, IETF), and it sits directly on AlgoVoi's
agent-trust substrate.

A valid signature is not enough: the profile is where the *enforcement semantics*
live, and the battery tests exactly those.

| Section | Each case | Verdict |
|---|---|---|
| `wba_signing_base` | a web-bot-auth request (`@authority`, `@method`, `signature-agent` covered; `created`/`expires`/`keyid`/`tag`) | the exact RFC 9421 Section 2.5 signing base, byte-for-byte |
| `wba_coverage` | a set of covered components | are the required components (`@authority`, `signature-agent`) all covered? |
| `wba_freshness` | `created`, `expires`, and a per-case `now` | is the signature inside its validity window? |
| `wba_directory` | a JWKS directory plus a `keyid` | does the keyid resolve to a usable Ed25519 key? |
| `wba_directory_ssrf` | a `Signature-Agent` URL (plus an optional resolved address) | may the directory be fetched, or is it an SSRF target? |
| `wba_ed25519_verify` | a signing base, signature and key | the Ed25519 verdict over the profile signing base |

The adversarial focus is the profile's real failure modes: **covered-component
downgrade** (a valid signature that omits `@authority` or `signature-agent`, so it
replays cross-origin or swaps the vouching directory), **replay** (an expired or
not-yet-valid window), **wrong-algorithm keys** in the directory, and
**Signature-Agent SSRF** (a directory URL pointing at loopback, RFC 1918, the
`169.254.169.254` cloud-metadata address, IPv6 `::1`, a userinfo-bearing URL, or an
unresolved host, all of which must be refused and never fetched). Freshness is
decided against a per-case `now` and the directory bytes are carried in the
corpus, so the battery is fully deterministic (no clock, no network) and the SSRF
verdict is a pure denied-CIDR membership test that every language computes
identically.

Determinism and assurance match the negative battery: the corpus is JCS+EdDSA
signed (`webbotauth_v0`), `tools/check_kat_wba.py` re-derives every verdict
independently (hand-built signing base, `cryptography` Ed25519, first-principles
profile rules), `tools/run_consensus_wba.sh --require 12` runs the twelve runners
fail-closed, and `kaf/run_cells_wba.sh` re-runs each in its pinned Docker image.
Latest sealed run (`kaf/receipts/webbotauth_v0.seq1.receipt.json`) binds **full
12-way byte-for-byte consensus over 31 cases, 12/12 hermetic cells PASS**, under
the same KAF seal identity as the negative-battery receipts.

Where the negative battery asks "is this one signature valid?", the Web Bot Auth
profile asks "does the verifier enforce the deployment rules?", which is what a
real origin accepting agent traffic has to get right.

## Profile: FAPI 2.0 Message Signing (`fapi_messagesigning_v0`)

A second named industry profile on the same machinery. **FAPI 2.0 Message
Signing** (OpenID Foundation, financial-grade API) uses RFC 9421 for
non-repudiation of high-value API calls (UK Open Banking, Berlin Group NextGenPSD2,
FDX). It is stricter than a merely-valid signature: only **PS256** (RSA-PSS
SHA-256) and **ES256** (ECDSA P-256) are allowed; the signature MUST cover a
mandated set of components so the access token and the body are bound (request:
`@method`, `@target-uri`, `authorization`, `content-digest`; response: `@status`,
`content-digest`); and when a message has a body a **Content-Digest (RFC 9530)**
MUST be present, covered, and match the body.

| Section | Each case | Verdict |
|---|---|---|
| `fapi_signing_base` | a FAPI request/response with the mandated covered components | the exact RFC 9421 Section 2.5 signing base, byte-for-byte |
| `fapi_required_coverage` | a message type plus a set of covered components | are all the mandated components covered? |
| `fapi_content_digest` | a body plus a `Content-Digest` header | does the digest match the body, cover it, and use an allowed hash? |
| `fapi_alg` | a signature algorithm label | is it one of the FAPI-allowed PS256 / ES256? |
| `fapi_ps256_verify` | a signing base, signature and RSA key | the RSA-PSS SHA-256 verdict |
| `fapi_es256_verify` | a signing base, signature and EC key | the ECDSA P-256 verdict, with the high-s malleable twin rejected |

The adversarial focus is the profile's real failure modes: **coverage downgrade**
(a valid signature that omits `authorization`, so the token is unbound, or
`content-digest`, so the body is unbound), **body-swap** (a Content-Digest that
does not match the body, or is present but not covered, or uses a weak hash like
md5), **algorithm downgrade** (RS256 / HS256 / `none` where only PS256 and ES256
are allowed), and **ECDSA malleability** (the high-s twin of a valid ES256
signature, rejected under a strict low-s rule). All keys are fixed test material,
signatures are frozen once (`vectors/fapi_material_v0.json`, public keys and
signatures only, the RSA and EC private keys held off-repo), and bodies are
carried in the corpus, so the battery is fully deterministic.

Assurance matches the other batteries: the corpus is JCS+EdDSA signed
(`fapi_messagesigning_v0`), `tools/check_kat_fapi.py` re-derives every verdict
independently (hand-built signing base, first-principles profile rules, PS256 and
ES256 re-verified with the low-s check re-derived), `tools/run_consensus_fapi.sh
--require 12` runs the twelve runners fail-closed, and `kaf/run_cells_fapi.sh`
re-runs each in its pinned Docker image. Latest sealed run
(`kaf/receipts/fapi_messagesigning_v0.seq1.receipt.json`) binds **full 12-way
byte-for-byte consensus over 27 cases, 12/12 hermetic cells PASS**, under the same
KAF seal identity as the negative-battery and Web Bot Auth receipts.

Where Web Bot Auth secures agentic-web traffic, FAPI 2.0 secures the RSA/ECDSA
financial-grade world, so the two profiles reach the two industries RFC 9421
signatures matter most in today, on one shared, signed assurance substrate.

## Corpus: Structured Field Values (`sfv_v0`)

RFC 8941 Structured Field Values is the parse and serialize stage that sits
underneath the signing flow: `Signature-Input`, `Signature` and `Content-Digest`
are all structured fields, and every modern HTTP header is one. `sfv_v0` is a
frozen, signed corpus of 71 cases across six sections covering Items, Lists and
Dictionaries, every bare-item type (Integer, Decimal, String, Token, Byte
Sequence, Boolean), parameters, inner lists, canonical serialization and the
strict-reject negatives.

| Section | Each case | Verdict |
|---|---|---|
| `sfv_item` | a bare item of each type, with parameters | does it parse, and to what canonical bytes? |
| `sfv_list` | a List, including inner lists | parse plus canonical serialization |
| `sfv_dictionary` | a Dictionary, including boolean-true keys | parse plus canonical serialization |
| `sfv_parameters` | parameter ordering, types and duplicate-key rules | parse plus canonical serialization |
| `sfv_canonical` | an input whose canonical form differs from it | the normalized serialization (leading zeros, trailing decimal zeros, whitespace, duplicate keys) |
| `sfv_reject` | a malformed field (bad base64, too many digits, control chars, trailing garbage) | rejected |

The adversarial focus is exactly where lenient parsers silently diverge, and the
12-way fan-out found real bugs in shipping libraries: several native RFC 8941
implementations quietly repair a non-canonically padded Byte Sequence that the
spec requires rejected, and one crate does not strip trailing decimal zeros on
serialization. Each runner is made to match the frozen canonical bytes. Two
genuinely ambiguous corners (an empty List/Dictionary, and a trailing-dot decimal
that only strict parsers reject) are excluded from the agreement battery and
recorded in `policy.documented_divergences`, not silently dropped.

Assurance matches the other batteries: the corpus is JCS+EdDSA signed (`sfv_v0`),
`tools/check_kat_sfv.py` re-derives every verdict with a separate third-party
implementation (`http_sfv`, Mark Nottingham's), `tools/run_consensus_sfv.sh
--require 12` runs the twelve runners fail-closed, and `kaf/run_cells_sfv.sh`
re-runs each in its pinned Docker image. Latest sealed run
(`kaf/receipts/sfv_v0.seq1.receipt.json`) binds **full 12-way byte-for-byte
consensus over 71 cases, 12/12 hermetic cells PASS**, under the same KAF seal
identity as the other receipts.

### External interoperability: httpwg structured-field-tests

Beyond our own corpus, our RFC 8941 implementation reproduces the **shared cross-
implementation test suite the SFV editors maintain** (`httpwg/structured-field-tests`),
which most independent SFV libraries test against. `vectors/sfv_httpwg_v0.json`
carries that suite's RFC 8941 core files verbatim (provenance pinned to an exact
commit; `date`/`display-string` are RFC 9651 and the generated fuzz files are out of
scope), and `tools/check_sfv_httpwg.py` (CI: `sfv-interop.yml`) reproduces every
strict verdict: **172/172**, fail-closed. The same gate cross-checks the
independent `http_sfv` library and reports its **5 divergences from the suite**
(it is more lenient than RFC 8941 on non-canonical base64 padding and rejects the
empty List/Dictionary the suite accepts) — those are http_sfv's, not ours, and are
listed for transparency rather than failing the gate.

This suite is also what caught a real bug: our oracle (and eight of the twelve
runners) once moved a **duplicate dictionary key or parameter to the last
position** instead of overwriting it in place, which RFC 8941 §4.2.2 / §4.2.3.2
forbid (a duplicate keeps its original position with the last value). The fix and
its multi-key regression cases (`a=1,b=2,a=3` → `a=3, b=2`) are why `sfv_v0` is now
71 cases; the published corpus had never exercised a multi-key duplicate, so it was
correct but the code paths were unproven until the shared suite exercised them.

## Corpus: JSON Web Signature (`jws_v0`)

RFC 7515 JSON Web Signature is the JOSE sign-and-verify stage, the same signing
role RFC 9421 plays for HTTP but for the token world (OIDC, OAuth, wallets).
`jws_v0` is a frozen, signed corpus of 29 cases across eight sections that verifies
the compact serialization and enforces the JOSE security rules lenient verifiers
get wrong. Scope is RFC 7515 + RFC 7518 (RS256, ES256) + RFC 8037 (EdDSA);
ECDSA low-s is deliberately not enforced here (plain JOSE permits high-s, so low-s
stays a FAPI-profile rule), which keeps `jws_v0` the version-neutral base.

| Section | Each case | Verdict |
|---|---|---|
| `jws_compact_parse` | a compact JWS (three base64url segments) | parses, or is rejected (wrong segment count, non-base64url, non-JSON header, missing `alg`) |
| `jws_alg_none` | a token whose header `alg` is `none` | rejected before any key is touched |
| `jws_alg_confusion` | HS256 with the RSA public key as the MAC secret, RS256 vs an EC key, ES256 vs an RSA key | rejected on the alg / key-type mismatch |
| `jws_rs256_verify` | RSASSA-PKCS1v1.5 SHA-256, valid and tampered | the RSA verdict |
| `jws_es256_verify` | ECDSA P-256 SHA-256, incl. wrong-width R\|\|S and off-curve key | the ECDSA verdict |
| `jws_eddsa_verify` | Ed25519 (RFC 8037), valid and tampered | the EdDSA verdict |
| `jws_crit` | a `crit` header parameter the verifier does not understand | rejected |
| `jws_kid` | a `kid` that selects the right key, a wrong one, an absent one | key selection verdict |

The adversarial focus is the classic JOSE attacks: **`alg=none`** acceptance,
**key/algorithm confusion** (a forger MACs the signing input with the RSA public
key bytes every verifier already holds), an unhandled **`crit`** parameter, and
`kid` selection. All keys are fixed test material and the signed tokens are frozen
once (`vectors/jws_material_v0.json`, public keys and crafted tokens only, the RSA
and EC and Ed25519 private keys held off-repo), so the battery is fully
deterministic.

Assurance matches the other batteries: the corpus is JCS+EdDSA signed (`jws_v0`),
`tools/check_kat_jws.py` re-derives every verdict with a separate third-party JOSE
implementation (`jwcrypto`), `tools/run_consensus_jws.sh --require 12` runs the
twelve runners fail-closed, and `kaf/run_cells_jws.sh` re-runs each in its pinned
Docker image. Latest sealed run (`kaf/receipts/jws_v0.seq1.receipt.json`) binds
**full 12-way byte-for-byte consensus over 29 cases, 12/12 hermetic cells PASS**,
under the same KAF seal identity as the other receipts.

### External interoperability: JOSE worked examples

Our JWS verifier also reproduces the **JOSE standards' own worked examples**.
`vectors/jws_interop_v0.json` carries them from two authoritative sources (public
keys only; no private JWK members or symmetric secrets ship): the **RFC 7520 JOSE
cookbook** (`ietf-jose/cookbook`, provenance pinned to an exact commit) and the
**RFC 7515 Appendix A** (ES256, alg=none) and **RFC 8037 Appendix A** (Ed25519)
worked examples. `tools/check_jws_interop.py` (CI: `jws-interop.yml`) decides each
two ways, fail-closed: our oracle reproduces all **4/4 in-scope** verdicts (RS256
via cookbook 4.1, ES256 via RFC 7515 A.3, EdDSA via RFC 8037 A.4, and alg=none
rejected via RFC 7515 A.5), and the independent `jwcrypto` library verifies every
authoritative signature and rejects alg=none.

The two out-of-scope cookbook examples (PS384, ES512) are carried deliberately: our
verifier covers RS256/ES256/EdDSA, so it **rejects them as unsupported** (a correct
scope decision, asserted with the `unsupported_alg` reason, not a mis-verification),
while jwcrypto still verifies them, confirming the vectors are genuine and our
rejection is scope, not error.

## Corpus: CBOR Object Signing (`cose_v0`)

COSE (RFC 9052) is the CBOR counterpart to JOSE: the same sign-and-verify stage of
the flow, but over CBOR instead of JSON, which is where WebAuthn/FIDO passkeys,
IoT, and ISO mdoc live. `cose_v0` is a frozen, signed corpus of 26 cases across
seven sections for COSE_Sign1 (single-signer), the CBOR analog of a compact JWS.
Scope is RFC 9052 + RFC 9053 (ES256, EdDSA, PS256) + RFC 8949 deterministic CBOR;
ECDSA low-s is deliberately not enforced (plain COSE permits high-s, so low-s
stays a FAPI rule), keeping `cose_v0` the version-neutral base.

| Section | Each case | Verdict |
|---|---|---|
| `cose_sig_structure` | a COSE_Sign1 signing preimage | the exact `Sig_structure` CBOR bytes `["Signature1", protected, external_aad, payload]`, byte-for-byte |
| `cose_deterministic_cbor` | a CBOR datum | is it RFC 8949 Section 4.2 canonical (shortest-form ints, definite lengths, bytewise-sorted map keys)? |
| `cose_protected_header` | a message with `alg` in the protected vs the unprotected header | rejected unless `alg` is in the integrity-protected header |
| `cose_es256_verify` | ECDSA P-256, incl. wrong-width R\|\|S and off-curve key | the ECDSA verdict over the Sig_structure |
| `cose_eddsa_verify` | Ed25519, valid and tampered | the EdDSA verdict |
| `cose_ps256_verify` | RSA-PSS SHA-256, valid and tampered | the RSA verdict |
| `cose_crit` | an unknown critical header label | rejected |

The adversarial focus is the COSE-specific failure modes: an **unprotected `alg`**
(an attacker can rewrite an algorithm carried outside the signature), a
**non-canonical protected header or Sig_structure** (the byte-exact CBOR is the
signing preimage, so a lenient encoder breaks cross-verification), **key/algorithm
confusion** (ES256 against an OKP key, and so on), and an unhandled **`crit`**
label. All keys are fixed test material and the signed messages are frozen once
(`vectors/cose_material_v0.json`, public COSE keys and crafted messages only, the
EC/Ed25519/RSA private keys held off-repo), so the battery is fully deterministic.
Every runner hand-rolls its CBOR codec (a permissive decoder plus an RFC 8949
Section 4.2 bytewise canonical encoder) so the deterministic-CBOR judgement is
byte-identical across all twelve languages, since native CBOR libraries diverge on
map key ordering (bytewise versus the older length-first CTAP2 form).

Assurance matches the other batteries: the corpus is JCS+EdDSA signed (`cose_v0`),
`tools/check_kat_cose.py` re-derives every verdict with a separate third-party COSE
implementation (`pycose`) plus an independent `cbor2` canonical check,
`tools/run_consensus_cose.sh --require 12` runs the twelve runners fail-closed, and
`kaf/run_cells_cose.sh` re-runs each in its pinned Docker image. Latest sealed run
(`kaf/receipts/cose_v0.seq1.receipt.json`) binds **full 12-way byte-for-byte
consensus over 26 cases, 12/12 hermetic cells PASS**, under the same KAF seal
identity as the other receipts.

### External interoperability: cose-wg examples

Our COSE_Sign1 verifier also reproduces the **COSE working group's own example
set** (`cose-wg/Examples`, the `sign1-tests` the reference COSE libraries validate
against). `vectors/cose_wg_sign1_v0.json` carries those ES256/P-256 vectors verbatim
(provenance pinned to an exact commit), and `tools/check_cose_wg.py` (CI:
`cose-interop.yml`) decides every case two ways, fail-closed: our oracle reproduces
our profile verdict **9/9**, and the independent `pycose` library reproduces the
WG's base-spec verdict **9/9** (3 accept, 6 reject). Bringing the external-AAD
vectors in scope is why `verdict()` now folds in RFC 9052 Section 4.4 external
Additional Authenticated Data.

One divergence from the base spec is **asserted, not hidden**: cose-wg
`sign-pass-01` carries the `alg` only in the *unprotected* header, which RFC 9052
permits but our profile rejects, because an unprotected `alg` is not integrity-
protected and is an algorithm-downgrade surface (our `cose_protected_header` section
tests exactly this rejection). pycose confirms the base-spec accept; our oracle
holds the stricter line. We reproduce the WG's examples everywhere their verdict is
also the safe one, and are deliberately, visibly stricter where it is not.

## Corpus: post-quantum ML-DSA (`pqc_mldsa_v0`)

ML-DSA (NIST FIPS 204, final August 2024) is the standardised lattice signature of
the post-quantum era, and this corpus carries the bridge's sign-and-verify stage
forward to it. `pqc_mldsa_v0` is a frozen, signed corpus of 21 cases across two
sections for ML-DSA-65 verification: `mldsa65_verify` (the valid controls accept;
tampered signature, altered message, cross-message and wrong-key all reject; the
domain-separation and structural adversarial negatives below) and
`mldsa65_malformed` (wrong-length or empty signature and public key all reject
before any verify).

The reason this corpus matters is a live interoperability hazard: FIPS 204 final
ML-DSA is **not** interoperable with the earlier round-3 "Dilithium" scheme (FIPS
204 added domain separation and revised encodings), and many libraries still ship
the old scheme under a similar name. A signed corpus whose frozen signatures verify
identically across independent FIPS-204 implementations is exactly what the
migration needs to catch that trap. The frozen signatures were produced with
liboqs ML-DSA-65 and are independently re-verified; a runner backed by an old
Dilithium library fails the valid control immediately.

**Adversarial coverage.** Two of the negatives are genuine verdict distinguishers,
aimed squarely at the migration trap: a signature made with a **non-empty context
string** and a **HashML-DSA-65 (SHA-512 pre-hash)** signature, both over the same
key and message as a passing pure control, must reject under pure empty-context
ML-DSA-65. A lenient verifier that ignores the context, or a round-3 Dilithium port
that has no domain separation at all, would wrongly accept them; every FIPS-204
runtime here rejects. The remaining structural negatives (all-zero and all-`0xFF`
right-length signatures, `z`-region and hint-region byte tampers, all-zero and
garbage right-length public keys) are decode-robustness and reject-consistency
coverage: they are stated honestly as *not* forgery distinguishers (a norm-bound or
hint bypass is caught by the challenge recomputation regardless), but they prove
every one of the twelve runtimes decodes a malformed-but-right-length input and
rejects it uniformly, without diverging or crashing.

This is the **full twelve languages**, backed by six distinct FIPS-204
implementation families:

| Languages | Implementation |
|---|---|
| python, c | liboqs |
| typescript | `@noble/post-quantum` |
| go | Cloudflare CIRCL |
| rust | RustCrypto `ml-dsa` |
| java, kotlin, scala, dotnet | Bouncy Castle |
| ruby, php, elixir | liboqs (bound directly via FFI / an Erlang port) |

Ruby, PHP and Elixir have no mature pure FIPS-204 library in their pinned runtimes
(whose bundled OpenSSL predates ML-DSA, added in OpenSSL 3.5), so they bind the
liboqs C reference directly: ruby through the `ffi` gem, php through `ext-ffi`,
elixir through an Erlang port to a tiny C helper. Each keeps its whole decision
surface (hex decode, wrong-length rejection) in-language and calls out only for
the raw verify. Honest framing: this is **twelve language runtimes over six
distinct implementation families**, not twelve distinct crypto libraries. Those
three widen the runtime spread on the Cells axis rather than adding a new
implementation family.

Assurance matches the other batteries: the corpus is JCS+EdDSA signed
(`pqc_mldsa_v0`), `tools/check_kat_pqc_mldsa.py` re-derives every verdict with a
separate FIPS-204 implementation (`dilithium-py`),
`tools/run_consensus_pqc_mldsa.sh --require 12` runs all twelve runners
fail-closed, and `kaf/run_cells_pqc_mldsa.sh` re-runs each in its pinned Docker
image. Latest sealed run (`kaf/receipts/pqc_mldsa_v0.seq1.receipt.json`) binds
**full 12-way byte-for-byte consensus over 21 cases, 12/12 hermetic cells PASS**, under
the same KAF seal identity as the other receipts. All keys are fixed test material
(`vectors/pqc_mldsa_material_v0.json`, public ML-DSA-65 key plus messages and
signatures only, the private key held off-repo).

### External interoperability: NIST ACVP

The 12-way consensus proves twelve of our runners agree on our crafted battery;
this proves our stack reproduces the verdicts **NIST itself publishes**. The frozen
anchors in `vectors/pqc_mldsa_acvp_mldsa65_v0.json` are the fifteen pure external
ML-DSA-65 cases from NIST's ACVP `ML-DSA-sigVer-FIPS204` set (three valid controls,
twelve crafted rejects; one empty and fourteen non-empty context strings), carried
verbatim with their upstream provenance pinned to an exact `usnistgov/ACVP-Server`
commit. `tools/check_acvp_pqc_mldsa.py` (CI: `acvp.yml`) recomputes every one of
NIST's verdicts with **two independent FIPS-204 implementations** (liboqs via
`verify_with_ctx_str`, and dilithium-py), and requires both to match NIST across
every context length. Two independent libraries reproducing the standards body's
own pass/fail is interoperability with the standard, not agreement with ourselves;
a round-3 Dilithium library or a verifier that mishandles the FIPS-204 context
binding fails it. The pre-hash (HashML-DSA) and internal-`mu` ACVP groups are out of
scope here (liboqs exposes no HashML-DSA verify; internal-`mu` is a distinct
interface).

## Adding a language

A runner is a self-contained probe: read the corpus JSON, and for every case
reproduce the reference verdict across all seven sections - signing-base
construction (both modes; **attempt the build even for negative cases** so a
build that must fail is actually exercised), `Signature-Input` and `Signature`
structured-field parsing with base64-canonicality rejection, the Ed25519
small-order / non-canonical key gate (RFC 8032 Appendix A arithmetic in the
language's big-integer type), Ed25519 verify with canonical-S (`S < L`)
malleability rejection, ECDSA P-256/P-384 over a raw `r||s` signature with explicit `[1,n-1]` range,
fixed-width, on-curve and strict-low-s checks, and (v3) RSA-PSS-SHA512 /
RSA-PKCS1v1.5-SHA256 verify from an SPKI key. Exit 0
iff every case matches. Add the runner to `tools/run_consensus.sh` and a pinned
image to `kaf/cells.json`; it must pass the mutation test, which will catch a
fail-open or echoing port. Candidate next stacks: **Clojure** (JVM),
**Swift** (CryptoKit/Sodium), **Zig** (via a C crypto lib).

## Signing and verification

The corpus head is canonicalised (RFC 8785 JCS), EdDSA-signed (compact JWS) and
recorded in a hash-chained provenance log by
`algovoi-corpus-cm` (private). The
manifest carries only the public JWK; the signing key is a genuine secret held
off-repo. `tools/check_kat.py` verifies the signature at runtime;
`tools/validate_independent.py` is an independent oracle over different crypto
libraries.

## Acknowledgments

The byte-for-byte cross-validation is empirically possible only because of the
independent crypto implementations each runner is backed by. AlgoVoi acknowledges
with thanks: OpenSSL, the Bouncy Castle project, the RustCrypto project,
`ed25519-dalek`, the `@noble` libraries (Paul Miller), PyNaCl / libsodium, the
Go and Erlang/OTP standard crypto, and jansson (JSON for the C runner). RFC 9421
was authored by Annie Sporny, Justin Richer, and Manu Sporny; RFC 8032 (Ed25519)
by Simon Josefsson and Ilari Liusvaara.

## Citing this corpus

> AlgoVoi RFC 9421 Conformance, <https://github.com/chopmob-cloud/algovoi-rfc9421-conformance>. 78 (v1) / 89 (v2) / 96 (v3) cases across 7 sections, byte-for-byte reproduced by twelve independent implementations (python, typescript, go, rust, c, java, kotlin, scala, dotnet, ruby, php, elixir), sealed across twelve hermetic runtime cells.

## Licence

Apache 2.0. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE). Contributions
require a DCO sign-off (`git commit -s`); see [`CONTRIBUTING.md`](./CONTRIBUTING.md).

## Author

AlgoVoi (Christopher Hopley, GitHub [`chopmob-cloud`](https://github.com/chopmob-cloud)).

## Attribution

This package is Apache-2.0. Use it freely and build whatever you are building on
top of it. The only ask is the one the licence already makes: keep the NOTICE,
and name who authored the substrate. To attribute it in your own product, add
this to your NOTICE file:

```
This product includes the AlgoVoi RFC 9421 conformance substrate,
authored by Christopher Hopley / AlgoVoi (chopmob-cloud), Apache-2.0.
https://github.com/chopmob-cloud/algovoi-rfc9421-conformance
```

## Related

<!-- related:begin -->
Part of the AlgoVoi **identity** category — [browse the identity category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Aidentity).

- [`algovoi-rfc9421-verifier`](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier): the RFC 9421 verifier reference, in Python and TypeScript
- [`algovoi-rfc9421-verifier-go`](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier-go): the Go RFC 9421 verifier, byte-parity with Python and TypeScript
- [`algovoi-rfc9421-verifier-rs`](https://github.com/chopmob-cloud/algovoi-rfc9421-verifier-rs): the Rust RFC 9421 verifier, byte-parity with Python and TypeScript
- [`algovoi-delegation-ref`](https://github.com/chopmob-cloud/algovoi-delegation-ref): Open, content-addressed delegation references for AlgoVoi Keystone
- [`algovoi-jcs-conformance-vectors`](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors): Conformance vector sets for JCS RFC 8785 canonicalisation across x402, AP2, A2A, MPP receipt anchor sets
- [`algovoi-journey-ref`](https://github.com/chopmob-cloud/algovoi-journey-ref): Open, content-addressed journey references for AlgoVoi Keystone
- [`algovoi-key-credential-binding`](https://github.com/chopmob-cloud/algovoi-key-credential-binding): RFC 9421 key-to-credential binding: reference verifier and conformance vectors (Python + TypeScript)
- [`algovoi-keystone-alias`](https://github.com/chopmob-cloud/algovoi-keystone-alias): Keystone L2 alias layering over the RFC 8785 JCS substrate: resolve @aliases to concrete refs, then canonicalize
<!-- related:end -->

- [AlgoVoi substrate hub](https://chopmob-cloud.github.io/): the open canonicalisation + HTTP-signature substrate for agentic payments
- [algovoi-jcs-conformance-vectors](https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors): the L1 RFC 8785 (JCS) canonicalisation conformance corpus
- [algovoi-keyhygiene-conformance](https://github.com/chopmob-cloud/algovoi-keyhygiene-conformance): the L0 RSA/EC key-hygiene and primality soundness conformance corpus
- `algovoi-corpus-cm` (private): the change-management backbone that signs and versions these corpora
