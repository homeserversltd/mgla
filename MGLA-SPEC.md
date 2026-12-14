# MGLA v1 format specification

MGLA is an offline-verifiable Ed25519 attestation format. The following format rules and conformance vectors are adapted from “Open License Attestation — a license that proves itself,” published by HOMESERVER LLC, MGLA v1 (white paper text CC BY 4.0, reference code Apache-2.0). The public test seed below is deliberately public; never use it for a real key.

## Attestation

An MGLA1 line is printable ASCII with the following exact seven-field body followed by the signature:

```
MGLA1|product=<id>|band=<version band>|licensee=<opaque token>|grant=<terms>|issued=<ISO 8601 UTC>|expiry=<ISO 8601 UTC or "never">|key=<key id>|sig=<signature>
```

All seven fields are present in that exact order. Values are printable ASCII bytes 0x20–0x7e and cannot contain `|`. The licensee is an opaque token, not a mandated identity. The key id is the first 16 lowercase hexadecimal characters of SHA-256 of the raw 32-byte Ed25519 public key. `sig` is the 64-byte Ed25519 signature over the literal UTF-8 bytes from `MGLA1` through the key value, excluding `|sig=`; encode it as base64url without padding. Do not canonicalize or reserialize before verification. Base64url values in this format are unpadded.

## Key and succession lines

```
MGLA-KEY1|key=<key id>|pub=<base64url raw public key>
MGLA-SUCC1|old=<old key id>|new=<new key id>|pub=<base64url new public key>|ssig=<signature>
```

The key line carries the raw 32-byte Ed25519 public key. The succession signature is made by the old key over the literal UTF-8 bytes before `|ssig=`. Succession extends trust to the new key; old attestations remain verifiable. Public key discovery can use `https://<domain>/.well-known/mgla/<key id>.txt`; offline verification accepts the supplied key line without contacting it.

The white paper also specifies optional revocation facts:

```
MGLA-RVK1|key=<key id>|sig=<revoked attestation's sig value>|rsig=<signature>
```

`rsig` is an Ed25519 signature by the same key over the literal bytes before `|rsig=`. Consulting published revocations is optional policy and cannot make offline verification depend on reachability.

## Verification and seats

Strip surrounding whitespace and trailing NUL padding as described by the white paper (whitespace, NULs, then whitespace again). A line not beginning `MGLA1|` is UNKNOWN if it begins `MGLA`, otherwise INVALID. Split at the last `|sig=`; missing signature, incorrect field set or order, an undecodable or non-64-byte signature, a failed signature, or a mismatched key id is INVALID. Return VALID with the fields only after all checks pass. UNKNOWN never becomes INVALID merely because the verifier cannot judge a later format or another MGLA family line. The caller judges grant terms, band and dates.

An ELF artifact may contain the line in a `.mgla` section, or any artifact may have a `<artifact>.mgla` sidecar. For ELF, standard binutils add and extract the section:

```
objcopy --add-section .mgla=license.mgla --set-section-flags .mgla=noload,readonly <binary>
objcopy --dump-section .mgla=license.out <binary>
```

## Drive-bound license

`license` is a local derivation separate from the white paper's attestation format. First verify the supplied identity line against the key line; refuse if it is not VALID. Determine the root filesystem UUID locally, refusing if it is unavailable or ambiguous. Read the board serial locally, trim it, and use an empty string when absent or a placeholder. Preserve the UUID spelling and the literal supplied identity line bytes (excluding only the LF record delimiter). Compute:

```
message = "drive=" + root_filesystem_uuid + "\nboard=" + board_serial_or_empty + "\nline=" + identity_line
license = "license=" + lowercase_hex(SHA-256(UTF-8(message)))
```

Output the license followed by one LF. No Keyman, vault, root privileges, online service, or caller-provided UUID, board serial or path are needed. An empty, placeholder-prefix (`default`, `to be filled`, `not specified`, `none`, `n/a`, `system serial`, case-insensitively) or repeated-character board serial is treated as absent.

## Test vectors

The private seed is published, so any implementation can regenerate the
entire set from scratch: it is the ASCII of
`MGLA-test-vector-key-0001!!!!!!!` (25 characters plus seven `!`,
exactly 32 bytes). Test keys are public by definition; never use this
keypair for anything real.

**Keypair:**

```text
seed = 4d474c412d746573742d766563746f722d6b65792d3030303121212121212121
pub  = SDNZ1jXGM5jqm3eyAR6H3ajcl9HsR5j54dHdBw_m8TI
MGLA-KEY1|key=3e8256cf4ee9fcf7|pub=SDNZ1jXGM5jqm3eyAR6H3ajcl9HsR5j54dHdBw_m8TI
```

**Vector 1 — a valid attestation.** Signing input is everything before `|sig=`:

```text
MGLA1|product=example-app|band=1.x|licensee=c3VwcG9ydGVy|grant=standard,seats:1|issued=2026-10-01T00:00:00Z|expiry=never|key=3e8256cf4ee9fcf7|sig=DX31_MTqHA7VkYOSzNbmxRC45Sp9ERNvvYIJwoljvAz-SvAoagHarBPjyG81oKIXMjz7GuvHI5vrXj93Le7hAg
```

Expected: `VALID`, fields parsed. Ed25519 is deterministic, so signing
these fields with the vector key reproduces this exact line.

**Vector 2 — tampered grant.** The full tampered line (the substring
`standard` replaced with `premium.`):

```text
MGLA1|product=example-app|band=1.x|licensee=c3VwcG9ydGVy|grant=premium.,seats:1|issued=2026-10-01T00:00:00Z|expiry=never|key=3e8256cf4ee9fcf7|sig=DX31_MTqHA7VkYOSzNbmxRC45Sp9ERNvvYIJwoljvAz-SvAoagHarBPjyG81oKIXMjz7GuvHI5vrXj93Le7hAg
```

Expected: `INVALID` (signature does not verify).

**Vector 3 — future format version.** Vector 1 with the leading `MGLA1`
edited to `MGLA2`. Expected: `UNKNOWN` — never `INVALID`.

**Vector 4 — wrong key.** Vector 1 verified against the all-zero public
key `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` (43 base64url
characters decoding to 32 zero bytes). Expected: `INVALID`.

**Vector 5 — ELF roundtrip.** Compile any minimal C program. Embed
vector 1 using the two objcopy commands given under "Verification and seats" (the
embedded `license.mgla` file carries the line with a single trailing
newline). Extract with the dump command, strip trailing NUL padding and
whitespace. Expected: the extracted line is byte-identical to vector 1,
verifies `VALID`, and the host binary still executes normally.

**Vector 6 — negatives.** Three more lines, each derived from vector 1:

- Everything before `|sig=` (signature field removed entirely).
  Expected: `INVALID`.
- `product` and `band` fields swapped in order, signature unchanged.
  Expected: `INVALID` (field order).
- The keypair's own `MGLA-KEY1` line passed to the attestation
  verifier. Expected: `UNKNOWN` (a format-family line this verifier
  does not judge).

**Conformance:** an implementation that reproduces all of these
verdicts, and whose own freshly signed attestations verify under the
white paper's reference verifier with the vector keypair, conforms to MGLA v1.
