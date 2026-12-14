# MGLA

MGLA v1 is an open license attestation format: a developer signs a compact line that anyone with the published public key can verify offline. The line proves a grant was signed; it does not prevent copying or replace the caller's interpretation of its terms.

This repository is the schema and specification first step toward a standalone Rust `mgla` CLI. The planned CLI will cook its Alkahest schema into the binary and expose it through `mgla schema` and `mgla alkahest`. These schema seats describe intended behavior; this step does not yet provide the CLI.

Keyman is the custody boundary for private keys. Key generation, key publication, signing and succession use its custody door; `verify` and drive-bound `license` operate offline without Keyman, vault access, or root privileges. Wukong uses signed attestations for collective stamps and appliance-specific Fire Seals that identify known-good releases.

See [MGLA-SPEC.md](MGLA-SPEC.md) for the format and public conformance vectors. MGLA is licensed under the GNU Affero General Public License, version 3 or (at your option) any later version; see [LICENSE](LICENSE). The cited public white paper's text and reference code carry their own stated licenses.
