# Codec fixtures

The [backend cases](../sanctions_vectors.rs) and [web cases](../web_vectors.rs) provide independent inputs for the codec. The [synthetic release test](../test_release.rs) checks a locally generated example. Preserve the upstream cases byte for byte. Keep locally generated releases separate so a reviewer can identify the authority each test expects.

## Upstream inputs

The five files in `sanctions-list-v1` come unchanged from the [backend vectors](https://github.com/6529-Collections/6529seize-backend/tree/b1ea1fc3bb6e8757db27a2dd10fe4352d721dc31/specs/sanctions-list-v1/vectors). They include public test inputs for a signed release.

The constants in [web_vectors.rs](../web_vectors.rs) come from the [frontend device tests](https://github.com/6529-Collections/6529seize-frontend/tree/af6b5cb53b/__tests__/lib/device-signing). These projects use Apache-2.0.

## Synthetic release

The files in `test-release-1` use the synthetic release builder in [the signer tests](../../../signer/tests/decode_and_refuse.rs) with sequence 1 and one address of twenty `0x11` bytes. The signing input uses the backend’s public test seed. The signer checks the staging public key separately and rejects this fixture under that key.
