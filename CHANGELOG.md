# Changelog

## 0.0.5

Retargeted to `net11.0` (from `netstandard2.1`) and modernised to C# 14. Wire-compatible with
0.0.4 — ciphertexts, public keys, shared secrets and hashes are unchanged, and the compatibility
is covered by tests that load the published 0.0.4 assembly side by side.

### Fixed

- `Curve25519.GetSigningKey` and `KeyGenInline` always threw `IndexOutOfRangeException`. The
  internal `GetNumSize` helper incremented its loop counter instead of decrementing it, so it read
  past the end of the array on the first iteration. X25519 key agreement was never affected.
- `AES.Decrypt` corrupted binary payloads: it decoded the plaintext as UTF-8 and returned a string,
  so any byte sequence that was not valid UTF-8 came back as `U+FFFD`. Added `AES.DecryptBytes` and
  `Curve25519AES.DecryptBytes`, which return the plaintext unchanged.
- Ciphertexts shorter than the 16-byte IV threw from an internal slice; a 16-byte ciphertext
  silently produced an empty string. Both are now rejected with a clear
  `ArgumentOutOfRangeException`.
- The `RandomNumberGenerator` instances created per call were never disposed.
- `AES.Decrypt` now strips a leading UTF-8 byte order mark, matching what 0.0.4's `StreamReader`
  did, so text written by 0.0.4 decodes to the same string.

### Changed

- `AesCryptoServiceProvider` (obsolete since .NET 6, `SYSLIB0021`) replaced with `Aes.Create()` and
  the one-shot `EncryptCbc`/`DecryptCbc` APIs.
- `SHA.ComputeSHA256Hash` uses the static `SHA256.HashData` and `Convert.ToHexStringLower` instead
  of an instance hasher and a LINQ string join.
- Argument validation moved to `ArgumentNullException.ThrowIfNull` and the
  `ArgumentOutOfRangeException` throw helpers, so `paramName` is now always correct.
- Shared secrets and derived keys are wiped with `CryptographicOperations.ZeroMemory` once used.
- Curve constants are `static ReadOnlySpan<byte>` collection expressions rather than allocated
  arrays.
- Public API is documented, and the documented sharp edges (unauthenticated CBC, the zero-padding
  key derivation, unrejected small-order points, no clamping inside `Core`) are called out on the
  members they affect.

### Added

- `AES.DecryptBytes`, `Curve25519AES.DecryptBytes`.
- `AES.IvSize`, `AES.KeySize` constants.
- `SHA.ComputeSHA256Hash(ReadOnlySpan<byte>, Span<byte>)`.
- A test suite covering RFC 7748 known-answer vectors and bidirectional compatibility with 0.0.4.
- A benchmark project comparing 0.0.4 and the current build.

### Performance

`AES.Decrypt` of a small payload is ~2.7x faster, 64 KiB of text ~1.7x, `SHA.ComputeSHA256Hash` on
a string ~3.6x. Binary payloads via `DecryptBytes` are ~42x faster than the string path they
replace. Scalar multiplication is unchanged arithmetic and moves only with the runtime (~4%).

## 0.0.4

Initial published version targeting `netstandard2.1`.
