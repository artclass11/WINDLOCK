# WINDLOCK vault format — version 1

All integers in the outer container are big-endian unless the field is explicitly marked little-endian. The format is binary and has no plaintext filenames or directory names.

## Key derivation

- Password text is normalized to Unicode NFC and encoded as UTF-8.
- Each vault has a fresh 16-byte cryptographically random salt.
- Key derivation: PBKDF2-HMAC-SHA-256, 600,000 iterations, 32-byte output (AES-256 key).
- Password bytes and derived keys are cleared from managed byte arrays when practical. .NET strings cannot be reliably zeroed from memory.

## 44-byte header

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 8 | ASCII magic `WINDLOCK` |
| 8 | 4 | Format version, little-endian integer; currently 1 |
| 12 | 4 | PBKDF2 iteration count, little-endian; currently 600,000 |
| 16 | 4 | Plaintext chunk size, little-endian; currently 1,048,576 bytes |
| 20 | 16 | Random salt |
| 36 | 8 | Random nonce prefix |

## Encrypted chunk records

Each record begins with a 4-byte big-endian plaintext length.

- A positive length (1 through 1,048,576) is followed by that many ciphertext bytes and a 16-byte GCM tag.
- A zero length is the final authenticated record and is followed by a 16-byte GCM tag and then end-of-file.
- Negative lengths, oversized chunks, missing terminal records, invalid tags, and trailing bytes are rejected.

AES-GCM uses a 12-byte nonce: the 8-byte header nonce prefix followed by the 4-byte big-endian chunk counter, starting at zero. The associated data for every record is the complete 44-byte header followed by the 4-byte big-endian chunk counter and 4-byte big-endian plaintext length. The final zero-length record is authenticated too, so truncating whole final chunks is detected.

## Decrypted payload

The payload is a sequential stream. Each entry begins with:

| Size | Meaning |
|---:|---|
| 1 byte | Entry type: 1 = file, 2 = directory, 0 = payload terminator |
| 4 bytes | UTF-8 path length, big-endian; applies to types 1 and 2 |
| 8 bytes | File content length, big-endian; zero for directories |
| variable | Relative path encoded as UTF-8, with `/` separators |
| variable | File bytes, exactly the declared length; files only |

The payload terminator is one zero byte. Paths are relative and validated on restore; absolute paths, traversal components, Windows drive/alternate-stream syntax, reserved device names, duplicate paths, and reparse points are rejected. The current implementation limits each vault to 100,000 entries and 1 TiB of file data.

## Compatibility and changes

A reader must reject unknown format versions or unsupported cryptographic parameters. A future incompatible format must use a new version and must not reinterpret version 1 data silently.
