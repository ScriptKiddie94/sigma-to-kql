// Sigma base64 modifiers.
//
// |base64      : encode the value as standard base64, match that string.
// |base64offset: the plaintext may appear at any byte offset within a larger
//   base64 blob, so the same substring produces up to 3 distinct encodings
//   depending on its start position (offset 0, 1, 2). SigmaHQ matches any of
//   the three, trimming the partial characters at each end. We reproduce that
//   here and return the list of candidate substrings to OR together.

function b64(bytes: Uint8Array): string {
  // btoa is available in browsers and in Node 16+ globals, which covers our
  // dev/test/build targets. Encode byte-by-byte to stay binary-safe.
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function encodeUtf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function base64Value(value: string | number): string {
  return b64(encodeUtf8(String(value)));
}

// Returns the 1-3 candidate substrings for a base64offset match.
// Mirrors pySigma's Base64OffsetModifier exactly: space (0x20) filler bytes,
// fixed start/end trim offsets per position. This is the reference behaviour
// SigmaHQ backends produce, so outputs match pySigma byte-for-byte.
const OFFSET_START = [0, 2, 3];
const OFFSET_END = [0, -3, -2];

export function base64OffsetValues(value: string | number): string[] {
  const raw = String(value);
  const results = new Set<string>();

  for (let i = 0; i < 3; i++) {
    const filler = encodeUtf8(" ".repeat(i));
    const payload = encodeUtf8(raw);
    const buf = new Uint8Array(filler.length + payload.length);
    buf.set(filler, 0);
    buf.set(payload, filler.length);

    const encoded = b64(buf);
    const end = OFFSET_END[i] === 0 ? encoded.length : encoded.length + OFFSET_END[i];
    const candidate = encoded.slice(OFFSET_START[i], end);
    if (candidate) results.add(candidate);
  }

  return [...results];
}
