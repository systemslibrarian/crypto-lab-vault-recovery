/**
 * Recovery codes: 16 random bytes (128 bits) written as 26 Crockford base32 characters, in groups
 * of four or five for reading aloud. 26 × 5 = 130 bits: the last character carries 3 data bits and
 * 2 padding bits, which must be zero. The KEK is HKDF-SHA256(ikm = the 16 bytes, salt = the vault
 * salt, info = "vault-recovery recovery-code v1").
 */
import { utf8, type Bytes } from './bytes';
import { hkdf } from './kdf';

export const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export const CODE_BYTES = 16;
export const CODE_CHARS = 26;
export const CODE_INFO = 'vault-recovery recovery-code v1';

export function encodeCode(bytes: Uint8Array): string {
  if (bytes.length !== CODE_BYTES) throw new RangeError('a recovery code is 16 bytes');
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  n <<= 2n; // two zero padding bits
  let s = '';
  for (let i = CODE_CHARS - 1; i >= 0; i--) s += ALPHABET[Number((n >> BigInt(5 * i)) & 31n)];
  return s;
}

/** For display: 5-5-4-4-4-4. */
export const groupCode = (code: string): string => [code.slice(0, 5), code.slice(5, 10), code.slice(10, 14), code.slice(14, 18), code.slice(18, 22), code.slice(22)].join('-');

export type ParseResult = { ok: true; bytes: Bytes } | { ok: false; reason: string };

export function parseCode(typed: string): ParseResult {
  // Crockford: case-insensitive; I and L read as 1, O as 0; hyphens and spaces are for reading only.
  const s = typed.toUpperCase().replace(/[-\s]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
  if (s.length !== CODE_CHARS) return { ok: false, reason: `A recovery code has ${CODE_CHARS} characters; this has ${s.length}.` };
  const bad = [...s].find((c) => !ALPHABET.includes(c));
  if (bad) return { ok: false, reason: `“${bad}” is not in the recovery-code alphabet (Crockford base32 has no U).` };
  let n = 0n;
  for (const c of s) n = (n << 5n) | BigInt(ALPHABET.indexOf(c));
  if ((n & 3n) !== 0n) return { ok: false, reason: 'The last character is impossible: its two padding bits must be zero.' };
  n >>= 2n;
  const bytes = new Uint8Array(CODE_BYTES);
  for (let i = CODE_BYTES - 1; i >= 0; i--) {
    bytes[i] = Number(n & 255n);
    n >>= 8n;
  }
  return { ok: true, bytes };
}

export const codeKek = (code: Uint8Array, salt: Uint8Array): Promise<Bytes> => hkdf(code, salt, utf8(CODE_INFO));
