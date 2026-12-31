/**
 * Key derivation. PBKDF2-HMAC-SHA256 and HKDF-SHA256 run in WebCrypto; Argon2id comes from
 * @noble/hashes, version pinned in package.json (WebCrypto has no memory-hard function). Passwords are UTF-8 bytes.
 */
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { buf, type Bytes } from './bytes';

export async function pbkdf2(password: Uint8Array, salt: Uint8Array, iterations: number, length = 32): Promise<Bytes> {
  if (!Number.isInteger(iterations) || iterations < 1) throw new RangeError('PBKDF2 needs at least one iteration');
  const base = await crypto.subtle.importKey('raw', buf(password), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: buf(salt), iterations }, base, 8 * length));
}

export interface Argon2Params {
  readonly t: number;
  /** Memory in KiB. */
  readonly m: number;
  readonly p: number;
  readonly secret?: Uint8Array;
  readonly ad?: Uint8Array;
}

export async function argon2id(password: Uint8Array, salt: Uint8Array, params: Argon2Params, length = 32): Promise<Bytes> {
  const out = await argon2idAsync(password, salt, {
    t: params.t, m: params.m, p: params.p, dkLen: length,
    ...(params.secret ? { key: params.secret } : {}),
    ...(params.ad ? { personalization: params.ad } : {}),
  });
  return buf(out);
}

export async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length = 32): Promise<Bytes> {
  const base = await crypto.subtle.importKey('raw', buf(ikm), 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: buf(salt), info: buf(info) }, base, 8 * length));
}

/** The password KDF a vault record names. */
export type PasswordKdf =
  | { readonly name: 'PBKDF2-HMAC-SHA256'; readonly iterations: number }
  | { readonly name: 'Argon2id'; readonly t: number; readonly m: number; readonly p: number };

export function derivePasswordKek(kdf: PasswordKdf, password: Uint8Array, salt: Uint8Array): Promise<Bytes> {
  return kdf.name === 'PBKDF2-HMAC-SHA256' ? pbkdf2(password, salt, kdf.iterations) : argon2id(password, salt, kdf);
}

export const kdfLabel = (kdf: PasswordKdf): string =>
  kdf.name === 'PBKDF2-HMAC-SHA256'
    ? `PBKDF2-HMAC-SHA256, ${kdf.iterations.toLocaleString('en-US')} iterations`
    : `Argon2id, ${kdf.m / 1024} MiB, ${kdf.t} pass${kdf.t === 1 ? '' : 'es'}, ${kdf.p} lane${kdf.p === 1 ? '' : 's'}`;
