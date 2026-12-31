/**
 * AES-256-GCM through WebCrypto. A wrap is nonce (12 bytes) ‖ ciphertext ‖ tag (16 bytes).
 * Each recovery path binds its own associated data, "vault-recovery <path>-wrap v1", so a wrap
 * made for one path never opens as another.
 */
import { buf, concat, type Bytes, type RandomBytes, utf8, webRandom } from './bytes';

export type WrapPath = 'device' | 'password' | 'code' | 'escrow' | 'transfer' | 'note' | 'pin';
export const aadOf = (path: WrapPath): Bytes => utf8(`vault-recovery ${path}-wrap v1`);

async function aesKey(raw: Uint8Array, use: KeyUsage): Promise<CryptoKey> {
  if (raw.length !== 32) throw new RangeError('AES-256 needs a 32-byte key');
  return crypto.subtle.importKey('raw', buf(raw), 'AES-GCM', false, [use]);
}

export async function gcmEncrypt(key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<Bytes> {
  const k = await aesKey(key, 'encrypt');
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: buf(nonce), additionalData: buf(aad), tagLength: 128 }, k, buf(plaintext)));
}

/** Decrypt and verify; null on any tag failure (fail closed: no unauthenticated bytes). */
export async function gcmDecrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Promise<Bytes | null> {
  const k = await aesKey(key, 'decrypt');
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf(nonce), additionalData: buf(aad), tagLength: 128 }, k, buf(ciphertext)));
  } catch {
    return null;
  }
}

export async function seal(kek: Uint8Array, secret: Uint8Array, path: WrapPath, random: RandomBytes = webRandom): Promise<Bytes> {
  const nonce = random(12);
  return concat(nonce, await gcmEncrypt(kek, nonce, secret, aadOf(path)));
}

export async function open(kek: Uint8Array, wrap: Uint8Array, path: WrapPath): Promise<Bytes | null> {
  if (wrap.length < 12 + 16) return null;
  return gcmDecrypt(kek, wrap.subarray(0, 12), wrap.subarray(12), aadOf(path));
}
