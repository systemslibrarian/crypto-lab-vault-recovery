/** Byte helpers. Every encoding in this lab is stated here once. */

export type Bytes = Uint8Array<ArrayBuffer>;

/** A fresh ArrayBuffer-backed copy, the type WebCrypto accepts. */
export const buf = (u: Uint8Array): Bytes => new Uint8Array(u);

export const toHex = (u: Uint8Array): string => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');

export function fromHex(h: string): Bytes {
  if (!/^(?:[0-9a-f]{2})*$/i.test(h)) throw new TypeError('not an even-length hexadecimal string');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** UTF-8, the encoding of every text input (passwords, notes, labels). */
export const utf8 = (s: string): Bytes => buf(new TextEncoder().encode(s));
export const fromUtf8 = (u: Uint8Array): string => new TextDecoder('utf-8', { fatal: true }).decode(u);

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export const equal = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** Does `needle` occur anywhere in `hay`? Used to prove a secret is absent from the server's record. */
export function contains(hay: Uint8Array, needle: Uint8Array): boolean {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
}

/** The source of randomness. The page passes `webRandom`; tests pass seeded bytes. */
export type RandomBytes = (n: number) => Bytes;
export const webRandom: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

/** First 8 bytes of SHA-256(key) as hex: how the page names a key without printing it. */
export async function fingerprint(key: Uint8Array): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', buf(key))).subarray(0, 8));
}

export async function sha256(data: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', buf(data)));
}
