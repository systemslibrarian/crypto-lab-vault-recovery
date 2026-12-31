/**
 * Shamir's secret sharing (1979), byte by byte over GF(2^8) with the AES polynomial
 * x^8 + x^4 + x^3 + x + 1 (FIPS 197 §4.2). Each secret byte is the constant term of its own
 * random polynomial of degree k − 1; share i holds every polynomial's value at x = i.
 */
import type { Bytes, RandomBytes } from './bytes';
import { webRandom } from './bytes';

/** Multiplication in GF(2^8): shift-and-add, reducing by 0x11b. */
export function gmul(a: number, b: number): number {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

/** Inverse by a^254 (the multiplicative group has order 255). */
export function ginv(a: number): number {
  if (a === 0) throw new RangeError('0 has no inverse');
  let r = 1;
  for (let i = 0; i < 254; i++) r = gmul(r, a);
  return r;
}

export interface Share {
  readonly x: number;
  readonly y: Bytes;
}

/** Evaluate the polynomial with coefficients c (c[0] the constant) at x, by Horner's rule. */
export function evalPoly(c: readonly number[], x: number): number {
  let y = 0;
  for (let i = c.length - 1; i >= 0; i--) y = gmul(y, x) ^ c[i];
  return y;
}

export function split(secret: Uint8Array, k: number, n: number, random: RandomBytes = webRandom): { shares: Share[]; coefficients: number[][] } {
  if (!Number.isInteger(k) || !Number.isInteger(n) || k < 1 || n < k || n > 255) throw new RangeError('need 1 ≤ k ≤ n ≤ 255');
  const coefficients = Array.from(secret, (s) => [s, ...random(k - 1)]);
  const shares = Array.from({ length: n }, (_, i) => ({ x: i + 1, y: Uint8Array.from(coefficients, (c) => evalPoly(c, i + 1)) as Bytes }));
  return { shares, coefficients };
}

export const COMBINE_MESSAGE = 'Shares must have distinct x from 1 to 255 and equal lengths.';

/** Lagrange interpolation at x = 0. It returns *a* secret for any shares; only k of them return the right one. */
export function combine(shares: readonly Share[]): Bytes {
  const xs = shares.map((s) => s.x);
  if (shares.length === 0 || new Set(xs).size !== xs.length || xs.some((x) => !Number.isInteger(x) || x < 1 || x > 255)
    || shares.some((s) => s.y.length !== shares[0].y.length)) throw new RangeError(COMBINE_MESSAGE);
  const out = new Uint8Array(shares[0].y.length);
  shares.forEach((sj, j) => {
    // ℓ_j(0) = Π_{m≠j} x_m / (x_m − x_j); subtraction is XOR in GF(2^8).
    let num = 1;
    let den = 1;
    shares.forEach((sm, m) => {
      if (m === j) return;
      num = gmul(num, sm.x);
      den = gmul(den, sm.x ^ sj.x);
    });
    const l = gmul(num, ginv(den));
    for (let b = 0; b < out.length; b++) out[b] ^= gmul(sj.y[b], l);
  });
  return out;
}

/** Every byte of the polynomial through `shares`, evaluated at x (the consistency check for extra shares). */
export function interpolateAt(shares: readonly Share[], x: number): Bytes {
  return Uint8Array.from({ length: shares[0].y.length }, (_, b) => lagrangeAt(shares.map((s) => ({ x: s.x, y: s.y[b] })), x));
}

/**
 * With k − 1 shares, which values of one secret byte are still possible? For every candidate c,
 * the points (0, c) and the k − 1 shares fix one polynomial of degree k − 1; evaluating it at a
 * missing trustee's x gives the share that trustee would have to hold. The result maps the 256
 * candidates to 256 different missing shares: each candidate is matched by exactly one possible
 * share, so the k − 1 shares rule none of them out.
 */
export function impliedMissingShares(shares: readonly Share[], byteIndex: number, missingX: number): number[] {
  if (shares.some((s) => s.x === missingX) || missingX < 1 || missingX > 255) throw new RangeError('the missing x must be a trustee not in the set');
  return Array.from({ length: 256 }, (_, c) => lagrangeAt([{ x: 0, y: c }, ...shares.map((s) => ({ x: s.x, y: s.y[byteIndex] }))], missingX));
}

function lagrangeAt(pts: readonly { x: number; y: number }[], x: number): number {
  let acc = 0;
  pts.forEach((pj, j) => {
    let num = 1;
    let den = 1;
    pts.forEach((pm, m) => {
      if (m === j) return;
      num = gmul(num, x ^ pm.x);
      den = gmul(den, pj.x ^ pm.x);
    });
    acc ^= gmul(pj.y, gmul(num, ginv(den)));
  });
  return acc;
}
