/** Formatting shared by the panels. */
import { toHex } from '../vault/bytes';

/** A long hex value shortened for tables: first 12 and last 6 digits. */
export const abbrevHex = (u: Uint8Array | string): string => {
  const s = typeof u === 'string' ? u : toHex(u);
  return s.length <= 24 ? s : `${s.slice(0, 12)}…${s.slice(-6)}`;
};

export const ms = (x: number): string => (x < 1 ? `${x.toFixed(2)} ms` : x < 1000 ? `${x.toFixed(1)} ms` : `${(x / 1000).toFixed(2)} s`);

/** A duration in seconds, in the largest sensible unit. */
export function duration(seconds: number): string {
  if (seconds < 1) return `${(seconds * 1000).toFixed(seconds < 0.01 ? 2 : 0)} ms`;
  if (seconds < 120) return `${seconds.toFixed(1)} s`;
  if (seconds < 7200) return `${(seconds / 60).toFixed(1)} minutes`;
  if (seconds < 172800) return `${(seconds / 3600).toFixed(1)} hours`;
  if (seconds < 3.15576e7 * 2) return `${(seconds / 86400).toFixed(1)} days`;
  return `${(seconds / 3.15576e7).toFixed(1)} years`;
}

export const int = (n: number): string => n.toLocaleString('en-US');
