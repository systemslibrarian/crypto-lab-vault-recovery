/**
 * Known-answer tests run on the page itself. Every expected value is copied from its published
 * source (cited per row); none comes from this lab's code.
 */
import { gcmEncrypt } from './aead';
import { fromHex, toHex, utf8 } from './bytes';
import { ecdh } from './ceremony';
import { argon2id, hkdf, pbkdf2 } from './kdf';

export interface KatRow {
  readonly id: string;
  readonly name: string;
  readonly source: string;
  readonly expected: string;
  readonly got: string;
  readonly ok: boolean;
}

const P256_PKCS8_PREFIX = '3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420';

/** Import a raw P-256 private scalar for ECDH (PKCS #8 wrapper, no public key). */
async function importP256(scalarHex: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('pkcs8', fromHex(P256_PKCS8_PREFIX + scalarHex), { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
}

export const KAT = {
  pbkdf2a: '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
  pbkdf2b: '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d',
  argon2id: '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
  hkdf: '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
  gcm: '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad' + 'b094dac5d93471bdec1a502270e3cc6c',
  ecdh: 'd6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de',
} as const;

export async function runKats(): Promise<KatRow[]> {
  const row = (id: keyof typeof KAT, name: string, source: string, got: string): KatRow => ({ id, name, source, expected: KAT[id], got, ok: got === KAT[id] });
  const gcmKey = fromHex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
  const gcmPlain = fromHex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255');
  const gr = '04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab';
  return [
    row('pbkdf2a', 'PBKDF2-HMAC-SHA256, "passwd" / "salt", 1 iteration, 64 bytes', 'RFC 7914 §11', toHex(await pbkdf2(utf8('passwd'), utf8('salt'), 1, 64))),
    row('pbkdf2b', 'PBKDF2-HMAC-SHA256, "Password" / "NaCl", 80,000 iterations, 64 bytes', 'RFC 7914 §11', toHex(await pbkdf2(utf8('Password'), utf8('NaCl'), 80_000, 64))),
    row('argon2id', 'Argon2id, t = 3, m = 32 KiB, p = 4, with secret and associated data', 'RFC 9106 §5.3', toHex(await argon2id(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), { t: 3, m: 32, p: 4, secret: new Uint8Array(8).fill(3), ad: new Uint8Array(12).fill(4) }))),
    row('hkdf', 'HKDF-SHA256, 22-byte key, 13-byte salt, 10-byte info, 42 bytes', 'RFC 5869 A.1', toHex(await hkdf(fromHex('0b'.repeat(22)), fromHex('000102030405060708090a0b0c'), fromHex('f0f1f2f3f4f5f6f7f8f9'), 42))),
    row('gcm', 'AES-256-GCM, 64-byte (four-block) plaintext, ciphertext ‖ tag', 'GCM specification, test case 15', toHex(await gcmEncrypt(gcmKey, fromHex('cafebabefacedbaddecaf888'), gcmPlain, new Uint8Array(0)))),
    row('ecdh', 'ECDH P-256 shared secret (x coordinate)', 'RFC 5903 §8.1', toHex(await ecdh(await importP256('c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433'), fromHex(gr)))),
  ];
}
