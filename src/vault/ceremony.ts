/**
 * The lost-device ceremony, old device present: a verified key transfer through the server.
 *
 *  1. old device  → server → new device : C = SHA-256(E_pub)          (commit to an ephemeral key)
 *  2. new device  → server → old device : N_pub                        (the new device's key)
 *  3. old device  → server → new device : E_pub                        (open the commitment)
 *  4. both screens show SAS = SHA-256("vault-recovery sas v1" ‖ E_pub ‖ N_pub)[0..4] mod 10^6
 *  5. only after the reader confirms the codes match does the old device send
 *     AES-256-GCM(HKDF(ECDH(E, N_pub), salt = E_pub ‖ N_pub, info = "vault-recovery transfer v1"), vault key).
 *
 * Public keys are uncompressed P-256 points (65 bytes). A relay that swaps keys must commit to its
 * own key before it sees the honest one, which is what keeps it from searching for a pair of keys
 * whose six-digit codes collide (Vaudenay, CRYPTO 2005).
 */
import { open, seal } from './aead';
import { buf, concat, equal, sha256, toHex, utf8, type Bytes, type RandomBytes, webRandom } from './bytes';
import { hkdf } from './kdf';

export interface Party {
  readonly pair: CryptoKeyPair;
  readonly pub: Bytes;
}

export async function newParty(): Promise<Party> {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])) as CryptoKeyPair;
  return { pair, pub: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)) };
}

export async function ecdh(priv: CryptoKey, peerPub: Uint8Array): Promise<Bytes> {
  const peer = await crypto.subtle.importKey('raw', buf(peerPub), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, priv, 256));
}

export const SAS_LABEL = 'vault-recovery sas v1';
export async function sas(ePub: Uint8Array, nPub: Uint8Array): Promise<string> {
  const d = await sha256(concat(utf8(SAS_LABEL), ePub, nPub));
  return String(new DataView(d.buffer).getUint32(0) % 1_000_000).padStart(6, '0');
}

export const commit = (ePub: Uint8Array): Promise<Bytes> => sha256(ePub);

async function transferKey(shared: Uint8Array, ePub: Uint8Array, nPub: Uint8Array): Promise<Bytes> {
  return hkdf(shared, concat(ePub, nPub), utf8('vault-recovery transfer v1'));
}

export type RelayMode = 'honest' | 'swap';

export interface CeremonyRun {
  readonly mode: RelayMode;
  readonly commitmentSeen: string;
  readonly commitmentOk: boolean;
  readonly nPubTrue: string;
  readonly nPubSeenByOld: string;
  readonly ePubTrue: string;
  readonly ePubSeenByNew: string;
  readonly codeOld: string;
  readonly codeNew: string;
  readonly codesMatch: boolean;
  /** Set once the reader decides: the old device sends the wrap only on "the codes match". */
  readonly sent?: { readonly wrap: string; readonly newDeviceGot: boolean; readonly serverGot: boolean };
}

export interface Ceremony {
  readonly run: CeremonyRun;
  confirm(vaultKey: Uint8Array): Promise<CeremonyRun>;
}

/**
 * Run steps 1 to 4 through a relay that is honest or swaps keys. `confirm` is step 5: the old
 * device wraps the vault key to the key it was given; the result records who can open the wrap.
 */
export async function startCeremony(mode: RelayMode, random: RandomBytes = webRandom): Promise<Ceremony> {
  const oldEph = await newParty();
  const fresh = await newParty();
  // A swapping relay keeps two key pairs of its own, one for each side, and commits to the
  // ephemeral one before it has seen anything from the new device.
  const relayToOld = mode === 'swap' ? await newParty() : null;
  const relayToNew = mode === 'swap' ? await newParty() : null;
  const commitmentToNew = await commit(relayToNew ? relayToNew.pub : oldEph.pub);
  const nPubSeenByOld = relayToOld ? relayToOld.pub : fresh.pub;
  const ePubSeenByNew = relayToNew ? relayToNew.pub : oldEph.pub;
  const commitmentOk = equal(await commit(ePubSeenByNew), commitmentToNew);
  const codeOld = await sas(oldEph.pub, nPubSeenByOld);
  const codeNew = await sas(ePubSeenByNew, fresh.pub);
  const run: CeremonyRun = {
    mode, commitmentSeen: toHex(commitmentToNew), commitmentOk,
    nPubTrue: toHex(fresh.pub), nPubSeenByOld: toHex(nPubSeenByOld), ePubTrue: toHex(oldEph.pub), ePubSeenByNew: toHex(ePubSeenByNew),
    codeOld, codeNew, codesMatch: commitmentOk && codeOld === codeNew,
  };
  return {
    run,
    async confirm(vaultKey) {
      const k = await transferKey(await ecdh(oldEph.pair.privateKey, nPubSeenByOld), oldEph.pub, nPubSeenByOld);
      const wrap = await seal(k, vaultKey, 'transfer', random);
      // A swapping relay opens the wrap with its own key and re-wraps the vault key to the new
      // device under the ephemeral key it showed it, so both ends see a transfer that works.
      let serverGot = false;
      let delivered = wrap;
      if (relayToOld && relayToNew) {
        const kRelay = await transferKey(await ecdh(relayToOld.pair.privateKey, oldEph.pub), oldEph.pub, relayToOld.pub);
        const taken = await open(kRelay, wrap, 'transfer');
        serverGot = !!taken && equal(taken, vaultKey);
        if (taken) delivered = await seal(await transferKey(await ecdh(relayToNew.pair.privateKey, fresh.pub), relayToNew.pub, fresh.pub), taken, 'transfer', random);
      }
      // The new device opens what it was delivered with its own key and the ephemeral key it was shown.
      const kNew = await transferKey(await ecdh(fresh.pair.privateKey, ePubSeenByNew), ePubSeenByNew, fresh.pub);
      const newDeviceGot = equal((await open(kNew, delivered, 'transfer')) ?? new Uint8Array(0), vaultKey);
      return { ...run, sent: { wrap: toHex(wrap), newDeviceGot, serverGot } };
    },
  };
}
