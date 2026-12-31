/**
 * The lost-device ceremony, old device present: a key transfer through the server, checked by a
 * person comparing two six-digit codes.
 *
 *  1. old device  → server → new device : C = SHA-256(E_pub)          (commit to an ephemeral key)
 *  2. new device  → server → old device : N_pub                        (the new device's key)
 *  3. old device  → server → new device : E_pub                        (open the commitment; the
 *                                                                       new device ABORTS if
 *                                                                       SHA-256(E_pub) ≠ C)
 *  4. both screens show SAS = SHA-256("vault-recovery sas v1" ‖ E_pub ‖ N_pub)[0..4] mod 10^6
 *  5. only on the reader's explicit "the codes match" does the old device send
 *     AES-256-GCM(HKDF(ECDH(E, N_pub), salt = E_pub ‖ N_pub, info = "vault-recovery transfer v1"), vault key).
 *     Any decision ends the session: its ephemeral key is dropped and it refuses a second decision.
 *
 * Public keys are uncompressed P-256 points (65 bytes).
 *
 * What this is, and is not. It is a hash-commitment variant of a short-authenticated-string
 * exchange, run against three FIXED relays (honest; one that swaps in its own keys; one that opens a
 * key other than the one it committed to). It is not Vaudenay's SAS protocol (CRYPTO 2005), whose
 * SAS is the XOR of two committed random strings and whose theorem needs an extractable or
 * equivocable commitment; that theorem is not claimed for this construction. The argument the page
 * makes is narrower: a relay must fix its own keys before it sees the honest ones, so it cannot
 * search for a pair whose codes collide, and each fresh session gives it one chance in 10^6. The
 * comparison itself is assumed authentic (you, looking at two screens), and repeated sessions add
 * up their chances, so a failed comparison is an alarm, not a cue to retry.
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

export type RelayMode = 'honest' | 'swap' | 'reopen';

/** The reader's decision after comparing the two screens. Nothing else sends the key. */
export type Decision = 'codes-match' | 'codes-differ';

/** compare: waiting for the reader; aborted: the new device refused the opened key; sent / stopped: decided, retired. */
export type SessionState = 'compare' | 'aborted' | 'sent' | 'stopped';

export const CEREMONY_REFUSAL = {
  commitment: 'COMMITMENT MISMATCH — the key the server opened is not the key it committed to. The new phone aborted; nothing can be sent in this session.',
  noConfirmation: 'NO CONFIRMATION — the old phone sends the key only after you say the codes match. Nothing was sent.',
  retired: 'SESSION RETIRED — this transfer has already ended. Start a new one: it draws a fresh ephemeral key.',
} as const;

export interface CeremonyRun {
  readonly mode: RelayMode;
  readonly commitmentSeen: string;
  readonly commitmentOk: boolean;
  readonly nPubTrue: string;
  readonly nPubSeenByOld: string;
  readonly ePubTrue: string;
  readonly ePubSeenByNew: string;
  readonly codeOld: string;
  /** null when the new device aborted on the commitment: it never shows a code. */
  readonly codeNew: string | null;
  readonly codesMatch: boolean;
  /** Set only when the old device sent the wrap. */
  readonly sent?: { readonly wrap: string; readonly newDeviceGot: boolean; readonly serverGot: boolean };
}

export interface Outcome {
  readonly status: 'sent' | 'stopped' | 'refused';
  readonly reason: string;
  /** The session's state after this call. */
  readonly state: SessionState;
  readonly run: CeremonyRun;
  /**
   * The page's view — it can see both screens; the old phone cannot. 'authenticated': you said
   * "match" and the codes did match. 'override': you said "match" and they did not.
   */
  readonly comparison: 'authenticated' | 'override' | null;
}

export interface Ceremony {
  readonly run: CeremonyRun;
  state(): SessionState;
  decide(decision: Decision, vaultKey: Uint8Array): Promise<Outcome>;
}

/**
 * Run steps 1 to 4 through a relay. `decide` is step 5. The session is single-use: a decision (or
 * an abort at step 3) retires it, and every later call is refused by name.
 */
export async function startCeremony(mode: RelayMode, random: RandomBytes = webRandom): Promise<Ceremony> {
  let oldEph: Party | null = await newParty();
  const ePubTrue = oldEph.pub;
  const fresh = await newParty();
  // A dishonest relay keeps two key pairs of its own, one for each side, and commits to the
  // ephemeral one before it has seen anything from the new device.
  const dishonest = mode !== 'honest';
  const relayToOld = dishonest ? await newParty() : null;
  const relayToNew = dishonest ? await newParty() : null;
  const commitmentToNew = await commit(relayToNew ? relayToNew.pub : ePubTrue);
  // 'reopen': after seeing both honest keys, the relay opens a key it chose only now — the move it
  // would need to search for colliding codes. The commitment it sent first does not match it.
  const opened = mode === 'reopen' ? await newParty() : relayToNew;
  const nPubSeenByOld = relayToOld ? relayToOld.pub : fresh.pub;
  const ePubSeenByNew = opened ? opened.pub : ePubTrue;
  const commitmentOk = equal(await commit(ePubSeenByNew), commitmentToNew);
  const codeOld = await sas(ePubTrue, nPubSeenByOld);
  // The new device checks the commitment before it computes or shows anything.
  const codeNew = commitmentOk ? await sas(ePubSeenByNew, fresh.pub) : null;
  const run: CeremonyRun = {
    mode, commitmentSeen: toHex(commitmentToNew), commitmentOk,
    nPubTrue: toHex(fresh.pub), nPubSeenByOld: toHex(nPubSeenByOld), ePubTrue: toHex(ePubTrue), ePubSeenByNew: toHex(ePubSeenByNew),
    codeOld, codeNew, codesMatch: commitmentOk && codeOld === codeNew,
  };
  let state: SessionState = commitmentOk ? 'compare' : 'aborted';
  if (!commitmentOk) oldEph = null;
  const refuse = (reason: string): Outcome => ({ status: 'refused', reason, state, run, comparison: null });
  return {
    run,
    state: () => state,
    async decide(decision, vaultKey) {
      if (state === 'aborted') return refuse(CEREMONY_REFUSAL.commitment);
      if (state !== 'compare' || !oldEph) return refuse(CEREMONY_REFUSAL.retired);
      if (decision !== 'codes-match' && decision !== 'codes-differ') return refuse(CEREMONY_REFUSAL.noConfirmation);
      // Retire before any await: a second call made while this one runs is refused too.
      const eph: Party = oldEph;
      oldEph = null;
      if (decision === 'codes-differ') {
        state = 'stopped';
        return { status: 'stopped', reason: 'STOPPED — you said the codes differ; the old phone sent nothing.', state, run, comparison: null };
      }
      state = 'sent';
      const k = await transferKey(await ecdh(eph.pair.privateKey, nPubSeenByOld), eph.pub, nPubSeenByOld);
      const wrap = await seal(k, vaultKey, 'transfer', random);
      // A swapping relay opens the wrap with its own key and re-wraps the vault key to the new
      // device under the ephemeral key it showed it, so both ends see a transfer that works.
      let serverGot = false;
      let delivered = wrap;
      if (relayToOld && relayToNew) {
        const kRelay = await transferKey(await ecdh(relayToOld.pair.privateKey, eph.pub), eph.pub, relayToOld.pub);
        const taken = await open(kRelay, wrap, 'transfer');
        serverGot = !!taken && equal(taken, vaultKey);
        if (taken) delivered = await seal(await transferKey(await ecdh(relayToNew.pair.privateKey, fresh.pub), relayToNew.pub, fresh.pub), taken, 'transfer', random);
      }
      // The new device opens what it was delivered with its own key and the ephemeral key it was shown.
      const kNew = await transferKey(await ecdh(fresh.pair.privateKey, ePubSeenByNew), ePubSeenByNew, fresh.pub);
      const newDeviceGot = equal((await open(kNew, delivered, 'transfer')) ?? new Uint8Array(0), vaultKey);
      return {
        status: 'sent', reason: 'sent', state,
        run: { ...run, sent: { wrap: toHex(wrap), newDeviceGot, serverGot } },
        comparison: run.codesMatch ? 'authenticated' : 'override',
      };
    },
  };
}
