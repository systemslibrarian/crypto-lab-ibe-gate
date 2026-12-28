/**
 * Challenge game: say which attackers can decrypt their message.
 *
 * Every game has eight attackers. Each has stolen some keys and wants to read one message, which was
 * encrypted with a certificate (PKI), with the name of the user (IBE), or with both layers of
 * certificateless encryption (CLE). The student predicts who succeeds. Then the lab encrypts every
 * message with its own code and lets each attacker try with exactly the keys that it has.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import {
  CLE_CONTEXT,
  decryptCLE,
  decryptPKI,
  encryptCLE,
  encryptPKI,
  generateCertificateAuthority,
  generateUserKeyPair,
  issueCertificate,
  issuePartialPrivateKey,
  setupCLE,
  verifyCertificate,
  type CLESystem,
} from '../certificateless.ts';
import { decrypt, encrypt, extract, type G1Point } from '../ibe.ts';
import { BLS12_381 } from '../pairing.ts';
import { createScenarioGame, drawAnswers, pick, randomBelow, shuffled, yesOrNo, type Outcome } from './scenario-game.ts';

export type Route = 'PKI' | 'IBE' | 'CLE';
export const USERS = ['alice', 'bob'] as const;
export type User = (typeof USERS)[number];
export const KEYS = [
  'CA key', 'KGC master secret',
  'identity key of alice', 'user secret of alice',
  'identity key of bob', 'user secret of bob',
] as const;
export type StolenKey = (typeof KEYS)[number];

export const ROUTES: readonly Route[] = ['PKI', 'PKI', 'PKI', 'IBE', 'IBE', 'CLE', 'CLE', 'CLE'];
export const CASES = ROUTES.length;
/** This many attackers succeed in a game: three or four. */
export const FEWEST = 3;
export const MOST = 4;

export interface Case {
  readonly route: Route;
  readonly to: User;
  /** Sent before the attack, or after it. */
  readonly sent: 'recorded' | 'future';
  /** Can the attacker change the directory in which senders look up public keys? */
  readonly directory: 'safe' | 'attacker';
  readonly attacker_has: readonly StolenKey[];
}

export const rules = yesOrNo({
  exercise: 'who-can-decrypt',
  noun: 'attacker',
  shape: 'True if the attacker can decrypt the message, False if not.',
  yes: 'that the attacker can decrypt the message',
  no: 'that the attacker cannot decrypt it',
});

/* ---------- On paper ---------- */

export interface Reading {
  readonly right: boolean;
  readonly careless: {
    readonly cleIsLikeIbe: boolean;
    readonly cleNeedsOnlyTheUserSide: boolean;
    readonly ibeNeedsTheUserSecret: boolean;
    readonly caOpensOldMessages: boolean;
    readonly nobodyChecksCertificates: boolean;
    readonly caIsHarmless: boolean;
    readonly falseEntryOpensOldMessages: boolean;
    readonly keysOfOthersHelp: boolean;
  };
}

/** Think a case through on paper: the right answer, and eight careless ones. */
export function readCase({ route, to, sent, directory, attacker_has }: Case): Reading {
  const has = (key: StolenKey) => attacker_has.includes(key);
  const ca = has('CA key');
  const tricked = directory === 'attacker';
  const falseEntry = tricked && sent === 'future';
  const userSecret = has(`user secret of ${to}`);
  // The KGC makes the identity key from the master secret, so the master secret gives it too.
  const identityKey = has('KGC master secret') || has(`identity key of ${to}`);
  const rule = (secret: boolean, identity: boolean): boolean => {
    if (route === 'PKI') return secret || (falseEntry && ca);
    if (route === 'IBE') return identity;
    return identity && (secret || falseEntry);
  };
  const right = rule(userSecret, identityKey);
  const only = (where: Route, wrong: boolean): boolean => (route === where ? wrong : right);
  return {
    right,
    careless: {
      cleIsLikeIbe: only('CLE', identityKey),
      cleNeedsOnlyTheUserSide: only('CLE', userSecret || falseEntry),
      ibeNeedsTheUserSecret: only('IBE', identityKey && userSecret),
      caOpensOldMessages: only('PKI', userSecret || ca),
      nobodyChecksCertificates: only('PKI', userSecret || falseEntry),
      caIsHarmless: only('PKI', userSecret),
      falseEntryOpensOldMessages: route === 'PKI' ? userSecret || (ca && tricked) : only('CLE', identityKey && (userSecret || tricked)),
      keysOfOthersHelp: rule(
        USERS.some((user) => has(`user secret of ${user}`)),
        has('KGC master secret') || USERS.some((user) => has(`identity key of ${user}`)),
      ),
    },
  };
}

/* ---------- Drawing ---------- */

function randomCase(route: Route): Case {
  return {
    route,
    to: pick(USERS),
    sent: randomBelow(3) === 0 ? 'recorded' : 'future',
    directory: randomBelow(3) === 0 ? 'safe' : 'attacker',
    attacker_has: KEYS.filter((key) => randomBelow(4) < (key.startsWith('user') ? 1 : 2)),
  };
}

function caseWith(route: Route, answer: boolean): Case {
  let one = randomCase(route);
  while (readCase(one).right !== answer) one = randomCase(route);
  return one;
}

/** Draw the answers first, then attackers that have them and in which every careless rule is wrong. */
export function drawCases(): Case[] {
  let answers = drawAnswers(CASES, FEWEST);
  while (answers.filter(Boolean).length > MOST) answers = drawAnswers(CASES, FEWEST);
  for (;;) {
    const cases = shuffled(ROUTES).map((route, place) => caseWith(route, answers[place]!));
    for (let changes = 0; changes < 40; changes += 1) {
      const reading = cases.map(readCase);
      const names = Object.keys(reading[0]!.careless) as (keyof Reading['careless'])[];
      if (names.every((name) => reading.some((one) => one.careless[name] !== one.right))) return cases;
      const place = randomBelow(CASES); // change one attacker and look again
      cases[place] = caseWith(cases[place]!.route, answers[place]!);
    }
  }
}

/* ---------- Running it ---------- */

const TEXT = 'capstone draft';

interface RsaPairs {
  readonly alice: CryptoKeyPair;
  readonly bob: CryptoKeyPair;
  readonly attacker: CryptoKeyPair;
}

let rsa: Promise<RsaPairs> | undefined;

/** Three RSA-2048 key pairs, made once for the whole visit, because making them is slow on a phone. */
function rsaPairs(): Promise<RsaPairs> {
  rsa ??= Promise.all([generateUserKeyPair(), generateUserKeyPair(), generateUserKeyPair()])
    .then(([alice, bob, attacker]) => ({ alice, bob, attacker }));
  return rsa;
}

/** One CA and one KGC, new in every game, and a second CA that belongs to the attacker. */
export interface World {
  readonly rsa: RsaPairs;
  readonly kgc: CLESystem;
  readonly ca: CryptoKeyPair;
  readonly falseCa: CryptoKeyPair;
}

export async function newWorld(): Promise<World> {
  const [pairs, ca, falseCa] = await Promise.all([rsaPairs(), generateCertificateAuthority(), generateCertificateAuthority()]);
  return { rsa: pairs, kgc: setupCLE(), ca, falseCa };
}

const said = (bytes: Uint8Array | null): boolean => bytes !== null && new TextDecoder().decode(bytes).replace(/\0+$/, '') === TEXT;

export async function runCase(one: Case, given?: World): Promise<Outcome<boolean>> {
  const world = given ?? await newWorld();
  const { route, to, sent, directory, attacker_has } = one;
  const has = (key: StolenKey) => attacker_has.includes(key);
  const userSecret = has(`user secret of ${to}`);
  // With the real user secret, the attacker leaves the directory as it is.
  const replaced = sent === 'future' && directory === 'attacker' && !userSecret;
  const { publicKey } = replaced ? world.rsa.attacker : world.rsa[to];
  const { privateKey } = userSecret ? world.rsa[to] : world.rsa.attacker;
  const report = (answer: boolean, why: string): Outcome<boolean> => ({ answer, why, evidence: { route, directory_entry_replaced: replaced && route !== 'IBE' } });

  if (route === 'PKI') {
    const signer = replaced && !has('CA key') ? world.falseCa : world.ca;
    const certificate = await issueCertificate(to, CLE_CONTEXT, publicKey, signer.privateKey);
    if (!await verifyCertificate(certificate, to, CLE_CONTEXT, world.ca.publicKey)) {
      return report(false, 'The attacker put its own key into the directory, but it could not sign the certificate with the CA key, so the sender refused it.');
    }
    const { ciphertext } = await encryptPKI(new TextEncoder().encode(TEXT), to, CLE_CONTEXT, certificate, world.ca.publicKey);
    if (!said(await decryptPKI(ciphertext, privateKey))) {
      return report(false, `The message was encrypted for the real key of ${to}, and the attacker does not have that user secret.`);
    }
    return report(true, replaced
      ? 'The attacker signed a certificate for its own key with the CA key, and the sender used that key.'
      : `The attacker has the user secret of ${to}, and that is the whole private key in PKI.`);
  }

  // Which identity key can the attacker use? A key of the other user and the generator are only guesses.
  const { params, masterKey } = world.kgc;
  const other = USERS.find((user) => user !== to)!;
  const keyFor = (user: User): G1Point => (route === 'IBE' ? extract(user, masterKey) : issuePartialPrivateKey(user, CLE_CONTEXT, world.kgc));
  const hasIdentityKey = has('KGC master secret') || has(`identity key of ${to}`);
  const identityKey = hasIdentityKey ? keyFor(to) : has(`identity key of ${other}`) ? keyFor(other) : BLS12_381.G1.Point.BASE;
  const source = has('KGC master secret') ? 'made the identity key from the master secret' : 'used the stolen identity key';

  if (route === 'IBE') {
    const block = new Uint8Array(params.messageBytes);
    block.set(new TextEncoder().encode(TEXT));
    return said(await decrypt(await encrypt(block, to, params), identityKey, params))
      ? report(true, `The attacker ${source}, and that is the whole private key in IBE.`)
      : report(false, `The attacker had no identity key for ${to}, so decryption gave noise.`);
  }

  const envelope = await encryptCLE(TEXT, to, CLE_CONTEXT, params, publicKey);
  const { accepted, message } = await decryptCLE(envelope, to, CLE_CONTEXT, params, identityKey, privateKey);
  if (accepted && message === TEXT) {
    return report(true, `The attacker opened both layers: ${replaced ? 'the sender used the attacker’s replaced key' : `it has the user secret of ${to}`}, and it ${source}.`);
  }
  return report(false, replaced || userSecret
    ? `The attacker opened the outer layer, but it had no identity key for ${to}, so the inner layer stayed closed.`
    : `The outer layer was encrypted for the real key of ${to}, and the attacker does not have that user secret.`);
}

/** One fresh game for the browser Challenge. */
export function createWhoCanDecryptGame(cases: readonly Case[] = drawCases()): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: { cases: cases.map((one) => ({ ...one, attacker_has: [...one.attacker_has] })) },
    names: cases.map((_, place) => `attacker ${place + 1}`),
    run: async () => {
      const world = await newWorld();
      const outcomes: Outcome<boolean>[] = [];
      for (const one of cases) outcomes.push(await runCase(one, world));
      return outcomes;
    },
  });
}
