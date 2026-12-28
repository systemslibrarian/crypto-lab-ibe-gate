import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/attackers.json';
import { CASES, createWhoCanDecryptGame, drawCases, FEWEST, MOST, newWorld, readCase, runCase, type Case } from './who-can-decrypt.ts';

/** Attackers with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.cases as unknown as { why: string; case: Case; answer: boolean }[];

/** A student's program, written again here from the rules of the game: what opens each layer? */
const judge = (cases: readonly Case[], cleIsLikeIbe = false): boolean[] =>
  cases.map(({ route, to, sent, directory, attacker_has }) => {
    const has = (key: Case['attacker_has'][number]) => attacker_has.includes(key);
    const senderIsTricked = directory === 'attacker' && sent === 'future';
    const byName = has('KGC master secret') || has(`identity key of ${to}`);
    if (route === 'IBE') return byName;
    if (route === 'PKI') return has(`user secret of ${to}`) || (senderIsTricked && has('CA key'));
    return byName && (cleIsLikeIbe || senderIsTricked || has(`user secret of ${to}`));
  });

describe('Who can decrypt Challenge', () => {
  it('reproduces every attacker that was worked out by hand, with real keys and ciphertexts', async () => {
    expect(byHand).toHaveLength(11);
    const world = await newWorld();
    for (const { why, case: one, answer } of byHand) {
      expect((await runCase(one, world)).answer, why).toBe(answer);
      expect(readCase(one).right, why).toBe(answer);
    }
    expect(judge(byHand.map((one) => one.case))).toEqual(byHand.map((one) => one.answer));
  }, 60_000);

  it('gives the program the eight attackers and nothing about the outcome', async () => {
    const cases = drawCases();
    expect(await createWhoCanDecryptGame(cases).oracles.info!(null)).toEqual({ cases });
  });

  it('is won in fresh games by looking at each layer, and never when CLE is treated like IBE', async () => {
    for (let trial = 0; trial < 6; trial += 1) {
      const cases = drawCases();
      const game = createWhoCanDecryptGame(cases);
      expect(await game.finish(game.parseResult(judge(cases)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createWhoCanDecryptGame(cases);
      const lost = await careless.finish(careless.parseResult(judge(cases, true)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that the attacker can decrypt the message\. /);
    }
  }, 60_000);

  it('draws three or four successful attackers, and all eight careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 1500; draw += 1) {
      const cases = drawCases();
      const reading = cases.map(readCase);
      const right = reading.map((one) => one.right);
      expect(judge(cases)).toEqual(right);
      expect(cases.map((one) => one.route).sort().join()).toBe('CLE,CLE,CLE,IBE,IBE,PKI,PKI,PKI');
      const yes = right.filter(Boolean).length;
      expect(yes >= FEWEST && yes <= MOST).toBe(true);
      const names = Object.keys(reading[0]!.careless) as (keyof (typeof reading)[0]['careless'])[];
      expect(names).toHaveLength(8);
      for (const name of names) expect(reading.map((one) => one.careless[name]), name).not.toEqual(right);
      expect(right).toHaveLength(CASES);
      lists.add(right.join());
    }
    expect(lists.size).toBe(126);
  }, 60_000);

  it('says which layer opened, or what the attacker did not have', async () => {
    const world = await newWorld();
    const why = async (one: Case) => (await runCase(one, world)).why;
    const base = { to: 'bob', sent: 'future', directory: 'attacker' } as const;
    expect(await why({ ...base, route: 'PKI', attacker_has: ['CA key'] })).toBe(
      'The attacker signed a certificate for its own key with the CA key, and the sender used that key.',
    );
    expect(await why({ ...base, route: 'PKI', attacker_has: [] })).toBe(
      'The attacker put its own key into the directory, but it could not sign the certificate with the CA key, so the sender refused it.',
    );
    expect(await why({ ...base, route: 'IBE', attacker_has: ['KGC master secret'] })).toBe(
      'The attacker made the identity key from the master secret, and that is the whole private key in IBE.',
    );
    expect(await why({ ...base, route: 'CLE', attacker_has: ['identity key of alice'] })).toBe(
      'The attacker opened the outer layer, but it had no identity key for bob, so the inner layer stayed closed.',
    );
    expect(await why({ ...base, sent: 'recorded', route: 'CLE', attacker_has: ['KGC master secret'] })).toBe(
      'The outer layer was encrypted for the real key of bob, and the attacker does not have that user secret.',
    );
  }, 60_000);
});
