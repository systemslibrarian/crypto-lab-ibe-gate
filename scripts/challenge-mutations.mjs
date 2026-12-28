/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/who-can-decrypt.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every attacker that was worked out by hand, with real keys and ciphertexts";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won only when every prediction is right", file: frame,
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "the sender takes a false certificate", owner: byHand,
    before: "const signer = replaced && !has('CA key') ? world.falseCa : world.ca;",
    after: "const signer = world.ca;" },
  { name: "a false key opens a recorded message", owner: byHand,
    before: "const replaced = sent === 'future' && directory === 'attacker' && !userSecret;",
    after: "const replaced = directory === 'attacker' && !userSecret;" },
  { name: "the master secret gives no identity key", owner: byHand,
    before: "const hasIdentityKey = has('KGC master secret') || has(`identity key of ${to}`);",
    after: "const hasIdentityKey = has(`identity key of ${to}`);" },
];
