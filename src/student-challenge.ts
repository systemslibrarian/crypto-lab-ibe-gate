import starter from '../python/starters/who_can_decrypt.py?raw';
import solution from '../python/solutions/who_can_decrypt.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createWhoCanDecryptGame } from './challenge/who-can-decrypt';

export function mountIbeGateChallenge(panel: HTMLElement, reveal: () => void): void {
  mountScenarioPanel(panel, {
    lab: 'ibe-gate',
    level: 'Advanced',
    goal: 'Predict which attackers can decrypt a message under PKI, under IBE and under certificateless encryption.',
    intro:
      'The last exhibit showed one stolen key at a time. Here every game has eight attackers with different sets of stolen keys, three ways to encrypt, and messages from before and after the attack. What helps against one of the three ways can be useless against another. You write the rule for each way, and then the lab encrypts every message with its real code and lets each attacker try.',
    rules:
      'Every game has 8 new attackers: three for PKI, two for IBE and three for CLE. Three or four of them succeed. There are 126 possible lists of answers and all are equally likely, so guessing wins about 1 game in 126. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'who-can-decrypt',
      label: 'Who can decrypt?',
      description:
        'One organisation uses PKI, IBE and certificateless encryption (CLE) side by side. Each attacker has stolen some keys and wants to read one message to alice or to bob. Some messages were recorded before the attack, and some are sent later. Your program must decide for each attacker whether it can decrypt the message.',
      inputHint:
        'Return a list of 8 answers, in the order of "cases": True if the attacker can decrypt the message, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "cases", a list of 8 attackers. Each attacker is a dictionary with "route" ("PKI", "IBE" or "CLE"), "to" ("alice" or "bob"), "sent" ("recorded" or "future"), "directory" ("safe" or "attacker") and "attacker_has", the list of stolen keys. The keys are "CA key", "KGC master secret", and for each user an identity key and a user secret, for example "identity key of alice" and "user secret of alice".',
      explanation:
        'The success rate is the percentage of fresh games for which all your predictions were right. The result is about what follows when certain keys are stolen. It says nothing about how hard it is to steal a key or to break the encryption, and it is not a security proof for this teaching version of CLE.',
      card: {
        construction:
          'The KGC makes the identity key of every user from its master secret. In IBE this is the user’s private key. In CLE it is only the partial private key. The user secret is a private key that the user made alone. PKI and CLE use it, and IBE does not. In CLE the message is encrypted twice, first for the identity and then with the user’s own public key.',
        game: 'Senders find public keys in a directory. In PKI each key has a certificate, and the sender refuses a certificate without a valid signature of the CA. In CLE there is no certificate, so the sender uses the key that it finds. IBE needs no directory. If "directory" is "attacker", the attacker can put in a public key of its own. "recorded" means that the message was sent before the attack, with the real keys. "future" means that it is sent later.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that an attacker has stolen the KGC master secret and nothing else, and the directory is safe. Before you run anything, decide which of the three kinds of messages it can read, and whether old messages are safe.',
        notes: [
          'Exhibits 1 to 6 call the key generation centre PKG, and Exhibit 7 calls it KGC. Here it is always the KGC.',
          'The attacker uses its possibilities as well as it can. It leaves the directory as it is if it already has the user secret of the right user.',
          'In every game, three or four of the eight attackers succeed.',
        ],
        links: [
          { href: 'https://doi.org/10.1007/978-3-540-40061-5_29', label: 'Certificateless public key cryptography' },
          { href: 'https://doi.org/10.1007/978-3-540-75651-4_19', label: 'The certificateless construction of this lab' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Three routes, three rules',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program first asks two questions: does the attacker have the user secret, and can it get the identity key? The master secret gives every identity key. In IBE the identity key is enough, also for old messages, and this is called key escrow. In PKI the user secret is needed, or the attacker signs a false certificate with the CA key. A false certificate only helps with messages that are sent afterwards, and only if the attacker can change the directory. In CLE both layers must be opened. So the attacker needs the identity key, and it also needs the user secret or a false entry in the directory. A program that treats CLE like IBE is wrong in every game here.',
      createGame: () => createWhoCanDecryptGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [True, False, False, True, False, True, False, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and mark for each attacker which stolen keys belong to the right user.',
        'Make a table with one row for each route. Write down what opens a recorded message and what opens a future one.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that CLE only needs the identity key. Find an attacker that it gets wrong, and say which layer stays closed.',
        'A company wants to use IBE but does not trust its KGC completely. Say what CLE improves, and what an attacker with both the master secret and the directory can still do.',
      ],
      handIn: 'Hand in your program, your table, the exported results and your answers to the last two steps.',
    },
  }, reveal);
}
