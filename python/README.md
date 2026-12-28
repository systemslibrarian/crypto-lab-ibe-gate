# IBE Gate Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-ibe-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/who_can_decrypt.py` and read it. It prints what each attacker has.
2. Run it. It says that nobody can decrypt, so it wins no games yet.

   ```sh
   python3 run_game.py starters/who_can_decrypt.py
   ```

3. Finish the rule for each route, so that your program names exactly the attackers that succeed.

On Windows, type `py` instead of `python3`.

## The exercise

One organisation runs three kinds of public-key encryption side by side: PKI, IBE and certificateless
encryption (CLE). Every game shows eight attackers. Each one has stolen some keys and wants to read one
message. Which attackers succeed?

`scenario.info()` returns a dictionary with one entry, `cases`, a list of eight attackers. Each attacker
is a dictionary:

| Name | Value |
| --- | --- |
| `route` | `"PKI"`, `"IBE"` or `"CLE"`: how the message is encrypted |
| `to` | `"alice"` or `"bob"`: the user who should receive the message |
| `sent` | `"recorded"`: the message was sent before the attack, and the attacker kept a copy. `"future"`: it is sent later. |
| `directory` | `"safe"`, or `"attacker"` if the attacker can change the directory in which senders look up public keys and certificates |
| `attacker_has` | the list of stolen keys |

The keys that can be stolen:

| Name | Meaning |
| --- | --- |
| `CA key` | the key with which the CA signs certificates |
| `KGC master secret` | the secret from which the key generation centre (KGC) makes the identity key of every user |
| `identity key of alice` | the key that the KGC made for alice. In IBE it is her private key. In CLE it is called the partial private key. |
| `user secret of alice` | the private key that alice made herself. PKI and CLE use it, IBE does not. |

The same two keys exist for bob.

The three routes:

- `PKI`: the sender takes a public key and its certificate from the directory. The sender checks the
  signature of the CA, and refuses a certificate that is not valid.
- `IBE`: the sender needs only the name of the user and the public number of the KGC. There is no directory.
- `CLE`: the message is encrypted twice. The inner layer is IBE for the name. The outer layer uses the
  user's own public key from the directory. There is no certificate, so the sender uses the key that it finds.

When the attacker can change the directory, it puts in a public key of its own, unless it already has the user
secret of the right user.

`predict(scenario)` must return a list of eight answers, in the same order as `cases`: `True` if the
attacker can decrypt the message, `False` if not.

You win a game when all eight answers are right. Every game has three attackers for PKI, two for IBE and
three for CLE. Three or four of the eight succeed. Guessing wins about 1 game in 126. You may call
`scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario. The
keys stay in the other process, and the attackers try only after your answer is in. Your program may use 4
seconds for each game. An error, a broken rule or more time than that ends the whole run, and the stopped
game is not a win and not a loss.

## Differences from the page

Python has no pairings, no RSA-OAEP and no ECDSA of its own, so this kit uses other real schemes:

- The page uses the IBE of Boneh and Franklin with pairings. This kit uses the IBE of Cocks from 2001, which
  works with square roots modulo `n = p * q`. The master secret is `p` and `q`.
- The page uses RSA-OAEP for the user's own key. This kit uses ElGamal.
- The page signs certificates with ECDSA. This kit uses Schnorr signatures.

The numbers are small, so that a game is fast. They would not be safe in real use. The certificate, the two
layers of CLE and the attacks are the same, and so are the right answers.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the three routes and the attackers.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need to
  read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real systems
should use a maintained and reviewed library.
