"""The IBE Gate game: eight attackers, and for each one the question whether it can read a message.

One organisation runs three kinds of public-key encryption side by side: PKI with certificates,
identity-based encryption (IBE), and certificateless encryption (CLE). Each attacker has stolen some
keys. Your job is to predict which attackers can decrypt their message.

This file is a separate Python version of the game on the page. The certificate, the two layers of CLE
and the attacks are the same. The building blocks are different, because Python has no pairings, no
RSA-OAEP and no ECDSA. IBE is the scheme of Cocks from 2001, which works with squares modulo n = p * q.
Public-key encryption is ElGamal, and the CA signs with Schnorr signatures. The numbers are small, so
that a game is fast.
"""

import hmac
import secrets
from hashlib import sha256, shake_256
from math import gcd

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("who-can-decrypt",)
CASES = 8
SUCCEED = (3, 4)  # this many attackers succeed, and the others fail
ROUTES = ["PKI", "PKI", "PKI", "IBE", "IBE", "CLE", "CLE", "CLE"]
USERS = ["alice", "bob"]
KEYS = ["CA key", "KGC master secret"] + [f"{kind} of {user}" for user in USERS for kind in ("identity key", "user secret")]
TEXT = b"capstone draft"

RULES = yes_or_no("attacker", "True if the attacker can decrypt the message, False if not.",
                  "that the attacker can decrypt the message", "that the attacker cannot decrypt it")


def _stream(key, data):
    return bytes(a ^ b for a, b in zip(data, shake_256(key).digest(len(data))))


# ---------- Public-key encryption and signatures, in one group of squares modulo a prime ----------

# The 1024-bit prime of RFC 2409, section 6.2. Real systems no longer use this size.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
Q, G = (P - 1) // 2, 4


def new_pair():
    private = secrets.randbelow(Q - 1) + 1
    return {"private": private, "public": pow(G, private, P)}


def _hash(*parts):
    return sha256(b"".join(len(part).to_bytes(4, "big") + part for part in (str(part).encode() for part in parts))).digest()


def pke_encrypt(public, data):
    once = secrets.randbelow(Q - 1) + 1
    key = _hash("pke", pow(G, once, P), pow(public, once, P))
    body = _stream(key, data)
    return pow(G, once, P), body, hmac.digest(key, body, "sha256")


def pke_decrypt(private, ciphertext):
    """The data, or None when this private key does not fit."""
    first, body, tag = ciphertext
    key = _hash("pke", first, pow(first, private, P))
    return _stream(key, body) if hmac.compare_digest(tag, hmac.digest(key, body, "sha256")) else None


def new_certificate(identity, public, ca_private):
    once = secrets.randbelow(Q - 1) + 1
    first = pow(G, once, P)
    challenge = int.from_bytes(_hash("certificate", first, identity, public), "big")
    return {"identity": identity, "public": public, "signature": (first, (once + challenge * ca_private) % Q)}


def certificate_is_valid(certificate, identity, ca_public):
    first, answer = certificate["signature"]
    challenge = int.from_bytes(_hash("certificate", first, identity, certificate["public"]), "big")
    return certificate["identity"] == identity and pow(G, answer, P) == first * pow(ca_public, challenge, P) % P


# ---------- Identity-based encryption (Cocks, 2001) ----------

def _is_prime(number):
    if any(number % small == 0 for small in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)):
        return False
    odd, twos = number - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for _ in range(20):
        value = pow(secrets.randbelow(number - 3) + 2, odd, number)
        if value in (1, number - 1):
            continue
        for _ in range(twos - 1):
            value = value * value % number
            if value == number - 1:
                break
        else:
            return False
    return True


def _new_prime():
    while True:
        number = secrets.randbits(160) | 3 | 1 << 159 | 1 << 158  # the rest modulo 4 is 3
        if _is_prime(number):
            return number


def jacobi(a, n):
    """1 or -1, or 0 if a and n have a common factor."""
    a, sign = a % n, 1
    while a:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                sign = -sign
        a, n = n, a
        if a % 4 == n % 4 == 3:
            sign = -sign
        a %= n
    return sign if n == 1 else 0


def new_kgc():
    """The key generation centre: the public number n, and the master secret p and q."""
    p, q = _new_prime(), _new_prime()
    return {"n": p * q, "master": (p, q)}


def _number_of(identity, n):
    count = 0
    while True:
        number = int.from_bytes(shake_256(f"{identity} {count}".encode()).digest(64), "big") % n
        if jacobi(number, n) == 1:
            return number
        count += 1


def extract(identity, kgc):
    """The key for one identity: a square root of its number, or of minus its number."""
    (p, q), n = kgc["master"], kgc["n"]
    return pow(_number_of(identity, n), (n + 5 - p - q) // 8, n)


def ibe_encrypt(identity, n, data):
    """A fresh key of 64 bits is sent bit by bit. It only needs the public number n and the identity."""
    key, number, pairs = secrets.token_bytes(8), _number_of(identity, n), []
    for bit in (int.from_bytes(key, "big") >> place & 1 for place in range(64)):
        pair = []
        for square in (number, -number):
            while True:
                once = secrets.randbelow(n)
                if jacobi(once, n) == (1 if bit else -1) and gcd(once, n) == 1:
                    break
            pair.append((once + square * pow(once, -1, n)) % n)
        pairs.append(pair)
    return pairs, _stream(key, data)


def ibe_decrypt(identity_key, identity, n, ciphertext):
    """There is no check here: with a wrong key the result is noise, as in BasicIdent."""
    pairs, body = ciphertext
    which = 0 if identity_key * identity_key % n == _number_of(identity, n) else 1
    bits = sum((jacobi(pair[which] + 2 * identity_key, n) == 1) << place for place, pair in enumerate(pairs))
    return _stream(bits.to_bytes(8, "big"), body)


# ---------- Certificateless encryption: IBE inside, public-key encryption outside, and a MAC ----------

def cle_encrypt(identity, n, user_public, data):
    mac_key = secrets.token_bytes(32)
    pairs, body = ibe_encrypt(identity, n, mac_key + data)
    size = (n.bit_length() + 7) // 8
    inner = b"".join(number.to_bytes(size, "big") for pair in pairs for number in pair) + body
    outer = pke_encrypt(user_public, inner)
    return outer, hmac.digest(mac_key, _hash(*outer), "sha256")


def cle_decrypt(identity, n, identity_key, user_private, envelope):
    """The data, or None. It needs both the identity key and the user secret."""
    outer, tag = envelope
    inner = pke_decrypt(user_private, outer)
    if inner is None:
        return None
    size = (n.bit_length() + 7) // 8
    numbers = [int.from_bytes(inner[at:at + size], "big") for at in range(0, 128 * size, size)]
    opened = ibe_decrypt(identity_key, identity, n, (list(zip(numbers[::2], numbers[1::2])), inner[128 * size:]))
    return opened[32:] if hmac.compare_digest(tag, hmac.digest(opened[:32], _hash(*outer), "sha256")) else None


# ---------- Drawing the attackers ----------

def read_case(case):
    """Think a case through on paper: the right answer, and eight careless ones.

    Careless: "the KGC can read everything in CLE too", "in CLE the user's side is enough", "IBE needs
    the user secret too", "a stolen CA key opens old messages", "nobody checks the certificate", "the
    CA cannot do any harm", "a replaced key also opens old messages", "keys of another user help".
    """
    route, to, has = case["route"], case["to"], case["attacker_has"]
    tricked, ca = case["directory"] == "attacker", "CA key" in has
    future = case["sent"] == "future"

    def by_route(own, identity):
        return {"PKI": own or (ca and tricked and future), "IBE": identity, "CLE": identity and (own or (tricked and future))}[route]

    own = f"user secret of {to}" in has
    identity = "KGC master secret" in has or f"identity key of {to}" in has
    right = by_route(own, identity)
    pki, ibe, cle = route == "PKI", route == "IBE", route == "CLE"
    return (right,
            identity if cle else right,
            own or (tricked and future) if cle else right,
            identity and own if ibe else right,
            own or ca if pki else right,
            own or (tricked and future) if pki else right,
            own if pki else right,
            right if ibe else identity and (own or tricked) if cle else own or (ca and tricked),
            by_route(any(key.startswith("user secret") for key in has), "KGC master secret" in has or any(key.startswith("identity key") for key in has)))


def _random_case(route):
    return {"route": route, "to": USERS[secrets.randbelow(2)],
            "sent": "recorded" if secrets.randbelow(3) == 0 else "future",
            "directory": "safe" if secrets.randbelow(3) == 0 else "attacker",
            "attacker_has": [key for key in KEYS if secrets.randbelow(4) < (1 if key.startswith("user") else 2)]}


def _case_with(route, answer):
    case = _random_case(route)
    while read_case(case)[0] != answer:
        case = _random_case(route)
    return case


def draw_cases():
    """Draw the answers first, then attackers that have them and that catch all eight careless rules."""
    answers = draw_answers(CASES, min(SUCCEED))
    while sum(answers) not in SUCCEED:
        answers = draw_answers(CASES, min(SUCCEED))
    while True:
        cases = [_case_with(route, answer) for route, answer in zip(shuffled(ROUTES), answers)]
        for _ in range(40):
            right, *careless = zip(*map(read_case, cases))
            if right not in careless:
                return cases
            place = secrets.randbelow(CASES)  # change one attacker and look again
            cases[place] = _case_with(cases[place]["route"], answers[place])


# ---------- Running it ----------

def new_world():
    """One CA, one KGC, two users, and the attacker with a key pair and a CA of its own."""
    return {"ca": new_pair(), "kgc": new_kgc(), "users": {user: new_pair() for user in USERS}, "attacker": new_pair(), "false_ca": new_pair()}


def run_case(case, world=None):
    """Send the message by its route, and let the attacker try with exactly the keys that it has."""
    world = world or new_world()
    route, to, has = case["route"], case["to"], case["attacker_has"]
    attacker, user, n = world["attacker"], world["users"][to], world["kgc"]["n"]
    own_secret = f"user secret of {to}" in has
    # A message that is sent later goes to the key that the directory shows then. With the real
    # user secret, the attacker leaves the directory as it is.
    replaced = case["sent"] == "future" and case["directory"] == "attacker" and not own_secret
    public = (attacker if replaced else user)["public"]
    private = (user if own_secret else attacker)["private"]

    if route == "PKI":
        ca_private = world["ca" if not replaced or "CA key" in has else "false_ca"]["private"]
        certificate = new_certificate(to, public, ca_private)
        if not certificate_is_valid(certificate, to, world["ca"]["public"]):
            return Outcome(False, "The attacker put its own key into the directory, but it could not sign the certificate with the CA key, so the sender refused it.")
        if pke_decrypt(private, pke_encrypt(certificate["public"], TEXT)) == TEXT:
            return Outcome(True, "The attacker signed a certificate for its own key with the CA key, and the sender used that key." if replaced
                           else f"The attacker has the user secret of {to}, and that is the whole private key in PKI.")
        return Outcome(False, f"The message was encrypted for the real key of {to}, and the attacker does not have that user secret.")

    if "KGC master secret" in has:
        identity_key, source = extract(to, world["kgc"]), "made the identity key from the master secret"
    elif f"identity key of {to}" in has:
        identity_key, source = extract(to, world["kgc"]), "used the stolen identity key"
    else:  # a key of another user, or a guess
        others = [user for user in USERS if f"identity key of {user}" in has]
        identity_key, source = extract(others[0], world["kgc"]) if others else secrets.randbelow(n), None

    if route == "IBE":
        if ibe_decrypt(identity_key, to, n, ibe_encrypt(to, n, TEXT)) == TEXT:
            return Outcome(True, f"The attacker {source}, and that is the whole private key in IBE.")
        return Outcome(False, f"The attacker had no identity key for {to}, so decryption gave noise.")
    if cle_decrypt(to, n, identity_key, private, cle_encrypt(to, n, public, TEXT)) == TEXT:
        outer = "the sender used the attacker's replaced key" if replaced else f"it has the user secret of {to}"
        return Outcome(True, f"The attacker opened both layers: {outer}, and it {source}.")
    if private == user["private"] or replaced:
        return Outcome(False, f"The attacker opened the outer layer, but it had no identity key for {to}, so the inner layer stayed closed.")
    return Outcome(False, f"The outer layer was encrypted for the real key of {to}, and the attacker does not have that user secret.")


def create_game(exercise, cases=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    cases = cases or draw_cases()

    def run():
        world = new_world()
        return [run_case(case, world) for case in cases]

    return Game(RULES, Round({"cases": cases}, [f"attacker {number}" for number in range(1, len(cases) + 1)], run))
