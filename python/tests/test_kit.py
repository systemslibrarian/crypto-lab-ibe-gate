"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

ATTACKERS = json.loads((ROOT / "fixtures" / "attackers.json").read_text(encoding="utf-8"))["cases"]


class IbeGateTests(FrameChecks, unittest.TestCase):
    EXERCISE = "who-can-decrypt"
    SOLUTION = STARTER = "who_can_decrypt.py"
    # This program thinks that the KGC can read everything in CLE, as it can in IBE.
    CONTROL = ("return identity_key and (user_secret or false_entry)", "return identity_key")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_attackers_worked_out_by_hand_are_reproduced(self):
        cases, right = [one["case"] for one in ATTACKERS], [one["answer"] for one in ATTACKERS]
        for one in ATTACKERS:
            with self.subTest(one["why"]):
                self.assertEqual(oracle.run_case(one["case"]).answer, one["answer"])
                self.assertEqual(oracle.read_case(one["case"])[0], one["answer"])
        game = oracle.create_game(self.EXERCISE, cases)
        self.assertEqual(self.program()(run_game.open_oracle(game)[0]), right)

    def test_every_game_makes_sense_and_all_careless_rules_fail(self):
        for _ in range(60):
            cases = oracle.draw_cases()
            self.assertEqual(Counter(case["route"] for case in cases), {"PKI": 3, "IBE": 2, "CLE": 3})
            right, *careless = zip(*map(oracle.read_case, cases))
            self.assertNotIn(right, careless)
            self.assertIn(sum(right), oracle.SUCCEED)
            for case in cases:
                self.assertEqual(case["attacker_has"], [key for key in oracle.KEYS if key in case["attacker_has"]])

    def test_the_paper_answer_and_the_real_attack_agree(self):
        for _ in range(6):
            world = oracle.new_world()
            for case in oracle.draw_cases():
                self.assertEqual(oracle.run_case(case, world).answer, oracle.read_case(case)[0], case)

    def test_jacobi_and_the_identity_keys(self):
        # Squares modulo 7 are 1, 2 and 4. Modulo 15 = 3 * 5 the symbol is the product of the two.
        self.assertEqual([oracle.jacobi(a, 7) for a in range(7)], [0, 1, 1, -1, 1, -1, -1])
        self.assertEqual([oracle.jacobi(a, 15) for a in (1, 2, 4, 7, 8, 11, 13, 14)], [1, 1, 1, -1, 1, -1, -1, -1])
        kgc = oracle.new_kgc()
        for identity in ("alice", "bob", "carol"):
            key, number = oracle.extract(identity, kgc), oracle._number_of(identity, kgc["n"])
            self.assertIn(key * key % kgc["n"], (number, kgc["n"] - number))
            sealed = oracle.ibe_encrypt(identity, kgc["n"], b"a text of any length")
            self.assertEqual(oracle.ibe_decrypt(key, identity, kgc["n"], sealed), b"a text of any length")
            self.assertNotEqual(oracle.ibe_decrypt(key + 1, identity, kgc["n"], sealed), b"a text of any length")

    def test_a_certificate_belongs_to_one_identity_one_key_and_one_ca(self):
        ca, false_ca, user, other = (oracle.new_pair() for _ in range(4))
        certificate = oracle.new_certificate("alice", user["public"], ca["private"])
        self.assertTrue(oracle.certificate_is_valid(certificate, "alice", ca["public"]))
        self.assertFalse(oracle.certificate_is_valid(certificate, "bob", ca["public"]))
        self.assertFalse(oracle.certificate_is_valid(certificate, "alice", false_ca["public"]))
        self.assertFalse(oracle.certificate_is_valid({**certificate, "public": other["public"]}, "alice", ca["public"]))


if __name__ == "__main__":
    unittest.main()
