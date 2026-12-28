def predict(scenario) -> list[bool]:
    return [can_decrypt(case) for case in scenario.info()["cases"]]


def can_decrypt(case):
    has, to = case["attacker_has"], case["to"]
    user_secret = f"user secret of {to}" in has
    # The KGC makes the identity key from the master secret, so the master secret gives it too.
    identity_key = "KGC master secret" in has or f"identity key of {to}" in has
    # A false entry in the directory only helps with a message that is sent afterwards.
    false_entry = case["sent"] == "future" and case["directory"] == "attacker"

    if case["route"] == "PKI":
        # The sender checks the certificate, so the attacker must be able to sign one.
        return user_secret or (false_entry and "CA key" in has)
    if case["route"] == "IBE":
        return identity_key  # it is the whole private key
    # CLE has two layers. The attacker must open the inner and the outer one.
    return identity_key and (user_secret or false_entry)
