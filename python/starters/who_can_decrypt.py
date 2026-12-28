def predict(scenario) -> list[bool]:
    info = scenario.info()
    answers = []

    for number, case in enumerate(info["cases"], 1):
        print(number, case["route"], "to", case["to"], "| message:", case["sent"], "| directory:", case["directory"])
        print("   the attacker has:", case["attacker_has"])

        # TODO: decide whether this attacker can decrypt the message.
        # What does it need when the route is "PKI", when it is "IBE", and when it is "CLE"?
        answers.append(False)

    # One answer for each attacker, in this order: True if it can decrypt the message.
    # For now this says that nobody can.
    return answers
