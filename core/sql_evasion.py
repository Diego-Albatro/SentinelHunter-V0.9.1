import random
import urllib.parse


class SQLEvasionEngine:

    @staticmethod
    def inline_comment(payload):
        return payload.replace(" ", "/**/")

    @staticmethod
    def case_shuffle(payload):
        return "".join(
            c.upper() if random.choice([True, False]) else c.lower()
            for c in payload
        )

    @staticmethod
    def double_urlencode(payload):
        return urllib.parse.quote(
            urllib.parse.quote(payload)
        )

    @staticmethod
    def random_whitespace(payload):
        return payload.replace(" ", random.choice(["%0A", "%09", "%0D"]))

    @staticmethod
    def mutate(payload, strategy="inline_comment"):
        strategies = {
            "inline_comment": SQLEvasionEngine.inline_comment,
            "case_shuffle": SQLEvasionEngine.case_shuffle,
            "double_urlencode": SQLEvasionEngine.double_urlencode,
            "random_whitespace": SQLEvasionEngine.random_whitespace,
        }

        if strategy not in strategies:
            return payload

        return strategies[strategy](payload)