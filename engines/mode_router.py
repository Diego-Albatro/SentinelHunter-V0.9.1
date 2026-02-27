class ModeRouter:

    def __init__(self, mode):
        self.mode = mode

    def process(self, engine_result):
        if self.mode == "educational":
            return self._educational_layer(engine_result)

        elif self.mode == "research":
            return self._research_layer(engine_result)

        elif self.mode == "enterprise":
            return self._enterprise_layer(engine_result)

        elif self.mode == "ai":
            return self._ai_layer(engine_result)

        return engine_result

    def _educational_layer(self, result):
        result["explanation_level"] = "detailed"
        return result

    def _research_layer(self, result):
        result["aggressive_testing"] = True
        return result

    def _enterprise_layer(self, result):
        result["compliance_tag"] = "OWASP Top 10"
        return result

    def _ai_layer(self, result):
        result["ai_enhanced"] = True
        return result