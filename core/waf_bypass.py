class WAFBypassEngine:

    @staticmethod
    def mutate(payload, waf):

        if not waf:
            return payload

        waf = waf.lower()

        # -----------------------------
        # Cloudflare
        # -----------------------------
        if waf == "cloudflare":

            return payload.replace(" ", "/**/")

        # -----------------------------
        # ModSecurity
        # -----------------------------
        if waf == "modsecurity":

            payload = payload.replace("AND", "/*!50000AND*/")
            payload = payload.replace("OR", "/*!50000OR*/")
            return payload

        # -----------------------------
        # AWS WAF
        # -----------------------------
        if waf == "aws_waf":

            payload = payload.replace(" ", "%09")
            return payload

        # -----------------------------
        # Imperva
        # -----------------------------
        if waf == "imperva":

            payload = payload.replace("SELECT", "SeLeCt")
            payload = payload.replace("UNION", "UnIoN")
            return payload

        # -----------------------------
        # Default
        # -----------------------------
        return payload