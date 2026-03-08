class ParamRiskRanker:

    HIGH_RISK = {
        "id",
        "user",
        "user_id",
        "account",
        "account_id",
        "redirect",
        "url",
        "callback",
        "next",
        "file",
        "path",
        "dest",
        "destination",
        "data",
        "token",
        "auth",
        "api_key",
        "key",
        "cmd",
        "exec",
        "query",
        "search",
        "debug"
    }

    MEDIUM_RISK = {
        "page",
        "category",
        "type",
        "view",
        "item",
        "product",
        "order"
    }

    @classmethod
    def rank(cls, params):

        if not params:
            return []

        high = []
        medium = []
        low = []

        for p in params:

            name = p.lower()

            if name in cls.HIGH_RISK:
                high.append(p)

            elif name in cls.MEDIUM_RISK:
                medium.append(p)

            else:
                low.append(p)

        # High risk first
        return high + medium + low