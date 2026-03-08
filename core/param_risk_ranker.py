class ParamRiskRanker:

    HIGH_RISK = {
        "id",
        "user",
        "user_id",
        "account",
        "account_id",
        "uid",
        "token",
        "auth"
    }

    @classmethod
    def rank(cls, params_dict):

        if not isinstance(params_dict, dict):
            return params_dict

        params = list(params_dict.keys())

        high = []
        normal = []

        for p in params:

            if p.lower() in cls.HIGH_RISK:
                high.append(p)
            else:
                normal.append(p)

        ranked = high + normal

        # rebuild dictionary preserving values
        new_params = {}

        for p in ranked:
            new_params[p] = params_dict[p]

        return new_params