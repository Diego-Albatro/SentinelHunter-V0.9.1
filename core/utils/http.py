def isolate_params(base_params: dict, target: str, payload: str) -> dict:
    """
    Return a new params dict where ONLY `target` is changed to `payload`,
    and all other params remain the original baseline values.
    """
    new_params = dict(base_params)  # copy
    new_params[target] = payload
    return new_params