"""
Advanced Payload Mutation Engine
Stable Contract Version
"""

import urllib.parse
import base64


# -------------------------
# Core Mutations
# -------------------------

def basic_mutations(payload):
    return [
        payload,
        payload.lower(),
        payload.upper(),
        payload + " ",
        payload.replace(" ", "/**/"),
    ]


# -------------------------
# Encoding Layer
# -------------------------

def encoding_mutations(payload):
    return [
        urllib.parse.quote(payload),
        urllib.parse.quote_plus(payload),
        base64.b64encode(payload.encode()).decode()
    ]


# -------------------------
# Bypass Layer
# -------------------------

def bypass_mutations(payload):
    return [
        payload.replace("=", " LIKE "),
        payload.replace("'", "\""),
        payload.replace("SELECT", "SeLeCt"),
    ]


# -------------------------
# Context-Aware Layer
# -------------------------

def context_mutations(payload):
    return [
        f"'{payload}'",
        f'"{payload}"',
        f"({payload})"
    ]


# -------------------------
# Master Generator
# -------------------------

def generate_mutations(payload, depth=1):
    """
    depth:
        1 = basic only
        2 = + encoding
        3 = + bypass
        4 = + context
    """

    mutations = set()

    mutations.update(basic_mutations(payload))

    if depth >= 2:
        mutations.update(encoding_mutations(payload))

    if depth >= 3:
        mutations.update(bypass_mutations(payload))

    if depth >= 4:
        mutations.update(context_mutations(payload))

    return list(mutations)
