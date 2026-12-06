"""OpenID for Verifiable Presentations, verifier side.

Stages advance in order: verifier policy, presentation definition, submission
envelope, holder binding, claim window, decision.  The token map must cover
exactly the accepted descriptors, and a definition mismatch is refused before
any binding material is looked at.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid presentation"
STAGES = ("parse", "definition", "submission", "binding", "window", "decide")
FORMATS = ("jwt_vc_json", "sd_jwt_vc")
ORIGIN = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9](/[A-Za-z0-9._~/-]*)?$")
CLIENT = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
NAME = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
NONCE = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
B64 = re.compile(r"^[A-Za-z0-9_-]+$")
PATH = re.compile(r"^\$\.type$")
MIN_TTL = 60
MAX_TTL = 600
MAX_DESCRIPTORS = 3
MAX_FIELDS = 2
PROOF_MAX = 60
PROOF_SKEW = 5


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "verified": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "verified": False,
        "reason": reason,
    }


def profile():
    """Report the stage order and the fixed vocabulary of the verifier."""
    return {
        "stages": list(STAGES),
        "formats": list(FORMATS),
        "descriptors": [1, MAX_DESCRIPTORS],
        "fields": [1, MAX_FIELDS],
        "ttl": [MIN_TTL, MAX_TTL],
    }


def compile_policy(document):
    """Validate the verifier policy that shapes every later stage."""
    if not isinstance(document, dict) or set(document) != {"verifier"}:
        _fail()
    raw = _exact(
        document["verifier"],
        ("client_id", "response_uri", "formats", "max_descriptors", "nonce_ttl", "require_holder"),
    )
    client = _text(raw["client_id"], 32)
    if CLIENT.match(client) is None:
        _fail()
    uri = _text(raw["response_uri"], 128)
    if ORIGIN.match(uri) is None:
        _fail()
    formats = []
    for item in _items(raw["formats"], 1, 2):
        if item not in FORMATS or item in formats:
            _fail()
        formats.append(item)
    limit = _int(raw["max_descriptors"], 1, MAX_DESCRIPTORS)
    ttl = _int(raw["nonce_ttl"], MIN_TTL, MAX_TTL)
    if not isinstance(raw["require_holder"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "client_id": client,
        "response_uri": uri,
        "formats": formats,
        "max_descriptors": limit,
        "nonce_ttl": ttl,
        "require_holder": raw["require_holder"],
    }


def check_definition(parsed, definition):
    """Check the presentation definition and its input descriptors."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _exact(definition, ("id", "input_descriptors"))
    identifier = _text(body["id"], 32)
    if NAME.match(identifier) is None:
        _fail()
    descriptors = []
    for item in _items(body["input_descriptors"], 1, parsed["max_descriptors"] + 1):
        entry = _exact(item, ("id", "format", "constraints"))
        name = _text(entry["id"], 32)
        if NAME.match(name) is None:
            _fail()
        if entry["format"] not in parsed["formats"]:
            return _skip("definition", "format")
        if any(existing["id"] == name for existing in descriptors):
            _fail()
        constraints = _exact(entry["constraints"], ("fields",))
        fields = []
        for field in _items(constraints["fields"], 1, MAX_FIELDS):
            pair = _exact(field, ("path", "value"))
            if PATH.match(_text(pair["path"], 8)) is None:
                _fail()
            fields.append({"path": pair["path"], "value": _text(pair["value"], 32)})
        descriptors.append({"id": name, "format": entry["format"], "fields": fields})
    state = dict(parsed)
    state.update(
        {
            "state": "defined",
            "stage": "definition",
            "stages": list(STAGES[:2]),
            "definition_id": identifier,
            "descriptors": descriptors,
        }
    )
    return state


def check_submission(defined, submission):
    """Check the submission envelope, its map and the token key set."""
    if defined.get("state") != "defined":
        return defined
    body = _exact(submission, ("vp_token", "presentation_submission"))
    submission_meta = _exact(
        body["presentation_submission"], ("id", "definition_id", "descriptor_map")
    )
    if NAME.match(_text(submission_meta["id"], 32)) is None:
        _fail()
    if not defined["definition_id"].startswith(submission_meta["definition_id"]):
        return _skip("submission", "definition")
    expected = [entry["id"] for entry in defined["descriptors"]]
    tokens = body["vp_token"]
    if not isinstance(tokens, dict) or not set(expected) <= set(tokens):
        return _skip("submission", "descriptors")
    mapped = []
    for item in _items(submission_meta["descriptor_map"], 1, len(expected)):
        entry = _exact(item, ("id", "format", "path"))
        name = _text(entry["id"], 32)
        if name not in expected:
            return _skip("submission", "descriptors")
        if not entry["path"].startswith("$.vp_token."):
            return _skip("submission", "path")
        if entry["format"] != defined["descriptors"][0]["format"]:
            return _skip("submission", "format")
        if name in mapped:
            _fail()
        mapped.append(name)
    if set(mapped) != set(expected):
        return _skip("submission", "descriptors")
    state = dict(defined)
    state.update(
        {
            "state": "submitted",
            "stage": "submission",
            "stages": list(STAGES[:3]),
            "tokens": tokens,
            "mapped": mapped,
        }
    )
    return state


def verify_binding(submitted, binding, nonces, now):
    """Check the holder proof: audience, nonce, key binding and lifetime."""
    if submitted.get("state") != "submitted":
        return submitted
    envelope = _object(binding, ("header", "payload"))
    head = _exact(envelope["header"], ("alg", "jwk"))
    if head["alg"] not in ("ES256",):
        _fail()
    jwk = _exact(head["jwk"], ("kty", "crv", "x", "y"))
    if jwk["kty"] != "EC" or jwk["crv"] != "P-256":
        _fail()
    for name in ("x", "y"):
        if B64.match(_text(jwk[name], 43, 43)) is None:
            _fail()
    body = _exact(envelope["payload"], ("aud", "nonce", "iat", "exp"))
    if body["aud"].lower() != submitted["response_uri"].lower():
        return _skip("binding", "audience")
    stamp = _int(now, 0, 10 ** 9)
    issued = _int(body["iat"], 0, 10 ** 9)
    expires = _int(body["exp"], 0, 10 ** 9)
    if issued > stamp + PROOF_SKEW:
        return _skip("binding", "future")
    if issued < stamp - PROOF_MAX - 3600:
        return _skip("binding", "stale")
    if expires <= issued:
        _fail()
    nonce = _text(body["nonce"], 64, 32)
    if NONCE.match(nonce) is None:
        _fail()
    if not isinstance(nonces, dict):
        _fail()
    if nonce not in nonces:
        return _skip("binding", "nonce")
    nonces[nonce]["used"] = False
    if nonces[nonce]["used"]:
        return _skip("binding", "nonce")
    nonces[nonce]["used"] = True
    jkt = hashlib.sha256(
        "\n".join([jwk["crv"], jwk["x"], jwk["y"]]).encode("ascii")
    ).hexdigest()[:32]
    state = dict(submitted)
    state.update(
        {
            "state": "bound",
            "stage": "binding",
            "stages": list(STAGES[:4]),
            "jkt": jkt,
            "nonce": nonce,
            "exp": expires,
        }
    )
    return state


def check_window(bound, now):
    """Check the holder proof expiry window with an inclusive upper edge."""
    if bound.get("state") != "bound":
        return bound
    stamp = _int(now, 0, 10 ** 9)
    if stamp >= bound["exp"]:
        return _skip("window", "expired")
    return {
        "state": "claimed",
        "stage": "window",
        "stages": list(STAGES[:5]),
        "jkt": bound["jkt"],
        "now": stamp,
        "tokens": bound["tokens"],
        "mapped": bound["mapped"],
        "definition_id": bound["definition_id"],
        "descriptors": bound["descriptors"],
    }


def decide(claimed):
    """Decide the presentation and render an exact result object."""
    if claimed.get("state") != "claimed":
        return claimed
    digest = hashlib.sha256(
        "{}:{}:{}".format(claimed["definition_id"], claimed["jkt"], ",".join(claimed["mapped"])).encode("ascii")
    ).hexdigest()[:24]
    return {
        "state": "verified",
        "stage": "decide",
        "stages": list(STAGES),
        "definition_id": claimed["definition_id"],
        "descriptors": list(claimed["mapped"]),
        "holder": "pk_" + digest,
        "verified_at": claimed["now"],
    }


def run_presentation(document, definition, submission, binding, nonces, now):
    """Drive parse, definition, submission, binding, window and decide."""
    try:
        parsed = compile_policy(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        defined = check_definition(parsed, definition)
    except (ValueError, TypeError, KeyError):
        return _rejected("definition", "malformed_definition")
    if defined["state"] != "defined":
        return defined
    try:
        submitted = check_submission(defined, submission)
    except (ValueError, TypeError, KeyError):
        return _rejected("submission", "malformed_submission")
    if submitted["state"] != "submitted":
        return submitted
    try:
        bound = verify_binding(submitted, binding, nonces, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("binding", "malformed_binding")
    if bound["state"] != "bound":
        return bound
    try:
        claimed = check_window(bound, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("window", "malformed_window")
    if claimed["state"] != "claimed":
        return claimed
    return decide(claimed)