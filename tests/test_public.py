"""Public acceptance tests for verifiable presentation verification."""

from __future__ import annotations

import pytest

from oid4vp import (
    STAGES,
    check_definition,
    check_submission,
    check_window,
    compile_policy,
    decide,
    profile,
    run_presentation,
    verify_binding,
)

NONCE = "n" * 32
URI = "https://verifier.example/cb"


def doc(**over):
    raw = {
        "client_id": "verifier-a",
        "response_uri": URI,
        "formats": ["jwt_vc_json", "sd_jwt_vc"],
        "max_descriptors": 2,
        "nonce_ttl": 300,
        "require_holder": True,
    }
    raw.update(over)
    return {"verifier": raw}


def descriptor(identifier="degree", fmt="jwt_vc_json", value="Degree"):
    return {"id": identifier, "format": fmt, "constraints": {"fields": [{"path": "$.type", "value": value}]}}


def definition(**over):
    raw = {
        "id": "def-1",
        "input_descriptors": [descriptor("degree", "jwt_vc_json"), descriptor("diploma", "jwt_vc_json", "Diploma")],
    }
    raw.update(over)
    return raw


def submission(**over):
    raw = {
        "vp_token": {"degree": "vc_a", "diploma": "vc_b"},
        "presentation_submission": {
            "id": "ps-1",
            "definition_id": "def-1",
            "descriptor_map": [
                {"id": "degree", "format": "jwt_vc_json", "path": "$.vp_token.degree"},
                {"id": "diploma", "format": "jwt_vc_json", "path": "$.vp_token.diploma"},
            ],
        },
    }
    raw.update(over)
    return raw


def binding(**over):
    header = {"alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256", "x": "a" * 43, "y": "b" * 43}}
    payload = {"aud": URI, "nonce": NONCE, "iat": 1000, "exp": 1200}
    for key, value in over.items():
        if key in ("alg", "jwk"):
            header[key] = value
        else:
            payload[key] = value
    return {"header": header, "payload": payload}


def nonce_store(used=False):
    return {NONCE: {"used": used}}


def flow(server_over=None, definition_over=None, submission_over=None, binding_over=None, nonce_over=None, now=1000):
    parsed = compile_policy(doc(**(server_over or {})))
    defined = check_definition(parsed, definition(**(definition_over or {})))
    submitted = check_submission(defined, submission(**(submission_over or {})))
    bound = verify_binding(submitted, binding(**(binding_over or {})), nonce_over if nonce_over is not None else nonce_store(), now)
    return decide(check_window(bound, now))


def test_descriptor_count_follows_policy():
    with pytest.raises(ValueError):
        flow(server_over={"max_descriptors": 1})
    with pytest.raises(ValueError):
        flow(server_over={"max_descriptors": 3}, definition_over={"input_descriptors": [descriptor("degree")] * 4})


def test_token_map_must_match_exactly():
    state = flow(submission_over={"vp_token": {"degree": "vc_a", "diploma": "vc_b", "extra": "vc_c"}})
    assert state["state"] == "skipped" and state["reason"] == "descriptors"


def test_audience_must_match_exactly():
    state = flow(binding_over={"aud": URI.upper()})
    assert state["state"] == "skipped" and state["reason"] == "audience"


def test_presentation_expiry_edge_is_inclusive():
    state = flow(binding_over={"iat": 1000, "exp": 1010}, now=1010)
    assert state["state"] == "verified"
    late = flow(binding_over={"iat": 1000, "exp": 1010}, now=1011)
    assert late["state"] == "skipped" and late["reason"] == "expired"


def test_decision_shape_is_exact():
    state = flow()
    assert state["state"] == "verified" and state["stages"] == list(STAGES)
    assert state["descriptors"] == ["degree", "diploma"]
    assert state["holder"].startswith("pk_") and len(state["holder"]) == 27
    assert set(state) == {"state", "stage", "stages", "definition_id", "descriptors", "holder"}