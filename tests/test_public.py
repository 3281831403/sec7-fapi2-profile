"""Public smoke tests for the FAPI 2.0 conformance profile."""

from __future__ import annotations

import pytest

from fapi2 import (
    check_grant_type,
    check_par,
    check_pkce,
    check_response_type,
    evaluate_profile,
    parse_client_metadata,
)


def compliant(**overrides):
    value = {
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "redirect_uris": ["https://rp.example/cb"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_method": "private_key_jwt",
        "require_pushed_authorization_requests": True,
        "dpop_bound_access_tokens": True,
    }
    value.update(overrides)
    return value


def test_grant_types_must_match_exactly():
    assert check_grant_type({"grant_types": ["authorization_code"]}) is None
    assert check_grant_type(
        {"grant_types": ["authorization_code", "refresh_token"]}
    ) is not None


def test_response_types_must_match_exactly():
    assert check_response_type({"response_types": ["code"]}) is None
    assert check_response_type({"response_types": ["code", "id_token"]}) is not None


def test_pkce_must_be_s256_only():
    assert check_pkce({"code_challenge_methods_supported": ["S256"]}) is None
    assert check_pkce({"code_challenge_methods_supported": ["S256", "plain"]}) is not None
    assert check_pkce({"code_challenge_methods_supported": []}) is not None


def test_pushed_authorization_is_required():
    assert check_par({"require_pushed_authorization_requests": True}) is None
    assert check_par({"require_pushed_authorization_requests": False}) is not None
    assert check_par({}) is not None


def test_advisory_rules_do_not_block_the_profile():
    metadata = compliant()
    del metadata["require_pushed_authorization_requests"]
    state = {}
    result = evaluate_profile(metadata, {"advisory_rules": ["par"]}, state)

    assert result["ok"] is True
    assert result["reason"] is None
    assert result["findings"] == [
        {
            "rule": "par",
            "severity": "advisory",
            "detail": "pushed authorization requests must be required",
        }
    ]
    assert result["summary"] == {"blocking": 0, "advisory": 1}
    assert state["runs"] == 1