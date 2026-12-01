"""FAPI 2.0 conformance profile: metadata parsing and ordered rule evaluation.

A client's registered metadata is parsed once, then evaluated against the fixed
rule list in order: grant types, response types, redirect URIs, PKCE, client
authentication, pushed authorization requests and token binding. Findings keep
that order, each is blocking unless policy marks the rule advisory, and the
verdict is only as good as the blocking subset.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import urlsplit

LIST_FIELDS = (
    "grant_types",
    "response_types",
    "redirect_uris",
    "code_challenge_methods_supported",
)
FLAG_FIELDS = (
    "require_pushed_authorization_requests",
    "dpop_bound_access_tokens",
    "tls_client_certificate_bound_access_tokens",
)
STRING_FIELDS = (
    "scope",
    "token_endpoint_auth_method",
)
RULE_NAMES = (
    "grant_types",
    "response_types",
    "redirect_uris",
    "pkce",
    "client_auth",
    "par",
    "token_binding",
)


def _metadata_error():
    return {
        "ok": False,
        "reason": "metadata",
        "findings": [],
        "summary": {"blocking": 0, "advisory": 0},
    }


def parse_client_metadata(value):
    """Copy the registered metadata, normalising list and flag fields."""
    if not isinstance(value, Mapping):
        raise ValueError("client metadata must be a mapping")
    out = {}
    for key, item in value.items():
        if not isinstance(key, str) or not key:
            raise ValueError("client metadata keys must be non-empty strings")
        out[key] = item
    for field in LIST_FIELDS:
        if field not in out:
            continue
        items = out[field]
        if not isinstance(items, (list, tuple)):
            raise ValueError(f"{field} must be a sequence")
        for item in items:
            if not isinstance(item, str) or not item:
                raise ValueError(f"{field} entries must be non-empty strings")
        out[field] = list(items)
    for field in FLAG_FIELDS:
        if field in out and not isinstance(out[field], bool):
            raise ValueError(f"{field} must be a boolean")
    for field in STRING_FIELDS:
        if field in out and not isinstance(out[field], str):
            raise ValueError(f"{field} must be a string")
    return out


def check_grant_type(metadata):
    """Only the authorization code grant is permitted."""
    granted = metadata.get("grant_types", [])
    if set(granted) != {"authorization_code"}:
        return "only the authorization code grant is allowed"
    return None


def check_response_type(metadata):
    """Only the plain code response type is permitted."""
    responses = metadata.get("response_types", [])
    if set(responses) != {"code"}:
        return "only the code response type is allowed"
    return None


def check_redirect_uris(metadata):
    """Redirect URIs must use https, except for loopback development clients."""
    uris = metadata.get("redirect_uris", [])
    if not uris:
        return "at least one redirect uri is required"
    for uri in uris:
        try:
            parts = urlsplit(uri)
            hostname = parts.hostname
        except ValueError:
            return "redirect uris must be absolute"
        if not parts.scheme or not parts.netloc:
            return "redirect uris must be absolute"
        if parts.scheme == "https":
            continue
        if parts.scheme == "http" and hostname == "localhost":
            continue
        return "redirect uris must use https"
    return None


def check_pkce(metadata):
    """Clients must support exactly S256 code challenges."""
    methods = metadata.get("code_challenge_methods_supported", [])
    if set(methods) != {"S256"}:
        return "PKCE must support S256 only"
    return None


def check_client_auth(metadata):
    """Confidential clients must use private_key_jwt or mTLS."""
    method = metadata.get("token_endpoint_auth_method")
    if method not in ("private_key_jwt", "mtls"):
        return "client authentication must use private_key_jwt or mtls"
    return None


def check_par(metadata):
    """Pushed authorization requests must be required, not merely allowed."""
    if metadata.get("require_pushed_authorization_requests") is not True:
        return "pushed authorization requests must be required"
    return None


def check_token_binding(metadata):
    """Access tokens must be sender constrained with DPoP or mTLS."""
    dpop = metadata.get("dpop_bound_access_tokens") is True
    mtls = metadata.get("tls_client_certificate_bound_access_tokens") is True
    if not (dpop or mtls):
        return "access tokens must be sender constrained"
    return None


CHECKERS = {
    "grant_types": check_grant_type,
    "response_types": check_response_type,
    "redirect_uris": check_redirect_uris,
    "pkce": check_pkce,
    "client_auth": check_client_auth,
    "par": check_par,
    "token_binding": check_token_binding,
}


def evaluate_profile(metadata, policy, state):
    """Evaluate one client registration against the FAPI 2.0 profile."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    advisory = policy.get("advisory_rules", ())
    if not isinstance(advisory, (list, tuple)):
        raise ValueError("advisory_rules must be a sequence")
    for rule in advisory:
        if rule not in RULE_NAMES:
            raise ValueError(f"unknown rule {rule!r}")
    fail_fast = policy.get("fail_fast", False)
    if not isinstance(fail_fast, bool):
        raise ValueError("fail_fast must be a boolean")

    try:
        meta = parse_client_metadata(metadata)
    except ValueError:
        return _metadata_error()

    advisory_rules = set(advisory)
    findings = []
    for rule in RULE_NAMES:
        detail = CHECKERS[rule](meta)
        if detail is None:
            continue
        severity = "advisory" if rule in advisory_rules else "blocking"
        findings.append({"rule": rule, "severity": severity, "detail": detail})
        if fail_fast:
            break

    blocking = sum(1 for item in findings if item["severity"] == "blocking")
    state["runs"] = state.get("runs", 0) + 1
    return {
        "ok": blocking == 0,
        "reason": None if blocking == 0 else "profile",
        "findings": findings,
        "summary": {
            "blocking": blocking,
            "advisory": len(findings) - blocking,
        },
    }
