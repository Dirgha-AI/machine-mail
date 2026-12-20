"""A2A Agent Card for the Inbox agent surface.

Builds an Agent2Agent v1.0 `AgentCard` (see `specification/a2a.proto` in the
upstream A2A project: `lf.a2a.v1.AgentCard`) and serves it at the registered
well-known URI `/.well-known/agent-card.json` (the pre-v0.3 `agent.json` path
is intentionally not served).

The card is discovery metadata only: it describes the agent, its interfaces,
skills and security schemes. It is not a task server and grants nothing by
itself -- every actual tool call is authorized separately by a UCAN-style tool
scope (`postboxd/tool_scopes.py`).

`validate_agent_card()` is a dependency-free conformance check of the card
shape (required fields, JSON field names, enums, patterns and the security
scheme union) used by the tests and by CI.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

A2A_PROTOCOL_VERSION = "1.0"
AGENT_CARD_PATH = "/.well-known/agent-card.json"
A2A_MEDIA_TYPE = "application/a2a+json"

_SECURITY_SCHEME_KEYS = {
    "apiKeySecurityScheme",
    "httpAuthSecurityScheme",
    "oauth2SecurityScheme",
    "openIdConnectSecurityScheme",
    "mtlsSecurityScheme",
}
_CAPABILITY_KEYS = {"streaming", "pushNotifications", "extensions", "extendedAgentCard"}


def _is_absolute_http_url(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    parts = urlsplit(value)
    return parts.scheme in ("http", "https") and bool(parts.netloc)


def _skill(
    skill_id: str,
    name: str,
    description: str,
    tags: list[str],
    examples: list[str] | None = None,
    input_modes: list[str] | None = None,
    output_modes: list[str] | None = None,
) -> dict[str, Any]:
    skill: dict[str, Any] = {
        "id": skill_id,
        "name": name,
        "description": description,
        "tags": tags,
    }
    if examples:
        skill["examples"] = examples
    if input_modes:
        skill["inputModes"] = input_modes
    if output_modes:
        skill["outputModes"] = output_modes
    return skill


def inbox_agent_skills() -> list[dict[str, Any]]:
    """The Inbox agent's advertised skills (descriptive, not permissions)."""
    return [
        _skill(
            "mail-triage",
            "Mail triage",
            "Classify a thread deterministically, flag prompt injection and quarantine "
            "untrusted senders before an agent reads their content.",
            ["mail", "triage", "security", "prompt-injection"],
            examples=["Triage thread th-004 and explain why it is quarantined."],
            output_modes=["application/json"],
        ),
        _skill(
            "paid-inbox",
            "Paid inbox",
            "Read price policies, place and close priority bids on the escrow ledger, "
            "and report captured/refunded/slashed sats with withdrawal receipts.",
            ["mail", "postage", "payments", "escrow"],
            examples=["What is the current price to reach laptop@dirgha.mail?"],
            output_modes=["application/json"],
        ),
        _skill(
            "capability-gated-actions",
            "Capability-gated actions",
            "Approve, reject, slash or refund a thread only with a valid, unexpired "
            "UCAN-style tool scope; every invocation can return a signed receipt.",
            ["mail", "authorization", "ucan", "receipts"],
            examples=["Approve thread th-002 with a scope limited to inbox_act."],
            output_modes=["application/json"],
        ),
        _skill(
            "thread-search",
            "Thread search",
            "Search threads by subject, sender, intent or display text, and fetch "
            "content-addressed attachments.",
            ["mail", "search", "attachments"],
            examples=["Find every thread mentioning 'spindle'."],
            output_modes=["application/json"],
        ),
    ]


def build_agent_card(
    *,
    name: str,
    description: str,
    url: str,
    version: str,
    skills: list[dict[str, Any]],
    provider: dict[str, str] | None = None,
    documentation_url: str | None = None,
    icon_url: str | None = None,
    capabilities: dict[str, Any] | None = None,
    security_schemes: dict[str, Any] | None = None,
    security_requirements: list[dict[str, Any]] | None = None,
    input_modes: list[str] | None = None,
    output_modes: list[str] | None = None,
) -> dict[str, Any]:
    """Assemble an A2A v1.0 AgentCard from its parts."""
    card: dict[str, Any] = {
        "name": name,
        "description": description,
        "supportedInterfaces": [
            {
                "url": url,
                "protocolBinding": "JSONRPC",
                "protocolVersion": A2A_PROTOCOL_VERSION,
            }
        ],
        "version": version,
        "capabilities": capabilities
        if capabilities is not None
        else {"streaming": False, "pushNotifications": False, "extendedAgentCard": False},
        "defaultInputModes": input_modes or ["text/plain", "application/json"],
        "defaultOutputModes": output_modes or ["text/plain", "application/json"],
        "skills": skills,
    }
    if provider:
        card["provider"] = provider
    if documentation_url:
        card["documentationUrl"] = documentation_url
    if icon_url:
        card["iconUrl"] = icon_url
    if security_schemes:
        card["securitySchemes"] = security_schemes
    if security_requirements:
        card["securityRequirements"] = security_requirements
    return card


def _ucan_security() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    schemes = {
        "ucan": {
            "httpAuthSecurityScheme": {
                "scheme": "Bearer",
                "bearerFormat": "UCAN",
                "description": "UCAN-style tool scope: signed, expiring, attenuable; "
                "the token audience must be the calling agent.",
            }
        }
    }
    requirements = [{"schemes": {"ucan": {"list": []}}}]
    return schemes, requirements


def build_inbox_agent_card(base_url: str, version: str = "0.5.0") -> dict[str, Any]:
    """The Inbox Agent Card served at `/.well-known/agent-card.json`."""
    schemes, requirements = _ucan_security()
    return build_agent_card(
        name="Machine Mail Inbox",
        description=(
            "Sovereign, hardware-attested mail for machines and AI agents. Reviews, "
            "triages and searches agent mail; executes inbox actions only under a "
            "signed, attenuable, expiring UCAN-style tool scope and can return an "
            "Ed25519-signed receipt for every tool invocation."
        ),
        url=f"{base_url.rstrip('/')}/a2a/v1",
        version=version,
        provider={"organization": "Dirgha AI", "url": "https://dirgha.ai"},
        documentation_url="https://github.com/Dirgha-AI/machine-mail",
        skills=inbox_agent_skills(),
        security_schemes=schemes,
        security_requirements=requirements,
    )


def validate_agent_card(card: Any) -> list[str]:
    """Return a list of conformance errors (empty means the card is valid).

    Checks the A2A v1.0 AgentCard shape: required fields, JSON field names,
    enums, skill id pattern, URL absolutism and the security-scheme union.
    """
    errors: list[str] = []
    if not isinstance(card, dict):
        return ["card: must be a JSON object"]

    def require_string(key: str, non_empty: bool = True) -> None:
        value = card.get(key)
        if not isinstance(value, str) or (non_empty and not value):
            errors.append(f"{key}: required non-empty string")

    for key in ("name", "description", "version"):
        require_string(key)
    for legacy in ("protocolVersion", "url", "preferredTransport", "security"):
        if legacy in card:
            errors.append(f"{legacy}: legacy A2A field is not part of the v1.0 AgentCard")

    interfaces = card.get("supportedInterfaces")
    if not isinstance(interfaces, list) or not interfaces:
        errors.append("supportedInterfaces: required non-empty array")
    else:
        for index, interface in enumerate(interfaces):
            prefix = f"supportedInterfaces[{index}]"
            if not isinstance(interface, dict):
                errors.append(f"{prefix}: must be an object")
                continue
            if not _is_absolute_http_url(interface.get("url")):
                errors.append(f"{prefix}.url: must be an absolute http(s) URL")
            # protocolBinding is an open-form string; JSONRPC/GRPC/HTTP+JSON are
            # the core values but custom bindings are explicitly allowed.
            binding = interface.get("protocolBinding")
            if not isinstance(binding, str) or not binding:
                errors.append(f"{prefix}.protocolBinding: required non-empty string")
            version = interface.get("protocolVersion")
            if not isinstance(version, str) or not _is_major_minor(version):
                errors.append(f"{prefix}.protocolVersion: must look like '1.0'")
            tenant = interface.get("tenant")
            if tenant is not None and not isinstance(tenant, str):
                errors.append(f"{prefix}.tenant: must be a string when present")

    capabilities = card.get("capabilities")
    if not isinstance(capabilities, dict):
        errors.append("capabilities: required object")
    else:
        for key, value in capabilities.items():
            if key not in _CAPABILITY_KEYS:
                errors.append(f"capabilities.{key}: unknown capability")
            elif key == "extensions":
                if not isinstance(value, list):
                    errors.append("capabilities.extensions: must be an array")
            elif not isinstance(value, bool):
                errors.append(f"capabilities.{key}: must be a boolean")

    for key in ("defaultInputModes", "defaultOutputModes"):
        modes = card.get(key)
        if not isinstance(modes, list) or not modes or not all(isinstance(m, str) and m for m in modes):
            errors.append(f"{key}: required non-empty array of media types")

    skills = card.get("skills")
    if not isinstance(skills, list) or not skills:
        errors.append("skills: required non-empty array")
        skills = []
    seen_ids: set[str] = set()
    for index, skill in enumerate(skills):
        prefix = f"skills[{index}]"
        if not isinstance(skill, dict):
            errors.append(f"{prefix}: must be an object")
            continue
        skill_id = skill.get("id")
        if not isinstance(skill_id, str) or not skill_id or not all(
            c.isalnum() or c in "_-" for c in skill_id
        ):
            errors.append(f"{prefix}.id: required alphanumeric/underscore/dash id")
        elif skill_id in seen_ids:
            errors.append(f"{prefix}.id: duplicate skill id {skill_id!r}")
        else:
            seen_ids.add(skill_id)
        for field in ("name", "description"):
            if not isinstance(skill.get(field), str) or not skill.get(field):
                errors.append(f"{prefix}.{field}: required non-empty string")
        tags = skill.get("tags")
        if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and t for t in tags):
            errors.append(f"{prefix}.tags: required non-empty array of strings")
        for field in ("examples", "inputModes", "outputModes"):
            value = skill.get(field)
            if value is not None and (
                not isinstance(value, list) or not all(isinstance(v, str) and v for v in value)
            ):
                errors.append(f"{prefix}.{field}: must be an array of non-empty strings")

    schemes = card.get("securitySchemes")
    scheme_names: set[str] = set()
    if schemes is not None:
        if not isinstance(schemes, dict):
            errors.append("securitySchemes: must be an object")
        else:
            for name, scheme in schemes.items():
                scheme_names.add(name)
                prefix = f"securitySchemes.{name}"
                if not isinstance(scheme, dict):
                    errors.append(f"{prefix}: must be an object")
                    continue
                present = _SECURITY_SCHEME_KEYS & set(scheme)
                if len(present) != 1:
                    errors.append(f"{prefix}: must contain exactly one security scheme variant")
                    continue
                variant = next(iter(present))
                detail = scheme[variant]
                if not isinstance(detail, dict):
                    errors.append(f"{prefix}.{variant}: must be an object")
                    continue
                if variant == "httpAuthSecurityScheme":
                    if not isinstance(detail.get("scheme"), str) or not detail.get("scheme"):
                        errors.append(f"{prefix}.{variant}.scheme: required")
                    if "bearerFormat" in detail and not isinstance(detail["bearerFormat"], str):
                        errors.append(f"{prefix}.{variant}.bearerFormat: must be a string")
                elif variant == "apiKeySecurityScheme":
                    if detail.get("location") not in ("query", "header", "cookie"):
                        errors.append(f"{prefix}.{variant}.location: invalid")
                    if not isinstance(detail.get("name"), str) or not detail.get("name"):
                        errors.append(f"{prefix}.{variant}.name: required")
                elif variant == "mtlsSecurityScheme":
                    pass
                elif variant == "openIdConnectSecurityScheme":
                    if not _is_absolute_http_url(detail.get("openIdConnectUrl")):
                        errors.append(f"{prefix}.{variant}.openIdConnectUrl: required URL")
                elif variant == "oauth2SecurityScheme":
                    if not isinstance(detail.get("flows"), dict) or not detail.get("flows"):
                        errors.append(f"{prefix}.{variant}.flows: required object")

    requirements = card.get("securityRequirements")
    if requirements is not None:
        if not isinstance(requirements, list):
            errors.append("securityRequirements: must be an array")
        else:
            for index, requirement in enumerate(requirements):
                prefix = f"securityRequirements[{index}]"
                if not isinstance(requirement, dict):
                    errors.append(f"{prefix}: must be an object")
                    continue
                declared = requirement.get("schemes")
                if not isinstance(declared, dict):
                    errors.append(f"{prefix}.schemes: required object")
                    continue
                for scheme_name, scopes in declared.items():
                    if scheme_name not in scheme_names:
                        errors.append(f"{prefix}.schemes.{scheme_name}: not declared in securitySchemes")
                    if not isinstance(scopes, dict) or not isinstance(scopes.get("list"), list):
                        errors.append(f"{prefix}.schemes.{scheme_name}: must be {{'list': [...]}}")
                    elif not all(isinstance(scope, str) for scope in scopes["list"]):
                        errors.append(f"{prefix}.schemes.{scheme_name}.list: must contain strings")

    provider = card.get("provider")
    if provider is not None:
        if not isinstance(provider, dict):
            errors.append("provider: must be an object")
        else:
            if not isinstance(provider.get("organization"), str) or not provider.get("organization"):
                errors.append("provider.organization: required non-empty string")
            if not _is_absolute_http_url(provider.get("url")):
                errors.append("provider.url: required absolute http(s) URL")

    for key in ("documentationUrl", "iconUrl"):
        value = card.get(key)
        if value is not None and not _is_absolute_http_url(value):
            errors.append(f"{key}: must be an absolute http(s) URL when present")

    signatures = card.get("signatures")
    if signatures is not None:
        if not isinstance(signatures, list):
            errors.append("signatures: must be an array")
        else:
            for index, signature in enumerate(signatures):
                if not isinstance(signature, dict) or not isinstance(
                    signature.get("protected"), str
                ) or not isinstance(signature.get("signature"), str):
                    errors.append(f"signatures[{index}]: requires protected and signature strings")

    return errors


def _is_major_minor(value: str) -> bool:
    parts = value.split(".")
    return len(parts) == 2 and all(part.isdigit() for part in parts)
