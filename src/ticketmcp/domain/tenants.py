"""Tenants: their names, and each one's own settings.

A server for several tenants is configured by environment variables alone, like any
other. ``TICKET_MCP_TENANTS`` names the tenants, and each one's settings are the usual
variables behind its own prefix: ``TENANT_ACME__TICKET_MCP_SCOPES``,
``TENANT_ACME__SERVICENOW_PASSWORD`` and so on. A tenant sees only its own. A setting
left unprefixed is refused rather than shared, so no tenant can fall back to another's
credentials, identity provider or rules.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

DEFAULT_TENANT = "default"
"""The tenant a single-tenant server is, and the one existing state belongs to."""

# Also used in URL paths and, upper-cased with "-" as "_", in variable names. No leading,
# trailing or doubled hyphen, so that no two names give overlapping prefixes.
_NAME = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)*")
_NAME_LENGTH = 31

PER_TENANT = frozenset(
    {
        "TICKET_MCP_SCOPES",
        "TICKET_MCP_BACKEND",
        "TICKET_MCP_PUBLIC_URL",
        "TICKET_MCP_ISSUER",
        "TICKET_MCP_JWKS_URL",
        "TICKET_MCP_ALGORITHMS",
        "TICKET_MCP_ALLOWED_ORIGINS",
        "TICKET_MCP_APPROVAL_CLIENT_ID",
        "TICKET_MCP_APPROVAL_CONNECT_ORIGINS",
        "TICKET_MCP_CIBA_CLIENT_ID",
        "TICKET_MCP_CIBA_CLIENT_SECRET",
        "TICKET_MCP_CIBA_SHOWS_DETAILS",
        "TICKET_MCP_POLICY_ENGINE",
        "TICKET_MCP_CEDAR_POLICIES",
        "TICKET_MCP_TOOLS",
        "TICKET_MCP_READ_ONLY",
        "TICKET_MCP_AUDIT_LOG_NAME",
        "SERVICENOW_INSTANCE_URL",
        "SERVICENOW_USER",
        "SERVICENOW_PASSWORD",
        "SERVICENOW_AUTH",
        "SERVICENOW_CLIENT_ID",
        "SERVICENOW_CLIENT_SECRET",
        "SERVICENOW_JWT_KEY_FILE",
        "SERVICENOW_JWT_KEY_ID",
        "JIRA_SITE_URL",
        "JIRA_EMAIL",
        "JIRA_API_TOKEN",
        "JIRA_CLOUD_ID",
        "JIRA_TRANSITIONS",
        "ZENDESK_CLIENT_ID",
        "ZENDESK_CLIENT_SECRET",
        "ZENDESK_URL",
        "ZENDESK_OAUTH_TOKEN",
        "SLACK_BOT_TOKEN",
        "SLACK_SIGNING_SECRET",
        "TICKET_MCP_SLACK_CHANNEL",
        "TICKET_MCP_SLACK_TEAM_ID",
    }
)
# Without these a tenant would quietly get the sample rules or the sample tickets.
_REQUIRED = ("TICKET_MCP_SCOPES", "TICKET_MCP_BACKEND")
# Set for the whole server, it turns writes off for every tenant: it only narrows.
_READ_ONLY = "TICKET_MCP_READ_ONLY"
_OFF = ("", "0", "false", "no")


class TenantConfigError(ValueError):
    """The tenants are configured in a way that would not keep them apart."""


def check_tenant_name(name: str) -> str:
    if len(name) > _NAME_LENGTH or not _NAME.fullmatch(name):
        raise TenantConfigError(
            f"a tenant name is up to {_NAME_LENGTH} lower-case letters, digits and single "
            f"hyphens, starting with a letter: not {name[:40]!r}"
        )
    return name


def tenant_names(listed: str) -> tuple[str, ...]:
    """The names in ``TICKET_MCP_TENANTS``, comma-separated."""
    names = tuple(check_tenant_name(n.strip()) for n in listed.split(",") if n.strip())
    if not names:
        raise TenantConfigError("TICKET_MCP_TENANTS names no tenant")
    if len(set(names)) != len(names):
        raise TenantConfigError("TICKET_MCP_TENANTS names a tenant twice")
    return names


def variable_prefix(name: str) -> str:
    return f"TENANT_{name.upper().replace('-', '_')}__"


def tenant_environment(environ: Mapping[str, str], name: str) -> dict[str, str]:
    """One tenant's settings, under the names a single-tenant server uses."""
    check_tenant_name(name)
    prefix = variable_prefix(name)
    shared = sorted(key for key in PER_TENANT - {_READ_ONLY} if environ.get(key))
    if shared:
        raise TenantConfigError(
            f"with tenants, set {', '.join(shared)} for each tenant, as in {prefix}{shared[0]}, "
            "so that no tenant uses another's"
        )
    values = {
        key.removeprefix(prefix): value for key, value in environ.items() if key.startswith(prefix)
    }
    unknown = sorted(set(values) - PER_TENANT)
    if unknown:
        raise TenantConfigError(f"{prefix}{unknown[0]} is not a setting a tenant has")
    missing = [prefix + key for key in _REQUIRED if not values.get(key)]
    if missing:
        raise TenantConfigError(f"tenant '{name}' needs {', '.join(missing)}")
    if environ.get(_READ_ONLY, "").strip().lower() not in _OFF:
        values[_READ_ONLY] = environ[_READ_ONLY]
    return values
