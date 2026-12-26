"""Role-based access control for GRC (SRS M01-06, M11-03, E04-01).

Users authenticate with a bearer token. The server stores only the token's
SHA-256 digest. Each user has roles and, for risk owners, an optional list of
assets they own.

Users file (``--users``)::

    {"ciso-01": {"token_sha256": "<hex>", "roles": ["ciso"]},
     "owner-web": {"token_sha256": "<hex>", "roles": ["risk_owner"], "assets": ["WEB-01"]},
     "auditor-01": {"token_sha256": "<hex>", "roles": ["auditor"]}}

The older ``--reviewers`` file (name -> digest) is still accepted. Those
reviewers keep the powers they had before roles existed (CISO, risk owner,
compliance officer and administrator).

Two modes:

* Open lab mode (no users configured): reads and ordinary writes work without
  a token, as in the single-machine demo. Risk acceptance, transfer, avoidance
  and policy exceptions still cannot be approved, because nobody is authorized.
* Enforced mode (any user configured): every human decision needs a token whose
  user holds a permitted role.

Services file (``--services``), separate from people (docs/GRC_Service_Authentication.md)::

    {"svc-red":  {"token_sha256": "<hex>", "permissions": ["submit_findings"]},
     "svc-blue": {"token_sha256": ["<new hex>", "<old hex>"], "permissions": ["submit_incidents"]}}

A service may only submit evidence. It can never hold a human role, approve,
or change settings. Two digests let a token be replaced without an outage.

Evidence ingestion has its own setting. ``required`` needs a service token (or an
administrator's); ``open`` accepts unsigned evidence and is for an isolated
development machine. The server uses ``required`` as soon as any user or service is
configured, unless ``GRC_INGEST_AUTH=open`` is set on purpose.
"""

import hashlib
import hmac
import re
from datetime import datetime, timezone

ROLES = ("ciso", "risk_owner", "compliance_officer", "auditor", "administrator", "viewer")
LEGACY_ROLES = ("ciso", "risk_owner", "compliance_officer", "administrator")

PERMISSIONS = {
    # M11-03: risk acceptance, transfer, avoidance and policy exceptions.
    "approve_risk_decision": {"ciso", "risk_owner"},
    # Approving an ordinary mitigation once users are configured.
    "approve_treatment": {"ciso", "risk_owner"},
    "propose_treatment": {"ciso", "risk_owner", "compliance_officer", "administrator"},
    "review_compliance": {"ciso", "compliance_officer"},
    # Uploaded documents become retrieval evidence and can supersede earlier versions.
    "upload_documents": {"ciso", "compliance_officer", "administrator"},
    "draft_policy": {"ciso", "compliance_officer"},
    "approve_policy": {"ciso"},
    "manage_assets": {"administrator"},
    "manage_ai_registry": {"administrator", "compliance_officer"},
    "review_ai_system": {"ciso", "compliance_officer"},
    "approve_notification": {"ciso", "compliance_officer"},
    "confirm_threats": {"ciso", "risk_owner", "compliance_officer"},
    "manage_recovery": {"ciso", "risk_owner", "administrator"},
    "read_audit": {"auditor", "ciso", "administrator"},
}
# What a service identity may be given. Nothing here approves, reads secrets or administers GRC.
SERVICE_PERMISSIONS = {"submit_findings": {"administrator"}, "submit_incidents": {"administrator"}}
SERVICE_ENV = {"svc-red": ("GRC_RED_SERVICE_TOKEN_SHA256", "submit_findings"),
               "svc-blue": ("GRC_BLUE_SERVICE_TOKEN_SHA256", "submit_incidents")}
MAX_SERVICE_TOKENS = 2      # the current one and, during a rotation, the previous one
# Actions that need an authorized person even in open lab mode.
ALWAYS_AUTHORIZED = {"approve_risk_decision", "approve_policy", "approve_notification"}


class Unauthenticated(PermissionError):
    """No credentials, or credentials that are not valid: HTTP 401."""


def expiry(name, entry):
    value = entry.get("expires_at")
    if value is None:
        return None
    try:
        value = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        value = None
    if value is None or value.tzinfo is None:
        raise ValueError(f"User {name}: expires_at must be an ISO 8601 time with a time zone")
    return value


def services_from_env(environ):
    """Service identities given as digests in the environment. A raw token never belongs there."""
    return {name: {"token_sha256": environ[variable].strip().split(","), "permissions": [permission]}
            for name, (variable, permission) in SERVICE_ENV.items() if environ.get(variable, "").strip()}


class Directory:
    def __init__(self, users=None, reviewers=None, services=None, ingest_auth=None):
        self.users = {}
        self.services = {}
        self.ingest_auth = ingest_auth or ("required" if services else "open")
        if self.ingest_auth not in ("required", "open"):
            raise ValueError("Ingest authentication must be required or open")
        for name, digest in (reviewers or {}).items():
            self.users[name] = {"digest": digest, "roles": list(LEGACY_ROLES), "assets": [], "legacy": True}
        for name, entry in (users or {}).items():
            if not isinstance(entry, dict) or not isinstance(entry.get("token_sha256"), str):
                raise ValueError(f"User {name} needs token_sha256")
            roles = entry.get("roles", [])
            if not roles or any(role not in ROLES for role in roles):
                raise ValueError(f"User {name} has unknown roles; allowed: {', '.join(ROLES)}")
            expires = expiry(name, entry)
            self.users[name] = {"digest": entry["token_sha256"].lower(), "roles": list(roles),
                                "assets": list(entry.get("assets", [])), "expires_at": expires}
        human = {user["digest"] for user in self.users.values()}
        for name, entry in (services or {}).items():
            self.add_service(name, entry, human)

    def add_service(self, name, entry, human):
        digests = entry.get("token_sha256") if isinstance(entry, dict) else None
        digests = [digests] if isinstance(digests, str) else digests
        if not isinstance(digests, list) or not 1 <= len(digests) <= MAX_SERVICE_TOKENS or any(
                not isinstance(d, str) or not re.fullmatch(r"[0-9a-f]{64}", d.strip().lower()) for d in digests):
            raise ValueError(f"Service {name} needs token_sha256: one or two SHA-256 digests")
        digests = [d.strip().lower() for d in digests]
        permissions = entry.get("permissions")
        if "roles" in entry or not isinstance(permissions, list) or not permissions \
                or any(p not in SERVICE_PERMISSIONS for p in permissions):
            raise ValueError(f"Service {name} has unknown permissions; allowed: {', '.join(SERVICE_PERMISSIONS)}. "
                             "A service cannot hold a human role")
        others = {d for service in self.services.values() for d in service["digests"]}
        if name in self.users or set(digests) & (human | others):
            raise ValueError(f"Service {name} must not share a name or token with another identity")
        self.services[name] = {"digests": digests, "permissions": list(permissions), "roles": [], "assets": [],
                               "expires_at": expiry(name, entry), "service": True}

    @property
    def enforced(self):
        return bool(self.users)

    def identify(self, authorization):
        """Return (name, user) for a valid bearer token, None when no token was sent."""
        if not authorization:
            return None
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise Unauthenticated("Malformed Authorization header")
        digest = hashlib.sha256(token.encode()).hexdigest()
        for name, user in [*self.users.items(), *self.services.items()]:
            if any(hmac.compare_digest(digest, known) for known in user.get("digests") or [user["digest"]]):
                expires = user.get("expires_at")
                if expires and datetime.now(timezone.utc) >= expires:
                    raise Unauthenticated("Expired token")
                return name, user
        raise Unauthenticated("Unknown or revoked token")

    def authorize(self, authorization, action, asset_id=None):
        """Return the acting user's name, or None for an anonymous action allowed in open mode."""
        allowed = PERMISSIONS[action]
        identity = self.identify(authorization)
        if identity is None:
            if self.enforced or action in ALWAYS_AUTHORIZED:
                raise PermissionError(f"{action.replace('_', ' ')} requires an authorized user "
                                      f"({' or '.join(sorted(allowed))})")
            return None
        name, user = identity
        if user.get("service"):
            raise PermissionError(f"{name} is a service identity and cannot {action.replace('_', ' ')}")
        if not allowed & set(user["roles"]):
            raise PermissionError(f"{name} lacks a role for {action.replace('_', ' ')} "
                                  f"(needs {' or '.join(sorted(allowed))})")
        if asset_id and "risk_owner" in user["roles"] and not ({"ciso"} & set(user["roles"])) \
                and user["assets"] and asset_id not in user["assets"]:
            raise PermissionError(f"{name} is not the risk owner of {asset_id}")
        return name

    def authorize_ingest(self, authorization, permission):
        """Who submits evidence. None only in open mode without a token; a token that was sent must always be valid."""
        identity = self.identify(authorization)
        if identity is None:
            if self.ingest_auth == "open":
                return None
            raise Unauthenticated("This endpoint needs a service token (Authorization: Bearer ...)")
        name, user = identity
        if user.get("service"):
            if permission in user["permissions"]:
                return name
            raise PermissionError(f"{name} may not {permission.replace('_', ' ')}")
        if self.ingest_auth == "required" and not SERVICE_PERMISSIONS[permission] & set(user["roles"]):
            raise PermissionError(f"{name} lacks a role to {permission.replace('_', ' ')} (needs administrator or a service identity)")
        return name

    def sign(self, name, body):
        """HMAC-SHA256 over a canonical record, keyed by the signer's token digest."""
        return hmac.new(self.users[name]["digest"].encode(), body.encode(), hashlib.sha256).hexdigest()

    def verify(self, name, body, signature):
        user = self.users.get(name)
        return bool(user) and hmac.compare_digest(self.sign(name, body), signature)

    def describe(self, authorization):
        try:
            identity = self.identify(authorization)
        except PermissionError as exc:
            return {"authenticated": False, "error": str(exc), "mode": self.mode}
        if identity is None:
            return {"authenticated": False, "mode": self.mode, "roles": []}
        name, user = identity
        if user.get("service"):
            return {"authenticated": True, "user": name, "kind": "service", "roles": [], "assets": [], "mode": self.mode,
                    "permissions": sorted(user["permissions"])}
        return {"authenticated": True, "user": name, "roles": user["roles"], "assets": user["assets"],
                "mode": self.mode, "permissions": sorted(a for a, r in PERMISSIONS.items() if r & set(user["roles"]))}

    @property
    def mode(self):
        return "enforced" if self.enforced else "open_lab"
