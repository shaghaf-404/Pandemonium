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
  user holds a permitted role. Evidence ingestion from Red and Blue
  (findings, incidents) stays open on loopback, as the shared contracts assume.
"""

import hashlib
import hmac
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
# Actions that need an authorized person even in open lab mode.
ALWAYS_AUTHORIZED = {"approve_risk_decision", "approve_policy", "approve_notification"}


class Directory:
    def __init__(self, users=None, reviewers=None):
        self.users = {}
        for name, digest in (reviewers or {}).items():
            self.users[name] = {"digest": digest, "roles": list(LEGACY_ROLES), "assets": [], "legacy": True}
        for name, entry in (users or {}).items():
            if not isinstance(entry, dict) or not isinstance(entry.get("token_sha256"), str):
                raise ValueError(f"User {name} needs token_sha256")
            roles = entry.get("roles", [])
            if not roles or any(role not in ROLES for role in roles):
                raise ValueError(f"User {name} has unknown roles; allowed: {', '.join(ROLES)}")
            expires = entry.get("expires_at")
            if expires is not None:
                try:
                    expires = datetime.fromisoformat(str(expires).replace("Z", "+00:00"))
                except ValueError:
                    expires = None
                if expires is None or expires.tzinfo is None:
                    raise ValueError(f"User {name}: expires_at must be an ISO 8601 time with a time zone")
            self.users[name] = {"digest": entry["token_sha256"].lower(), "roles": list(roles),
                                "assets": list(entry.get("assets", [])), "expires_at": expires}

    @property
    def enforced(self):
        return bool(self.users)

    def identify(self, authorization):
        """Return (name, user) for a valid bearer token, None when no token was sent."""
        if not authorization:
            return None
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise PermissionError("Malformed Authorization header")
        digest = hashlib.sha256(token.encode()).hexdigest()
        for name, user in self.users.items():
            if hmac.compare_digest(digest, user["digest"]):
                expires = user.get("expires_at")
                if isinstance(expires, str):
                    expires = datetime.fromisoformat(expires.replace("Z", "+00:00"))
                if expires and datetime.now(timezone.utc) >= expires:
                    raise PermissionError("Expired token")
                return name, user
        raise PermissionError("Unknown or revoked token")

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
        if not allowed & set(user["roles"]):
            raise PermissionError(f"{name} lacks a role for {action.replace('_', ' ')} "
                                  f"(needs {' or '.join(sorted(allowed))})")
        if asset_id and "risk_owner" in user["roles"] and not ({"ciso"} & set(user["roles"])) \
                and user["assets"] and asset_id not in user["assets"]:
            raise PermissionError(f"{name} is not the risk owner of {asset_id}")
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
        return {"authenticated": True, "user": name, "roles": user["roles"], "assets": user["assets"],
                "mode": self.mode, "permissions": sorted(a for a, r in PERMISSIONS.items() if r & set(user["roles"]))}

    @property
    def mode(self):
        return "enforced" if self.enforced else "open_lab"
