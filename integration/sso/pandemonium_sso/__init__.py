"""Lightweight, additive SSO for the Pandemonium consoles."""
from .config import Settings
from .rbac import BUSINESS_ROLES, ROLE_PERMISSIONS, permissions_for
from .verify import (
    AuthenticationError,
    AuthorizationError,
    Identity,
    SSOError,
    TokenVerifier,
    authenticate,
    install_fastapi_middleware,
    optional_identity,
    require_permission,
    require_permissions,
    require_role,
    require_roles,
    sso_enabled,
    verify_token,
)

__all__ = [
    "AuthenticationError",
    "AuthorizationError",
    "BUSINESS_ROLES",
    "Identity",
    "ROLE_PERMISSIONS",
    "SSOError",
    "Settings",
    "TokenVerifier",
    "authenticate",
    "install_fastapi_middleware",
    "optional_identity",
    "permissions_for",
    "require_permission",
    "require_permissions",
    "require_role",
    "require_roles",
    "sso_enabled",
    "verify_token",
]
__version__ = "0.1.0"
