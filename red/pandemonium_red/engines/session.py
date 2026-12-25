"""Session & identity management for authenticated, multi-user testing.

The access-control and API engines need several identities with known roles and
ownership so they can tell a *legitimate* access denial from a *confirmed*
authorization flaw. This module models synthetic accounts, logs them in through
the shared HTTP client (capturing cookies or a bearer token), and hands out an
``AuthContext`` (the headers to send) per identity. Credentials here are for
disposable lab accounts only.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .http import HttpClient


@dataclass
class SyntheticAccount:
    """A disposable lab identity with a known role and the objects it owns."""

    username: str
    password: str = ""
    role: str = "user"                       # e.g. user | admin
    owns: list[str] = field(default_factory=list)   # object ids this account legitimately owns
    token: str | None = None
    cookies: dict = field(default_factory=dict)


@dataclass
class AuthContext:
    """The concrete headers to send for one identity (or anonymous)."""

    name: str
    headers: dict = field(default_factory=dict)

    @property
    def is_anonymous(self) -> bool:
        return not self.headers


class SessionManager:
    """Holds synthetic accounts and builds their auth contexts."""

    def __init__(self) -> None:
        self.accounts: dict[str, SyntheticAccount] = {}

    def add_account(self, account: SyntheticAccount) -> SyntheticAccount:
        self.accounts[account.username] = account
        return account

    def anonymous(self) -> AuthContext:
        return AuthContext(name="anonymous", headers={})

    def auth(self, username: str) -> AuthContext:
        """Build the auth headers for a logged-in account (token or cookies)."""
        acct = self.accounts[username]
        headers: dict = {}
        if acct.token:
            headers["Authorization"] = f"Bearer {acct.token}"
        if acct.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in acct.cookies.items())
        return AuthContext(name=username, headers=headers)

    def login(
        self,
        http: HttpClient,
        login_url: str,
        username: str,
        *,
        as_json: bool = False,
        token_field: str = "token",
        user_field: str = "username",
        pass_field: str = "password",
    ) -> AuthContext:
        """Log an account in and capture its cookie and/or token.

        Works with a form login (default) or a JSON login (``as_json``). Any
        ``Set-Cookie`` is stored; if the JSON body carries ``token_field`` it is
        stored as a bearer token. Only a 2xx response may establish an identity:
        a 3xx/4xx/5xx response is cleared and yields an anonymous context.
        """
        acct = self.accounts[username]
        if as_json:
            body = json.dumps({user_field: acct.username, pass_field: acct.password})
            resp = http.post(login_url, data=body, headers={"Content-Type": "application/json"})
        else:
            from urllib.parse import urlencode
            body = urlencode({user_field: acct.username, pass_field: acct.password})
            resp = http.post(login_url, data=body,
                             headers={"Content-Type": "application/x-www-form-urlencoded"})

        if not 200 <= resp.status < 300:
            acct.token = None
            acct.cookies.clear()
            return self.auth(username)

        set_cookie = resp.header("Set-Cookie")
        if set_cookie:
            cookie = set_cookie.split(";", 1)[0]
            if "=" in cookie:
                k, v = cookie.split("=", 1)
                acct.cookies[k] = v
        try:
            data = json.loads(resp.body)
            if isinstance(data, dict) and data.get(token_field):
                acct.token = str(data[token_field])
        except (ValueError, TypeError):
            pass
        return self.auth(username)
