"""Optional real-browser oracle (Playwright) with an explicit capability boundary.

The deterministic DOM parser in ``engines.web_session`` remains the default
offline verifier.  When Playwright and a Chromium browser are installed, this
module can independently confirm JavaScript execution and iframe framing in a
fresh headless context.  Every navigation is allowlist-checked and bounded.
"""
from __future__ import annotations

import importlib.util
import os
from dataclasses import dataclass
from urllib.parse import urlsplit

from .allowlist import Allowlist
from .target import InvalidTargetError, validate_target


class BrowserUnavailable(RuntimeError):
    """Playwright or a usable browser binary is not installed."""


@dataclass(frozen=True)
class BrowserObservation:
    executed: bool
    detail: str


class BrowserOracle:
    """A small, per-check Playwright wrapper.

    The caller must pass an allowlist.  No real user profile, downloads, or
    unrestricted navigation is used; each check gets a fresh context that is
    always closed in ``finally``.
    """

    def __init__(self, allowlist: Allowlist, timeout_ms: int = 3000) -> None:
        self.allowlist = allowlist
        self.timeout_ms = max(500, min(int(timeout_ms), 10_000))

    @staticmethod
    def available() -> bool:
        """Whether Playwright *and* a Chromium binary can be used right now.

        This is deliberately a capability probe, not a hard dependency check:
        callers fall back to the deterministic DOM oracle when it is false.  A
        missing browser binary is the common case even when the Python package
        is installed, so checking only ``find_spec`` would turn an optional
        capability into a runtime failure.
        """
        if importlib.util.find_spec("playwright") is None:
            return False
        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as playwright:
                executable = playwright.chromium.executable_path
                return bool(executable and os.path.exists(executable))
        except Exception:
            return False

    def _approved(self, url: str) -> str:
        if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
            raise ValueError("browser navigation requires an absolute http(s) URL")
        if len(url) > 4096:
            raise ValueError("browser target is too long")
        parts = urlsplit(url)
        if parts.username or parts.password or not parts.hostname:
            raise ValueError("browser target must not carry userinfo and must have a host")
        # The shared target validator is intentionally query-free (it is used for
        # shell/tool targets).  Browser checks need a payload query, so validate the
        # origin with it and then enforce the same allowlist on the full URL.
        try:
            validate_target(f"{parts.scheme}://{parts.netloc}")
        except InvalidTargetError as exc:
            raise ValueError(f"browser target is invalid: {exc}") from exc
        if not self.allowlist.is_allowed(url):
            raise ValueError("browser target is outside the allowlist")
        return url

    def _guard_requests(self, page) -> None:
        """Abort any browser sub-request outside the allowlist."""
        def _guard(route):
            request_url = route.request.url
            if request_url.startswith(("http://", "https://")) \
                    and not self.allowlist.is_allowed(request_url):
                route.abort()
            else:
                route.continue_()

        page.route("**/*", _guard)

    def verify_xss(self, url: str, token: str) -> BrowserObservation:
        """Navigate to an approved URL and report whether ``alert(token)`` ran."""
        target = self._approved(url)
        try:
            from playwright.sync_api import Error as PlaywrightError, sync_playwright
        except ImportError as exc:
            raise BrowserUnavailable("playwright is not installed") from exc
        fired: list[str] = []
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                context = browser.new_context(accept_downloads=False,
                                              java_script_enabled=True)
                page = context.new_page()
                page.set_default_timeout(self.timeout_ms)
                page.set_default_navigation_timeout(self.timeout_ms)
                self._guard_requests(page)
                page.on("dialog", lambda dialog: (fired.append(dialog.message), dialog.dismiss()))
                try:
                    page.goto(target, wait_until="domcontentloaded",
                              timeout=self.timeout_ms)
                    page.wait_for_timeout(100)
                    if not self.allowlist.is_allowed(page.url):
                        raise BrowserUnavailable("browser navigated outside the allowlist")
                    return BrowserObservation(
                        executed=any(token in message for message in fired),
                        detail=("dialog fired with the probe token" if fired
                                else "no matching dialog observed"),
                    )
                finally:
                    context.close()
                    browser.close()
        except PlaywrightError as exc:
            raise BrowserUnavailable(f"browser execution failed: {exc}") from exc

    def frameable(self, url: str) -> BrowserObservation:
        """Load an approved URL in a local iframe and report whether it framed."""
        target = self._approved(url)
        try:
            from playwright.sync_api import Error as PlaywrightError, sync_playwright
        except ImportError as exc:
            raise BrowserUnavailable("playwright is not installed") from exc
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                context = browser.new_context(accept_downloads=False,
                                              java_script_enabled=False)
                page = context.new_page()
                page.set_default_timeout(self.timeout_ms)
                page.set_default_navigation_timeout(self.timeout_ms)
                self._guard_requests(page)
                try:
                    page.set_content(
                        '<!doctype html><html><body><iframe id="probe" '
                        f'src="{target}" style="width:200px;height:100px"></iframe>'
                        '</body></html>')
                    page.wait_for_timeout(500)
                    frames = [f for f in page.frames if f.url != "about:blank"]
                    loaded = any(f.url.rstrip("/") == target.rstrip("/") for f in frames)
                    return BrowserObservation(
                        executed=loaded,
                        detail=f"loaded_frames={len(frames)}",
                    )
                finally:
                    context.close()
                    browser.close()
        except PlaywrightError as exc:
            raise BrowserUnavailable(f"browser execution failed: {exc}") from exc
