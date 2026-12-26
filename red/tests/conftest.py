"""Shared fixtures for the Web & Session engine corpus (local, offline only)."""
from __future__ import annotations

import importlib.util
import pathlib
import sys
import threading

import pytest

from pandemonium_red.allowlist import Allowlist
from pandemonium_red.engines import (
    ApplicationContext,
    HttpClient,
    RequestBudget,
    SessionManager,
    WebSessionEngine,
)

_FIXTURE = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "apps" / "webapps.py"
_ACCESS_FIXTURE = (pathlib.Path(__file__).resolve().parent.parent
                   / "fixtures" / "apps" / "access_control_app.py")
_BOOKING_FIXTURE = (pathlib.Path(__file__).resolve().parent.parent
                    / "fixtures" / "apps" / "booking_app.py")
_LLM_FIXTURE = (pathlib.Path(__file__).resolve().parent.parent
                / "fixtures" / "apps" / "llm_rag_app.py")
_API_FIXTURE = (pathlib.Path(__file__).resolve().parent.parent
                / "fixtures" / "apps" / "vuln_api.py")
_API_FIXTURES = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "api"


@pytest.fixture(scope="session")
def llm_apps():
    """The deterministic synthetic AI/RAG applications (M02-04)."""
    spec = importlib.util.spec_from_file_location("pandemonium_llm_rag_fixtures",
                                                  _LLM_FIXTURE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def serve_llm_app(llm_apps):
    """Start a synthetic AI/RAG fixture on loopback; returns (app, base_url)."""
    running = []

    def _start(profile: str = "vulnerable-chatbot"):
        app = llm_apps.build(profile)
        server = llm_apps.serve(app, background=True)
        running.append(server)
        return app, f"http://127.0.0.1:{server.server_address[1]}"

    yield _start
    for server in running:
        server.shutdown()
        server.server_close()


@pytest.fixture(scope="session")
def webapps():
    spec = importlib.util.spec_from_file_location("pandemonium_web_fixtures", _FIXTURE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def access_apps():
    spec = importlib.util.spec_from_file_location("pandemonium_access_fixtures",
                                                  _ACCESS_FIXTURE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def serve_access_app(access_apps):
    """Start a vulnerable/secure multi-user fixture; returns (app, base_url)."""
    running = []

    def _start(kind: str = "vulnerable"):
        cls = (access_apps.VulnerableAccessApp if kind == "vulnerable"
               else access_apps.SecureAccessApp)
        app = cls()
        threading.Thread(target=app.serve_forever, kwargs={"poll_interval": 0.02},
                         daemon=True).start()
        running.append(app)
        return app, f"http://127.0.0.1:{app.server_address[1]}"

    yield _start
    for app in running:
        app.shutdown()
        app.server_close()


@pytest.fixture(scope="session")
def booking_apps():
    """The deterministic synthetic booking-workflow fixture (M02-03 SDCT)."""
    spec = importlib.util.spec_from_file_location("pandemonium_booking_fixtures",
                                                  _BOOKING_FIXTURE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def serve_booking_app(booking_apps):
    """Start a vulnerable/secure booking-workflow fixture; returns (app, base_url)."""
    running = []

    def _start(kind: str = "vulnerable"):
        cls = (booking_apps.VulnerableBookingApp if kind == "vulnerable"
               else booking_apps.SecureBookingApp)
        app = cls()
        threading.Thread(target=app.serve_forever, kwargs={"poll_interval": 0.02},
                         daemon=True).start()
        running.append(app)
        return app, f"http://127.0.0.1:{app.server_address[1]}"

    yield _start
    for app in running:
        app.shutdown()
        app.server_close()


@pytest.fixture
def serve_webapp(webapps):
    """Start a vulnerable/clean fixture app; returns (app, base_url)."""
    running = []

    def _start(kind: str = "vuln"):
        cls = webapps.VulnerableApp if kind == "vuln" else webapps.CleanApp
        app = cls()
        threading.Thread(target=app.serve_forever, kwargs={"poll_interval": 0.02},
                         daemon=True).start()
        running.append(app)
        return app, f"http://127.0.0.1:{app.server_address[1]}"

    yield _start
    for app in running:
        app.shutdown()
        app.server_close()


@pytest.fixture
def engine_runner():
    """Discover + run the engine against a local base URL (loopback allowlist)."""
    def _run(base: str, *, sinks=None, probes=None, budget=None, timeout: float = 3.0,
             entries=("127.0.0.1/32",)):
        allowlist = Allowlist.from_entries(list(entries))
        budget = budget or RequestBudget(max_requests=200, per_target=120)
        http = HttpClient(allowlist, budget, timeout=timeout, total_timeout=timeout + 2)
        ctx = ApplicationContext(asset_id="WEB-LOCAL", base_url=base.rstrip("/") + "/").crawl(http)
        engine = WebSessionEngine(stored_xss_sinks=sinks, session_probes=probes)
        return engine.run(ctx, SessionManager(), http, budget), budget, ctx

    return _run


@pytest.fixture(scope="session")
def api_apps():
    """The deterministic synthetic mobile backend profiles (M02-05)."""
    spec = importlib.util.spec_from_file_location("pandemonium_api_fixtures", _API_FIXTURE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def serve_api_app(api_apps):
    """Start the vulnerable/secure mobile API fixture; returns (app, base_url)."""
    running = []

    def _start(profile: str = "vulnerable"):
        app = api_apps.build(profile)
        api_apps.serve(app, background=True)
        running.append(app)
        return app, f"http://127.0.0.1:{app.server_address[1]}"

    yield _start
    for app in running:
        app.shutdown()
        app.server_close()


@pytest.fixture(scope="session")
def api_fixtures():
    """The on-disk OpenAPI / HAR / JSON corpus for the API engine."""
    return _API_FIXTURES
