"""Application context — the structured recon product the engines reason over.

Instead of handing the planner only an asset id and a criticality tier, we give
the engines a real picture of the target: its endpoints, forms and parameters,
the response headers it returns (for CORS / clickjacking / session checks), a
best-effort tech guess, and any OpenAPI or GraphQL surface. Engines consume this
to generate context-aware hypotheses — e.g. "this endpoint reflects `q` into a
<script> block, test XSS there", not "scan everything".
"""
from __future__ import annotations

import http.client as http_client
from dataclasses import dataclass, field
from urllib.parse import urljoin

from ..exceptions import TargetNotAllowedError
from ..redaction import sanitize_diagnostic
from .http import HttpClient, HttpPolicyError, ResponseParser


@dataclass
class Endpoint:
    url: str
    method: str = "GET"
    params: list[str] = field(default_factory=list)
    kind: str = "html"   # html | json | api | graphql
    form: "Form | None" = None


@dataclass
class Form:
    action: str
    method: str = "get"
    fields: list[str] = field(default_factory=list)
    #: Hidden input values, including anti-CSRF tokens and other state fields.
    hidden: dict[str, str] = field(default_factory=dict)
    #: Page that contained the form, used to refresh a token before submission.
    source_url: str = ""


@dataclass
class ApplicationContext:
    """What Red knows about one target application."""

    asset_id: str
    base_url: str
    endpoints: list[Endpoint] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    headers: dict = field(default_factory=dict)      # headers seen at base_url
    tech: list[str] = field(default_factory=list)
    openapi: dict | None = None
    graphql_schema: dict | None = None
    #: Structured discovery outcome. Empty/``ok`` means discovery succeeded;
    #: otherwise the campaign surfaces a sanitized diagnostic instead of
    #: silently treating the target as having no endpoints.
    discovery_state: str = "ok"
    discovery_error: str = ""
    exercise_run_id: str = ""
    #: Operator-defined sensitive field names, propagated to diagnostics.
    sensitive_names: tuple = ()
    #: The planner's engine-execution strategy preference, carried generically
    #: from the planner/CLI to an engine through the shared ``run(ctx, ...)``
    #: interface. Empty means "unset"; the access-control engine reads it to
    #: decide between Traditional Mode and the additive SDCT strategy (default
    #: behaviour is unchanged when it is empty). Other engines ignore it.
    strategy: str = ""

    # -- queries engines use ----------------------------------------------

    def endpoints_with_params(self) -> list[Endpoint]:
        return [e for e in self.endpoints if e.params]

    def endpoints_of_kind(self, kind: str) -> list[Endpoint]:
        return [e for e in self.endpoints if e.kind == kind]

    def add_endpoint(self, url: str, method: str = "GET", params=None, kind: str = "html",
                     form: "Form | None" = None) -> None:
        self.endpoints.append(Endpoint(url=url, method=method, params=list(params or []),
                                       kind=kind, form=form))

    # -- shallow discovery (one hop) --------------------------------------

    def crawl(self, http: HttpClient, max_links: int = 20) -> "ApplicationContext":
        """Populate the context by fetching the base URL once.

        Records response headers, extracts links (as endpoints, with their query
        params) and forms. Deeper crawling / spec ingestion is done by the
        individual engines. A failure is recorded in ``discovery_state`` /
        ``discovery_error`` (sanitized) so recon never crashes a run and the
        campaign does not mistake a blocked target for an empty application.
        """
        try:
            resp = http.get(self.base_url)
        except TargetNotAllowedError as exc:
            self.discovery_state = "blocked"
            self.discovery_error = sanitize_diagnostic(str(exc), extra_keys=self.sensitive_names)
            return self
        except (HttpPolicyError, OSError, http_client.HTTPException) as exc:
            self.discovery_state = "transport_error"
            self.discovery_error = sanitize_diagnostic(
                f"{type(exc).__name__}: {exc}", extra_keys=self.sensitive_names)
            return self
        except Exception as exc:  # keep campaign alive, but never hide the failure
            self.discovery_state = "internal_error"
            self.discovery_error = sanitize_diagnostic(
                f"{type(exc).__name__}: {exc}", extra_keys=self.sensitive_names)
            return self
        self.headers = resp.headers
        server = resp.header("Server")
        if server:
            self.tech.append(server)

        seen = {self.base_url}
        for link in ResponseParser.links(resp.body, self.base_url)[:max_links]:
            if link in seen:
                continue
            seen.add(link)
            params = ResponseParser.query_params(link)
            self.add_endpoint(link, "GET", params=params, kind="html")
        for form_data in ResponseParser.forms(resp.body):
            action = urljoin(self.base_url, form_data["action"] or self.base_url)
            form = Form(action=action, method=form_data["method"],
                        fields=form_data["fields"],
                        hidden=dict(form_data.get("hidden") or {}),
                        source_url=self.base_url)
            self.forms.append(form)
            self.add_endpoint(action, form.method.upper(), params=form.fields,
                              kind="html", form=form)
        return self
