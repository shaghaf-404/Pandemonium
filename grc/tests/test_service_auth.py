"""Service identities for evidence from Red and Blue (SRS M01-04, M01-05, M01-06, E04-01)."""

import http.client
import json
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import evidence_relay  # noqa: E402
import make_services  # noqa: E402
import server  # noqa: E402
from auth import Directory, services_from_env  # noqa: E402
from test_rbac import digest  # noqa: E402
from test_server import EXAMPLES, GRC, GrcFixture, example  # noqa: E402

RED, BLUE = "red-service-token", "blue-service-token"


def service(token, permission, **extra):
    return {"token_sha256": digest(token), "permissions": [permission], **extra}


class ServiceFixture(GrcFixture):
    ingest_auth = "required"

    def setUp(self):
        super().setUp()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.users.update({
            "ciso-01": {"token_sha256": digest("ciso"), "roles": ["ciso"]},
            "admin-01": {"token_sha256": digest("admin"), "roles": ["administrator"]},
            "audit-01": {"token_sha256": digest("audit"), "roles": ["auditor"]},
        })
        self.services = {"svc-red": service(RED, "submit_findings"), "svc-blue": service(BLUE, "submit_incidents")}
        handler = partial(server.Handler, assets=server.load_assets(EXAMPLES / "assets.json"), database=self.database,
                          users=self.users, corpus=self.corpus, services=self.services, ingest_auth=self.ingest_auth)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def log(self):
        return self.call("/api/v1/audit-log", token="audit")[1]


class EvidenceNeedsAServiceTest(ServiceFixture):
    def test_missing_and_invalid_credentials_get_401_and_store_nothing(self):
        for token in (None, "wrong", RED + "x"):
            for path, body in (("/api/v1/findings", example("finding.json")), ("/api/v1/incidents", example("incident.json"))):
                with self.subTest(token=token, path=path):
                    self.assertEqual(self.call(path, body, token=token)[0], 401)
        self.assertEqual(self.call("/api/v1/risk-register")[1]["count"], 0)
        self.assertEqual(self.log()["entries"], [], "an unknown caller cannot grow the audit chain")

    def test_each_service_may_submit_only_its_own_evidence(self):
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"), token=BLUE)[0], 403)
        self.assertEqual(self.call("/api/v1/incidents", example("incident.json"), token=RED)[0], 403)
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"), token=RED)[0], 201)
        self.assertEqual(self.call("/api/v1/incidents", example("incident.json"), token=BLUE)[0], 201)
        self.assertEqual(self.risk()["posture"]["before_after"]["before"], 20)

    def test_a_service_cannot_act_as_a_person(self):
        proposal = {**example("treatment.json"), "decision": "accept", "action": "none"}
        approval = {**proposal, "status": "approved", "provenance": "human_approved", "approval_reason": "no"}
        self.assertEqual(self.call("/api/v1/treatments", proposal, token="admin")[0], 201)
        attempts = [("/api/v1/treatments", approval), ("/api/v1/assets/import", {"assets": []}),
                    ("/api/v1/policies/approve", {"policy_id": "P", "version": 1, "decision": "approve", "rationale": "x"}),
                    ("/api/v1/org-controls", {"org_controls": []}), ("/api/v1/compliance/map", {"source": "x", "text": "y"}),
                    ("/api/v1/breach-clocks", {"clock_id": "c", "action": "notified", "rationale": "x"})]
        for path, body in attempts:
            with self.subTest(path=path):
                status, reply = self.call(path, body, token=RED)
                self.assertEqual(status, 403)
                self.assertIn("service identity", reply["error"])
        self.assertEqual(self.call("/api/v1/audit-log", token=RED)[0], 403)
        self.assertEqual(self.call("/api/v1/whoami", token=RED)[1]["permissions"], ["submit_findings"])

    def test_people_need_the_administrator_role_to_submit_evidence(self):
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"), token="audit")[0], 403)
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"), token="ciso")[0], 403)
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"), token="admin")[0], 201)

    def test_repeats_and_changed_repeats_behave_as_before(self):
        finding = example("finding.json")
        seen = [self.call("/api/v1/findings", body, token=RED)[0]
                for body in (finding, finding, {**finding, "title": "Changed"})]
        self.assertEqual(seen, [201, 200, 409])

    def test_payload_is_still_validated_after_sign_in(self):
        self.assertEqual(self.call("/api/v1/findings", {"finding_id": "x"}, token=RED)[0], 422)
        self.assertEqual(self.call("/api/v1/findings", {**example("finding.json"), "exploit_status": "unverified"}, token=RED)[0], 422)
        self.assertEqual(self.call("/api/v1/findings", {"finding_id": "x"})[0], 401, "no validation detail for unknown callers")

    def test_a_status_report_needs_a_known_caller(self):
        proposal = {**example("treatment.json")}
        self.call("/api/v1/treatments", proposal, token="admin")
        self.assertEqual(self.call("/api/v1/treatments", {**proposal, "status": "approved", "provenance": "human_approved",
                                                          "approval_reason": "Fix agreed"}, token="ciso")[0], 201)
        applied = {**proposal, "status": "applied", "applied_at": "2026-12-05T11:00:00Z", "verification": "Retested"}
        self.assertEqual(self.call("/api/v1/treatments", applied)[0], 403)
        self.assertEqual(self.call("/api/v1/treatments", applied, token="admin")[0], 201)

    def test_audit_names_the_service_and_never_the_token(self):
        self.call("/api/v1/findings", example("finding.json"), token=RED)
        self.call("/api/v1/incidents", example("incident.json"), token=RED)
        log = self.log()
        stored, refused = log["entries"]
        self.assertEqual((stored["actor"], stored["actor_kind"], stored["authenticated"], stored["status"]),
                         ("svc-red", "service", True, 201))
        self.assertEqual((refused["actor"], refused["action"], refused["status"]), ("svc-red", "POST /api/v1/incidents", 403))
        self.assertTrue(log["chain_valid"])
        raw = self.database.read_bytes()
        for secret in (RED, BLUE, digest(RED), "admin-token"):
            self.assertNotIn(secret.encode(), raw)

    def test_a_refusal_is_in_the_audit_log_before_the_caller_sees_it(self):
        write = server.Handler.audit

        def slow(handler, *args):
            time.sleep(0.3)
            write(handler, *args)
        with mock.patch.object(server.Handler, "audit", slow):
            self.assertEqual(self.call("/api/v1/incidents", example("incident.json"), token=RED)[0], 403)
            self.assertEqual([entry["status"] for entry in self.log()["entries"]], [403])

    def test_a_refusal_stays_a_refusal_when_the_audit_log_cannot_be_written(self):
        with mock.patch.object(server.Handler, "audit", side_effect=sqlite3.OperationalError("locked")):
            self.assertEqual(self.call("/api/v1/incidents", example("incident.json"), token=RED)[0], 403)

    def test_health_shows_how_evidence_is_protected(self):
        self.assertEqual(self.call("/api/v1/health")[1]["ingest_auth"], "required")


class OpenDevelopmentModeTest(ServiceFixture):
    ingest_auth = "open"

    def test_no_token_is_accepted_but_a_wrong_token_is_not(self):
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"), token="wrong")[0], 401)
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 201)
        self.assertEqual(self.call("/api/v1/health")[1]["ingest_auth"], "open")
        self.assertFalse(self.log()["entries"][0]["authenticated"])


class DirectoryRulesTest(unittest.TestCase):
    def test_unsafe_service_files_are_refused(self):
        human = {"ciso-01": {"token_sha256": digest("same"), "roles": ["ciso"]}}
        for entry in (service("t", "approve_policy"), {**service("t", "submit_findings"), "roles": ["ciso"]},
                      {"token_sha256": "raw-token", "permissions": ["submit_findings"]}, service("same", "submit_findings"),
                      {"token_sha256": [digest(x) for x in "abc"], "permissions": ["submit_findings"]},
                      {"token_sha256": digest("t"), "permissions": []}):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                Directory(human, None, {"svc-red": entry})
        with self.assertRaises(ValueError):
            Directory(ingest_auth="off")

    def test_expired_service_token_is_refused(self):
        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        directory = Directory(services={"svc-red": service(RED, "submit_findings", expires_at=past)})
        with self.assertRaisesRegex(PermissionError, "Expired"):
            directory.authorize_ingest(f"Bearer {RED}", "submit_findings")

    def test_digests_can_come_from_the_environment(self):
        found = services_from_env({"GRC_BLUE_SERVICE_TOKEN_SHA256": digest(BLUE), "GRC_RED_SERVICE_TOKEN_SHA256": ""})
        self.assertEqual(found, {"svc-blue": {"token_sha256": [digest(BLUE)], "permissions": ["submit_incidents"]}})
        self.assertEqual(Directory(services=found).authorize_ingest(f"Bearer {BLUE}", "submit_incidents"), "svc-blue")


class RotationTest(unittest.TestCase):
    def test_rotation_overlaps_and_then_retires_the_old_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "services.json"
            first = make_services.create(target)
            self.assertEqual(make_services.create(target), {}, "existing identities are never replaced")
            second = make_services.rotate(target, "svc-red")

            def works(token):
                try:
                    return Directory(services=json.loads(target.read_text())).authorize_ingest(f"Bearer {token}", "submit_findings")
                except PermissionError:
                    return None
            self.assertEqual([works(first["svc-red"]), works(second["svc-red"])], ["svc-red", "svc-red"])
            with self.assertRaises(SystemExit):
                make_services.rotate(target, "svc-red")
            make_services.retire(target, "svc-red")
            self.assertEqual([works(first["svc-red"]), works(second["svc-red"])], [None, "svc-red"])
            for token in (*first.values(), *second.values()):
                self.assertNotIn(token, target.read_text())


class StartupTest(unittest.TestCase):
    def start(self, *extra, **env):
        """The access line and warnings of a real start; the process is stopped at once."""
        import os
        with tempfile.TemporaryDirectory() as tmp:
            users = Path(tmp) / "users.json"
            users.write_text(json.dumps({"ciso-01": {"token_sha256": digest("ciso"), "roles": ["ciso"]}}))
            command = [sys.executable, str(GRC / "server.py"), "--db", str(Path(tmp) / "g.sqlite3"), "--port", "0"]
            command += [str(users) if part == "USERS" else part for part in extra]
            clean = {k: v for k, v in os.environ.items() if not k.startswith("GRC_")}
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env={**clean, **env})
            lines = []
            for line in process.stdout:
                lines.append(line)
                if line.startswith("GRC listening"):
                    break
            process.terminate()
            process.wait()
            process.stdout.close()
            return "".join(lines)

    def test_enforced_sign_in_without_services_fails_closed(self):
        shown = self.start("--users", "USERS")
        self.assertIn("evidence=required services=none", shown)
        self.assertIn("cannot submit evidence", shown)

    def test_open_mode_is_loud_and_must_be_chosen_when_users_exist(self):
        self.assertIn("evidence=open", self.start())
        shown = self.start("--users", "USERS", GRC_INGEST_AUTH="open")
        self.assertIn("evidence=open", shown)
        self.assertIn("WITHOUT a token", shown)

    def test_a_missing_services_file_does_not_open_the_endpoints(self):
        self.assertIn("evidence=required", self.start(GRC_SERVICES_FILE="/nonexistent/services.json"))


class OtherWebSitesTest(GrcFixture):
    """Open mode has no token, so a page on another site must not write through a visitor's browser (pull request 60)."""

    def send(self, path="/api/v1/incidents", body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port, timeout=10)
        self.addCleanup(connection.close)
        connection.request("POST", path, json.dumps(body or example("incident.json")),
                           {k.replace("_", "-"): v for k, v in headers.items()})
        return connection.getresponse().status

    def test_a_page_of_another_site_cannot_write(self):
        port = self.httpd.server_port
        for name, headers in {
            "simple POST": {"Content_Type": "text/plain", "Origin": "https://example.org"},
            "JSON": {"Content_Type": "application/json", "Origin": "https://example.org"},
            "sandboxed page": {"Content_Type": "text/plain", "Origin": "null"},
            "other local port": {"Origin": f"http://127.0.0.1:{port + 1}"},
            "rebound DNS name": {"Host": f"attacker.example:{port}", "Origin": f"http://attacker.example:{port}"},
            "address as a prefix": {"Host": "127.0.0.1.attacker.example", "Origin": "http://127.0.0.1.attacker.example"},
            "broken host": {"Host": "[", "Origin": "http://["},
            "fetch metadata only": {"Sec_Fetch_Site": "cross-site"},
        }.items():
            with self.subTest(name):
                self.assertEqual(self.send(**headers), 403)
        self.assertEqual(self.send("/api/v1/treatments", example("treatment.json"), Origin="https://example.org"), 403)
        self.assertEqual(self.call("/api/v1/incidents")[1], [])

    def test_the_dashboard_and_programs_still_can(self):
        port = self.httpd.server_port
        self.assertEqual(self.send(), 201, "a program sends no Origin")
        for host in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}", "10.10.98.20:8765"):
            with self.subTest(host):
                self.assertEqual(self.send(Host=host, Origin=f"http://{host}", Sec_Fetch_Site="same-origin"), 200)


class RelayTest(ServiceFixture):
    """The relay lets an unchanged Red or Blue client work against a GRC that requires a token."""

    def setUp(self):
        super().setUp()
        self.relay = evidence_relay.server(self.base, BLUE)
        threading.Thread(target=self.relay.serve_forever, daemon=True).start()
        self.direct, self.base = self.base, f"http://127.0.0.1:{self.relay.server_port}"

    def tearDown(self):
        self.relay.shutdown()
        self.relay.server_close()
        super().tearDown()

    def test_reads_and_evidence_pass_and_nothing_else_does(self):
        self.assertEqual(len(self.call("/api/v1/assets/profile")[1]), 6)
        self.assertEqual(self.call("/api/v1/incidents", example("incident.json"))[0], 201)
        self.assertEqual(self.call("/api/v1/findings", example("finding.json"))[0], 403, "Blue's token cannot send findings")
        for path in ("/api/v1/treatments", "/api/v1/incidents/../policies/approve"):
            self.assertEqual(self.call(path, {"x": 1})[0], 403)
        self.assertEqual(self.call("/dashboard")[0], 404)

    def send(self, method="POST", path="/api/v1/incidents", **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.relay.server_port, timeout=10)
        self.addCleanup(connection.close)
        body = json.dumps(example("incident.json")) if method == "POST" else None
        connection.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
        return connection.getresponse().status

    def test_a_web_page_cannot_submit_evidence_through_the_relay(self):
        """A page may send a simple cross-origin POST to a loopback port; it must never get the service token attached."""
        json_type = "application/json"
        for name, headers in {
            "simple cross-origin POST": {"Content_Type": "text/plain", "Origin": "https://example.org"},
            "JSON with an origin": {"Content_Type": json_type, "Origin": "https://example.org"},
            "sandboxed page": {"Content_Type": json_type, "Origin": "null"},
            "no origin, not JSON": {"Content_Type": "text/plain"},
            "form": {"Content_Type": "application/x-www-form-urlencoded"},
            "no content type": {},
            "rebound DNS name": {"Content_Type": json_type, "Host": "attacker.example:8770"},
            "loopback as a prefix": {"Content_Type": json_type, "Host": "127.0.0.1.attacker.example"},
            "broken host": {"Content_Type": json_type, "Host": "["},
        }.items():
            with self.subTest(name):
                self.assertEqual(self.send(**headers), 403)
        self.assertEqual(self.send("OPTIONS", Origin="https://example.org"), 501, "a preflight request gets no permission")
        self.assertEqual(self.send("GET", "/api/v1/assets/profile", Host="attacker.example"), 403)
        self.assertNotIn("inc-0042", json.dumps(self.call("/api/v1/incidents")[1]))

    def test_a_program_on_this_computer_still_can(self):
        self.assertEqual(self.send(Content_Type="application/json; charset=utf-8", Host="localhost:8770"), 201)


if __name__ == "__main__":
    unittest.main()
