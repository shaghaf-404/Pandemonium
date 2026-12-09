"""Adapters for the Docker containment lab (docker/soarlab).

They do for real what the lab adapters do on the EVE-NG devices, with the
tools a Linux box has, so every playbook can be applied, verified and rolled
back on one PC:

* ``netfilter``: iptables chains on the lab firewall container stand in for
  the FortiGate edge policy (``PANDEMO_EDGE``) and the OPNsense core rules
  (``PANDEMO_CORE``);
* ``dockernet``: moving a container from the users network to the
  quarantine network is the switchport VLAN change;
* ``linuxacct``: locking an account on the directory box (``usermod -L -e 1``
  and killing its sessions) is the AD disable;
* ``agent``: ``pandemo-contain`` inside the workstation is the Wazuh active
  response script (the same file ships in configs/wazuh/active-response/).

Verification is a real reconnect: a probe runs inside the attacker's (or
the host's) container and must fail after apply and work again after
rollback. Container names come from the config, never from evidence.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..guards import CONTAINER_RE, GuardError, check_choice
from .base import Adapter, Call, Outcome


def _container(name: Any) -> str:
    return check_choice(name, CONTAINER_RE, "bad_container")


def dexec(container: str, *argv: str, purpose: str, expect_fail: bool = False) -> Call:
    return Call("docker", _container(container), purpose, "exec", None, ["exec", _container(container), *argv],
                expect_fail=expect_fail)


def probe_tcp(container: str, hostport: str, purpose: str, expect_fail: bool) -> Call:
    host, port = hostport.rsplit(":", 1)
    return dexec(container, "nc", "-z", "-w", "3", host, port, purpose=purpose, expect_fail=expect_fail)


def probe_http(container: str, hostport: str, purpose: str, expect_fail: bool) -> Call:
    return dexec(container, "curl", "-sS", "-o", "/dev/null", "--max-time", "4", "--fail", f"http://{hostport}/",
                 purpose=purpose, expect_fail=expect_fail)


class DockerLabAdapter(Adapter):
    def probe_container(self, ip: str) -> str | None:
        return (self.env.probes if self.env else {}).get(ip)

    def service(self, name: str) -> str:
        svc = (self.env.services if self.env else {}).get(name)
        if not svc:
            raise GuardError("no_service", f"docker lab service {name!r} is not configured")
        return svc

    def reconnect(self, out: Outcome, container: str | None, service: str, must_fail: bool, label: str,
                  kind: str = "http") -> None:
        """Run one reconnect probe and record it as a check."""
        if not container:
            self.check(out, label, None, f"no probe container for this address; {service} not tested")
            return
        target = self.service(service)
        maker = probe_http if kind == "http" else probe_tcp
        call = maker(container, target, f"{'must fail' if must_fail else 'must work'}: {container} -> {service} {target}", must_fail)
        r = self.send(call)
        out.results.append(r)
        self.check(out, label, r.ok, f"{container} -> {target}: {'blocked' if (r.ok and must_fail) else ('reachable' if r.ok else 'unexpected')}"
                   if r.sent else f"{container} -> {target} ({'must fail' if must_fail else 'must work'})")


class Netfilter(DockerLabAdapter):
    """iptables on the lab firewall: PANDEMO_EDGE (edge block) and PANDEMO_CORE (core isolation)."""

    name = "netfilter"
    device = "Docker lab firewall (iptables)"

    def __init__(self, settings, mode, env=None, sender=None, chain: str = "edge"):
        super().__init__(settings, mode, env, sender)
        self.chain_kind = chain

    @property
    def fw(self) -> str:
        return _container(self.settings.get("firewall", "pandemonium-soarlab-fw-1"))

    @property
    def chain(self) -> str:
        key = "edge_chain" if self.chain_kind == "edge" else "core_chain"
        return check_choice(self.settings.get(key, "PANDEMO_" + self.chain_kind.upper()), re.compile(r"^[A-Z_]{3,28}$"), "bad_chain")

    def rule_specs(self, ip: str, action_id: str) -> list[list[str]]:
        tag = ["-m", "comment", "--comment", f"pandemo:{action_id}"]
        if self.chain_kind == "edge":
            return [["-s", ip, *tag, "-j", "DROP"]]
        soc = self.service("soc").rsplit(":", 1)[0].rsplit(".", 1)[0] + ".0/24"
        return [["-s", ip, "-d", soc, *tag, "-j", "RETURN"], ["-d", ip, "-s", soc, *tag, "-j", "RETURN"],
                ["-s", ip, *tag, "-j", "DROP"], ["-d", ip, *tag, "-j", "DROP"]]

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        specs = self.rule_specs(p["ip"], action_id)
        # inserted at the top in order, so the SOC RETURN rules sit above the DROPs
        calls = [dexec(self.fw, "iptables", "-w", "-I", self.chain, str(i + 1), *spec,
                       purpose=f"insert rule {i + 1} in {self.chain}") for i, spec in enumerate(specs)]
        out = self.run("apply", calls, note="inserted above the ESTABLISHED accept, so open sessions drop too")
        out.state = {"chain": self.chain, "rules": specs}
        return out

    def counters(self, out: Outcome, action_id: str) -> int | None:
        r = self.send(dexec(self.fw, "iptables", "-w", "-L", self.chain, "-v", "-n", "-x", purpose="read the rule counters"))
        out.results.append(r)
        if not r.sent or not r.ok:
            return None
        pkts = 0
        for line in str(r.output).splitlines():
            if f"pandemo:{action_id}" in line and "DROP" in line:
                parts = line.split()
                if parts and parts[0].isdigit():
                    pkts += int(parts[0])
        return pkts

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        out = Outcome("verify", None)
        if self.chain_kind == "edge":
            self.reconnect(out, self.probe_container(p["ip"]), "web", True, "reconnect_fails")
        else:
            self.reconnect(out, self.probe_container(p["ip"]), "web", True, "host_cut_off_from_dmz")
            self.reconnect(out, self.probe_container(p["ip"]), "soc", False, "soc_still_reaches_host")
        n = self.counters(out, action_id)
        self.check(out, "firewall_counts_denies", None if n is None else n > 0,
                   f"{n} packets dropped by pandemo:{action_id}" if n is not None else "rule counters")
        return self.finish_verify(out)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        specs = state.get("rules") or self.rule_specs(p["ip"], action_id)
        calls = [dexec(self.fw, "iptables", "-w", "-D", self.chain, *spec, purpose="delete the rule") for spec in specs]
        out = self.run("rollback", calls)
        if not self.dry_run and out.ok:
            self.reconnect(out, self.probe_container(p["ip"]), "web", False, "reconnect_works_again")
        return out


class DockerNet(DockerLabAdapter):
    """Quarantine VLAN: move the host's container from the users network to the quarantine network."""

    name = "dockernet"
    device = "Docker lab switch (network attach / detach)"

    def container_for(self, ip: str) -> str:
        c = (self.settings.get("containers") or {}).get(ip)
        if not c:
            raise GuardError("no_port", f"no lab container is mapped for {ip}")
        return _container(c)

    @staticmethod
    def qip(ip: str) -> str:
        return "172.30.93." + ip.rsplit(".", 1)[1]

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        c, users, quar = self.container_for(p["ip"]), self.settings["users_network"], self.settings["quarantine_network"]
        q = self.qip(p["ip"])
        calls = [
            Call("docker", c, "unplug the host from the users VLAN", None, None, ["network", "disconnect", users, c]),
            Call("docker", c, "plug it into the quarantine VLAN", None, None, ["network", "connect", "--ip", q, quar, c]),
            dexec(c, "ip", "route", "replace", "172.30.0.0/16", "via", "172.30.93.254", purpose="route via the quarantine gateway"),
        ]
        out = self.run("apply", calls)
        out.state = {"container": c, "previous_ip": p["ip"], "quarantine_ip": q}
        return out

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        c = state.get("container") or self.container_for(p["ip"])
        out = Outcome("verify", None)
        r = self.send(Call("docker", c, "read the host's networks", None, None,
                           ["inspect", "-f", "{{json .NetworkSettings.Networks}}", c]))
        out.results.append(r)
        if r.sent:
            try:
                nets = set(json.loads(r.output or "{}"))
            except ValueError:
                nets = set()
            self.check(out, "port_in_quarantine", self.settings["quarantine_network"] in nets and self.settings["users_network"] not in nets,
                       f"networks: {sorted(nets)}")
        else:
            self.check(out, "port_in_quarantine", None, "host is on the quarantine network only")
        self.reconnect(out, c, "web", True, "host_cut_off_from_dmz")
        self.reconnect(out, c, "soc", False, "host_reaches_soc_only")
        return self.finish_verify(out)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        c = state.get("container") or self.container_for(p["ip"])
        users, quar = self.settings["users_network"], self.settings["quarantine_network"]
        calls = [
            Call("docker", c, "unplug from quarantine", None, None, ["network", "disconnect", quar, c]),
            Call("docker", c, "plug back into the users VLAN", None, None,
                 ["network", "connect", "--ip", state.get("previous_ip") or p["ip"], users, c]),
            dexec(c, "ip", "route", "replace", "172.30.0.0/16", "via", "172.30.96.254", purpose="route via the users gateway"),
        ]
        out = self.run("rollback", calls)
        if not self.dry_run and out.ok:
            self.reconnect(out, c, "web", False, "reconnect_works_again")
        return out


class LinuxAccount(DockerLabAdapter):
    """Directory account lockout on the lab's DC container (stands in for Disable-ADAccount)."""

    name = "linuxacct"
    device = "Docker lab directory host (usermod)"

    @property
    def dc(self) -> str:
        return _container(self.settings.get("container", "pandemonium-soarlab-dc01-1"))

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        u = p["user"]
        calls = [
            dexec(self.dc, "id", u, purpose="the account exists"),
            dexec(self.dc, "usermod", "-L", "-e", "1", u, purpose="lock the password and expire the account (stops key logons too)"),
            # the user name is a positional argument, never part of the script text
            dexec(self.dc, "sh", "-c", 'pkill -KILL -u "$1" || true', "_", u, purpose="end the account's open sessions"),
        ]
        return self.run("apply", calls)

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        u = p["user"]
        out = Outcome("verify", None)
        r = self.send(dexec(self.dc, "passwd", "-S", u, purpose="read the account status"))
        out.results.append(r)
        self.check(out, "account_locked", (" L " in f" {r.output} ") if r.sent else None, str(r.output or "status L")[:100])
        atk = self.probe_container(p.get("attacker_ip") or "")
        if atk:
            r2 = self.send(self._logon(u, atk, must_fail=True))
            out.results.append(r2)
            self.check(out, "logon_fails", r2.ok if r2.sent else None, f"ssh {u} from {atk}")
        return self.finish_verify(out)

    def _logon(self, user: str, atk: str, must_fail: bool) -> Call:
        ssh = self.service("ssh").rsplit(":", 1)[0]
        return dexec(atk, "sh", "-c", 'SSHPASS="$SOARLAB_USER_PASSWORD" sshpass -e ssh -o StrictHostKeyChecking=no '
                     '-o UserKnownHostsFile=/dev/null -o ConnectTimeout=4 "$1@$2" true', "_", user, ssh,
                     purpose=f"{'must fail' if must_fail else 'must work'}: log on as {user}", expect_fail=must_fail)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        out = self.run("rollback", [dexec(self.dc, "usermod", "-U", "-e", "", p["user"], purpose="unlock the account")])
        atk = self.probe_container(p.get("attacker_ip") or "")
        if not self.dry_run and out.ok and atk:
            r = self.send(self._logon(p["user"], atk, must_fail=False))
            out.results.append(r)
            self.check(out, "logon_works_again", r.ok, f"ssh {p['user']} from {atk}")
        return out


class Agent(DockerLabAdapter):
    """Endpoint agent: pandemo-contain inside the workstation (kill process, isolate host)."""

    name = "agent"
    device = "Docker lab endpoint agent (pandemo-contain)"

    def container_for(self, ip: str) -> str:
        c = (self.settings.get("containers") or {}).get(ip)
        if not c:
            raise GuardError("no_agent", f"no lab agent is mapped for {ip}")
        return _container(c)

    def apply(self, p: dict[str, Any], action_id: str) -> Outcome:
        c = self.container_for(p["ip"])
        calls = []
        if p.get("process"):
            calls.append(dexec(c, "/usr/local/bin/pandemo-contain", "kill", p["process"], purpose=f"kill {p['process']}"))
        if p.get("isolate", True):
            calls.append(dexec(c, "/usr/local/bin/pandemo-contain", "isolate", p["soc_ip"], purpose="isolate the endpoint (SOC stays reachable)"))
        out = self.run("apply", calls)
        out.state = {"container": c, "isolated": bool(p.get("isolate", True))}
        return out

    def verify(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        c = state.get("container") or self.container_for(p["ip"])
        out = Outcome("verify", None)
        if p.get("process"):
            r = self.send(dexec(c, "pgrep", "-x", p["process"], purpose=f"must fail: {p['process']} still running", expect_fail=True))
            out.results.append(r)
            self.check(out, "process_gone", r.ok if r.sent else None, f"pgrep -x {p['process']}")
        if p.get("isolate", True):
            self.reconnect(out, c, "web", True, "host_cut_off_from_dmz")
            self.reconnect(out, c, "soc", False, "soc_still_reachable")
        return self.finish_verify(out)

    def rollback(self, p: dict[str, Any], state: dict[str, Any], action_id: str) -> Outcome:
        c = state.get("container") or self.container_for(p["ip"])
        out = self.run("rollback", [dexec(c, "/usr/local/bin/pandemo-contain", "release", purpose="lift the isolation")],
                       note="a killed process is not restarted")
        if not self.dry_run and out.ok:
            self.reconnect(out, c, "web", False, "reconnect_works_again")
        return out
