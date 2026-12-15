"""Flow features for the ML layer, built from labeled Blue events.

One row per Zeek connection (``sensor: zeek``, ``category: flow``). Zeek's
protocol logs for the same connection (HTTP, DNS, TLS, files, SSH) are joined
on the Zeek uid, and per-host rates over 1 and 5 minute windows are added, as
the master plan lists. Nothing that names the network is a feature (no IP
addresses, no Zeek local/remote flags, no source port), so a model trained on
one dataset can be tested on another (experiment E4).

Rows are split into train, validation and test by whole time blocks, never
by random row: the public datasets have no exercise runs, so 2-minute blocks
of capture time stand in for runs (pattern train, train, val, train, test).
Every block's flows land in the same split, and each attack that lasts more
than ten minutes reaches all three splits.

    pandemonium-blue ml features var/normalized/cic-friday/labeled.jsonl --name cic-friday
"""
from __future__ import annotations

import json
import math
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import numpy as np

from ..sigma import parse_ts

BLOCK_SEC = 120.0
SPLIT_PATTERN = ("train", "train", "val", "train", "test")
SPLITS = ("train", "val", "test")
FAILED_STATES = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}
STATES = ("SF", "S0", "S1", "S2", "S3", "REJ", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH")
HISTORY_FLAGS = "ShADadFfRrTtCcWwIiQq^"
SERVICES = ("http", "ssl", "dns", "ssh", "ftp", "ftp-data", "smtp", "imap", "pop3", "smb", "dce_rpc", "gssapi",
            "ntlm", "krb", "sip", "snmp", "dhcp", "irc", "ldap", "rdp", "mysql")
QTYPES = ("A", "AAAA", "PTR", "TXT", "MX", "ANY", "SOA", "SRV", "NS", "CNAME")
_SPECIAL = set("%'\"<>;()|`$\\{}")


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


@dataclass
class _Aux:
    http_n: int = 0
    http_post: int = 0
    http_status_max: int = 0
    http_err: int = 0
    url_len_max: int = 0
    url_special_max: int = 0
    url_query: int = 0
    ua_len: int = 0
    ua_missing: int = 0
    body_len: int = 0
    dns_n: int = 0
    dns_qlen: int = 0
    dns_labels: int = 0
    dns_label_max: int = 0
    dns_entropy: float = 0.0
    dns_nx: int = 0
    dns_qtype: str = ""
    tls_n: int = 0
    tls_established: int = 0
    tls_sni: int = 0
    files_n: int = 0
    files_bytes: int = 0
    ssh_attempts: int = 0
    ssh_success: int = 0


#: Red's exercise tags (SRS M01-03). They join events to a run for scoring only
#: and must never shape a feature (DEP-02): a "run-0042" token that Red puts
#: in the User-Agent when it cannot set a header would otherwise lengthen
#: ``ua_len`` on attack traffic only. They are cut out before any text feature.
_EXERCISE_TAG = re.compile(r"\s*\(?\brun-[0-9]{4,}\b\)?|x-exercise-run-id[^&;]*|x-attack-stage[^&;]*", re.IGNORECASE)


def strip_exercise_tags(text: str) -> str:
    return _EXERCISE_TAG.sub("", text or "").strip()


def _aux_update(aux: _Aux, e: dict[str, Any]) -> None:
    cat, d = e.get("category"), e.get("details") or {}
    if cat == "http":
        aux.http_n += 1
        aux.http_post += d.get("method") == "POST"
        status = d.get("status") or 0
        aux.http_status_max = max(aux.http_status_max, status)
        aux.http_err += status >= 400
        url = strip_exercise_tags(d.get("url") or "")
        aux.url_len_max = max(aux.url_len_max, len(url))
        aux.url_special_max = max(aux.url_special_max, sum(c in _SPECIAL for c in url))
        aux.url_query += "?" in url
        ua = strip_exercise_tags(d.get("user_agent") or "")
        aux.ua_len = max(aux.ua_len, len(ua))
        aux.ua_missing += not ua
        aux.body_len += d.get("request_body_len") or 0
    elif cat == "dns":
        aux.dns_n += 1
        q = d.get("query") or ""
        labels = [x for x in q.split(".") if x]
        aux.dns_qlen = max(aux.dns_qlen, len(q))
        aux.dns_labels = max(aux.dns_labels, len(labels))
        aux.dns_label_max = max(aux.dns_label_max, max((len(x) for x in labels), default=0))
        aux.dns_entropy = max(aux.dns_entropy, entropy(q))
        aux.dns_nx += d.get("rcode") == "NXDOMAIN"
        aux.dns_qtype = aux.dns_qtype or str(d.get("qtype") or "")
    elif cat == "tls":
        aux.tls_n += 1
        aux.tls_established += bool(d.get("established"))
        aux.tls_sni += bool(d.get("sni"))
    elif cat == "file":
        aux.files_n += 1
        aux.files_bytes += d.get("size") or 0
    elif cat == "ssh":
        aux.ssh_attempts = max(aux.ssh_attempts, d.get("auth_attempts") or 0)
        aux.ssh_success += bool(d.get("auth_success"))


FLOW_FEATURES = [
    "duration", "bytes_out", "bytes_in", "pkts_out", "pkts_in", "bytes_ratio", "pkt_ratio",
    "bytes_per_pkt_out", "bytes_per_pkt_in", "is_tcp", "is_udp", "is_icmp", "dst_port", "dst_port_wellknown",
    "dst_port_registered", "src_port_wellknown", "history_len",
    *[f"state_{s}" for s in STATES], *[f"hist_{c if c != '^' else 'flip'}{'_up' if c.isupper() else ''}" for c in HISTORY_FLAGS],
    *[f"svc_{s.replace('-', '_')}" for s in SERVICES], "svc_none",
]
AUX_FEATURES = [
    "http_n", "http_post", "http_status_max", "http_err", "url_len_max", "url_special_max", "url_query", "ua_len",
    "ua_missing", "body_len", "dns_n", "dns_qlen", "dns_labels", "dns_label_max", "dns_entropy", "dns_nx",
    *[f"qtype_{q}" for q in QTYPES], "tls_n", "tls_established", "tls_sni", "files_n", "files_bytes",
    "ssh_attempts", "ssh_success",
]
WINDOW_FEATURES = [
    "src_flows_60", "src_flows_300", "src_dsts_60", "src_dports_60", "src_dports_300", "src_failed_60",
    "src_failed_ratio_60", "src_bytes_out_60", "dst_flows_60", "dst_srcs_60", "dst_failed_60", "pair_flows_60",
    "pair_dports_60",
]
FEATURES = FLOW_FEATURES + AUX_FEATURES + WINDOW_FEATURES


def _flow_row(e: dict[str, Any]) -> list[float]:
    net = e.get("network") or {}
    dur = float(net.get("duration") or 0.0)
    bo, bi = float(net.get("bytes_out") or 0), float(net.get("bytes_in") or 0)
    po, pi = float(net.get("packets_out") or 0), float(net.get("packets_in") or 0)
    proto = e.get("protocol")
    dport = (e.get("destination") or {}).get("port") or 0
    sport = (e.get("source") or {}).get("port") or 0
    state = net.get("state") or ""
    hist = net.get("history") or ""
    services = set((e.get("app_protocol") or "").split(",")) - {""}
    row = [dur, bo, bi, po, pi, bo / (bi + 1.0), po / (pi + 1.0), bo / po if po else 0.0, bi / pi if pi else 0.0,
           float(proto == "tcp"), float(proto == "udp"), float(proto in ("icmp", "ipv6-icmp")), float(dport),
           float(dport < 1024), float(1024 <= dport < 49152), float(0 < sport < 1024), float(len(hist))]
    row += [float(state == s) for s in STATES]
    row += [float(c in hist) for c in HISTORY_FLAGS]
    row += [float(any(x == s or x.startswith(s + "_") for x in services)) for s in SERVICES]
    row.append(float(not services))
    return row


def _aux_row(a: _Aux | None) -> list[float]:
    if a is None:
        return [0.0] * len(AUX_FEATURES)
    return [a.http_n, a.http_post, a.http_status_max, a.http_err, a.url_len_max, a.url_special_max, a.url_query,
            a.ua_len, a.ua_missing, a.body_len, a.dns_n, a.dns_qlen, a.dns_labels, a.dns_label_max, a.dns_entropy,
            a.dns_nx, *[float(a.dns_qtype == q) for q in QTYPES], a.tls_n, a.tls_established, a.tls_sni,
            a.files_n, a.files_bytes, a.ssh_attempts, a.ssh_success]


class _Window:
    """Look-back window per key: count, distinct values and sums over the last ``span`` seconds."""

    def __init__(self, span: float):
        self.span = span
        self.q: dict[Any, deque] = defaultdict(deque)
        self.vals: dict[Any, Counter] = defaultdict(Counter)
        self.sums: dict[Any, float] = defaultdict(float)
        self.fails: dict[Any, int] = defaultdict(int)

    def push(self, key: Any, t: float, val: Any = None, amount: float = 0.0, failed: bool = False):
        q, vals = self.q[key], self.vals[key]
        while q and t - q[0][0] > self.span:
            _, v, a, f = q.popleft()
            if v is not None:
                vals[v] -= 1
                if vals[v] <= 0:
                    del vals[v]
            self.sums[key] -= a
            self.fails[key] -= f
        q.append((t, val, amount, failed))
        if val is not None:
            vals[val] += 1
        self.sums[key] += amount
        self.fails[key] += failed
        return len(q), len(vals), self.sums[key], self.fails[key]


def _window_features(ts: np.ndarray, src: list[str], dst: list[str], dport: np.ndarray,
                     failed: np.ndarray, bytes_out: np.ndarray) -> np.ndarray:
    order = np.argsort(ts, kind="stable")
    out = np.zeros((len(ts), len(WINDOW_FEATURES)), dtype=np.float32)
    s60_dst, s60_port, s300_port = _Window(60), _Window(60), _Window(300)
    d60_src, p60_port = _Window(60), _Window(60)
    for i in order:
        t, s, d = float(ts[i]), src[i], dst[i]
        n60, ndst, sb, sf = s60_dst.push(s, t, d, float(bytes_out[i]), bool(failed[i]))
        _, nport, _, _ = s60_port.push(s, t, int(dport[i]))
        n300, nport300, _, _ = s300_port.push(s, t, int(dport[i]))
        dn, dsrc, _, df = d60_src.push(d, t, s, 0.0, bool(failed[i]))
        pn, pport, _, _ = p60_port.push((s, d), t, int(dport[i]))
        out[i] = (n60, n300, ndst, nport, nport300, sf, sf / n60, sb, dn, dsrc, df, pn, pport)
    return out


@dataclass
class FeatureSet:
    X: np.ndarray
    y: np.ndarray
    ts: np.ndarray
    split: np.ndarray
    attack: np.ndarray
    flow: np.ndarray
    src: np.ndarray
    dst: np.ndarray
    event_id: np.ndarray
    dataset: str
    features: list[str]

    def mask(self, split: str) -> np.ndarray:
        return self.split == split

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        np.savez(path, X=self.X, y=self.y, ts=self.ts, split=self.split, attack=self.attack, flow=self.flow,
                 src=self.src, dst=self.dst, event_id=self.event_id, dataset=np.array(self.dataset),
                 features=np.array(self.features))

    @classmethod
    def load(cls, path: str | Path) -> "FeatureSet":
        z = np.load(path, allow_pickle=False)
        return cls(X=z["X"], y=z["y"], ts=z["ts"], split=z["split"], attack=z["attack"], flow=z["flow"],
                   src=z["src"], dst=z["dst"], event_id=z["event_id"], dataset=str(z["dataset"]),
                   features=[str(f) for f in z["features"]])


def assign_splits(ts: np.ndarray, block_sec: float = BLOCK_SEC) -> np.ndarray:
    if len(ts) == 0:
        return np.array([], dtype="<U5")
    blocks = ((ts - ts.min()) // block_sec).astype(np.int64)
    pattern = np.array(SPLIT_PATTERN)
    return pattern[blocks % len(SPLIT_PATTERN)]


def build_features(events: Iterable[dict[str, Any]], dataset: str, *, progress: bool = True) -> FeatureSet:
    rows: list[list[float]] = []
    ts, labels, attacks, flows, srcs, dsts, eids, uids = [], [], [], [], [], [], [], []
    aux: dict[str, _Aux] = {}
    for n, e in enumerate(events, 1):
        if progress and n % 500_000 == 0:
            print(f"  ... {n:,} events, {len(rows):,} flows", file=sys.stderr, flush=True)
        if e.get("sensor") != "zeek" or e.get("kind") != "event":
            continue
        uid = e.get("flow_ref")
        if e.get("category") == "flow":
            if (e.get("source") or {}).get("ip") is None or (e.get("destination") or {}).get("ip") is None:
                continue
            rows.append(_flow_row(e))
            net = e.get("network") or {}
            ts.append(parse_ts(net.get("start") or e["timestamp"]))
            labels.append(1 if e.get("label") == "malicious" else 0)
            attacks.append(e.get("attack_class") or ("benign" if e.get("label") != "malicious" else "unknown"))
            flows.append(e.get("community_id") or uid or e["event_id"])
            srcs.append(e["source"]["ip"])
            dsts.append(e["destination"]["ip"])
            eids.append(e["event_id"])
            uids.append(uid)
        elif uid and e.get("category") in ("http", "dns", "tls", "file", "ssh"):
            _aux_update(aux.setdefault(uid, _Aux()), e)
    base = np.asarray(rows, dtype=np.float32).reshape(len(rows), len(FLOW_FEATURES))
    auxm = np.asarray([_aux_row(aux.get(u)) for u in uids], dtype=np.float32).reshape(len(rows), len(AUX_FEATURES))
    ts_a = np.asarray(ts, dtype=np.float64)
    state_cols = [FLOW_FEATURES.index(f"state_{s}") for s in STATES if s in FAILED_STATES]
    failed = base[:, state_cols].sum(axis=1) > 0 if len(rows) else np.zeros(0, bool)
    win = _window_features(ts_a, srcs, dsts, base[:, FLOW_FEATURES.index("dst_port")].astype(np.int64),
                           failed, base[:, FLOW_FEATURES.index("bytes_out")])
    X = np.hstack([base, auxm, win]).astype(np.float32)
    return FeatureSet(X=X, y=np.asarray(labels, dtype=np.int8), ts=ts_a, split=assign_splits(ts_a),
                      attack=np.asarray(attacks, dtype=str), flow=np.asarray(flows, dtype=str),
                      src=np.asarray(srcs, dtype=str), dst=np.asarray(dsts, dtype=str),
                      event_id=np.asarray(eids, dtype=str), dataset=dataset, features=list(FEATURES))


def features_from_file(path: str | Path, dataset: str, out: str | Path) -> FeatureSet:
    def events():
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)
    fs = build_features(events(), dataset)
    fs.save(out)
    return fs


def describe(fs: FeatureSet) -> dict[str, Any]:
    out: dict[str, Any] = {"dataset": fs.dataset, "flows": int(len(fs.y)), "features": len(fs.features), "splits": {}}
    for s in SPLITS:
        m = fs.mask(s)
        out["splits"][s] = {"flows": int(m.sum()), "malicious": int(fs.y[m].sum()),
                            "attack_classes": dict(Counter(fs.attack[m & (fs.y == 1)].tolist()).most_common())}
    return out
