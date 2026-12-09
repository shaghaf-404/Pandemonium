"""``triage setup``: get a local LLM running on a slow link.

The Windows Ollama installer is about 1.9 GB because it carries CUDA and ROCm
libraries. A CPU-only box needs about 27 MB of it: ``ollama.exe`` and the
``lib/ollama`` CPU back ends. ``fetch_ollama_cpu`` reads the official release
zip's directory with HTTP range requests and downloads only those entries,
into ``var/ollama/bin``. Models go to ``var/ollama/models`` (``OLLAMA_MODELS``).

If Ollama is already installed (or a server is already answering on
``OLLAMA_HOST``), that one is used and nothing is downloaded.
"""
from __future__ import annotations

import io
import os
import platform
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable

from ..replay.compose import BLUE_DIR
from .ollama import Ollama, OllamaError

OLLAMA_VERSION = "v0.40.21"
OLLAMA_ZIP = "https://github.com/ollama/ollama/releases/download/{version}/ollama-windows-amd64.zip"
OLLAMA_DIR = BLUE_DIR / "var" / "ollama"
# Everything except the GPU back ends (cuda_v12, cuda_v13, vulkan sub-folders).
CPU_ENTRIES = re.compile(r"^(ollama\.exe|lib/ollama/[^/]+)$")

Log = Callable[[str], None]


class _RangeReader(io.RawIOBase):
    """A seekable file over HTTP range requests, so zipfile can read one entry."""

    def __init__(self, url: str, block: int = 4 << 20):
        self.url, self.block = url, block
        req = urllib.request.Request(url, headers={"Range": "bytes=0-0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            self.url = resp.geturl()          # the signed asset URL after GitHub's redirect
            self.size = int(resp.headers["Content-Range"].rsplit("/", 1)[1])
        self.pos = 0
        self.fetched = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = 0) -> int:
        self.pos = offset if whence == 0 else self.pos + offset if whence == 1 else self.size + offset
        return self.pos

    def readinto(self, buf) -> int:
        if self.pos >= self.size or not len(buf):
            return 0
        end = min(self.pos + len(buf), self.size) - 1
        for attempt in range(6):
            try:
                req = urllib.request.Request(self.url, headers={"Range": f"bytes={self.pos}-{end}"})
                with urllib.request.urlopen(req, timeout=120) as resp:
                    data = resp.read()
                break
            except (urllib.error.URLError, ConnectionError, TimeoutError):
                if attempt == 5:
                    raise
                time.sleep(3 * (attempt + 1))
        buf[:len(data)] = data
        self.pos += len(data)
        self.fetched += len(data)
        return len(data)


def ollama_exe() -> Path | None:
    """An Ollama binary: ours under var/ollama/bin, else one on PATH or in the default install folder."""
    ours = OLLAMA_DIR / "bin" / ("ollama.exe" if os.name == "nt" else "ollama")
    if ours.is_file():
        return ours
    found = shutil.which("ollama")
    if found:
        return Path(found)
    if os.name == "nt":
        default = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Ollama" / "ollama.exe"
        if default.is_file():
            return default
    return None


def fetch_ollama_cpu(version: str = OLLAMA_VERSION, dest: Path | None = None, log: Log = print) -> Path:
    if os.name != "nt" or platform.machine().lower() not in ("amd64", "x86_64"):
        raise RuntimeError("the CPU-only fetch is for Windows x64; elsewhere install Ollama from https://ollama.com")
    dest = dest or OLLAMA_DIR / "bin"
    url = OLLAMA_ZIP.format(version=version)
    reader = _RangeReader(url)
    log(f"Ollama {version}: release zip is {reader.size / 1048576:,.0f} MB; fetching the CPU files only")
    t0 = time.time()
    with zipfile.ZipFile(io.BufferedReader(reader, buffer_size=1 << 20)) as z:
        wanted = [i for i in z.infolist() if CPU_ENTRIES.match(i.filename) and not i.is_dir()]
        total = sum(i.compress_size for i in wanted)
        for i in wanted:
            target = dest / i.filename
            if target.is_file() and target.stat().st_size == i.file_size:
                continue
            z.extract(i, dest)
            rate = reader.fetched / 1024 / max(time.time() - t0, 0.1)
            log(f"  {i.filename:<40} {reader.fetched / 1048576:6.1f}/{total / 1048576:.1f} MB  {rate:5.0f} KB/s")
    return dest / "ollama.exe"


def serve(exe: Path, log: Log = print, wait: float = 60.0) -> Ollama:
    """Start ``ollama serve`` in the background (models in var/ollama/models) and wait for it."""
    client = Ollama()
    if client.version():
        return client
    env = dict(os.environ)
    env.setdefault("OLLAMA_MODELS", str(OLLAMA_DIR / "models"))
    env.setdefault("OLLAMA_KEEP_ALIVE", "30m")
    OLLAMA_DIR.mkdir(parents=True, exist_ok=True)
    logf = (OLLAMA_DIR / "serve.log").open("ab")
    flags = 0
    if os.name == "nt":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS | subprocess.CREATE_NO_WINDOW
    subprocess.Popen([str(exe), "serve"], env=env, stdout=logf, stderr=logf, stdin=subprocess.DEVNULL,
                     creationflags=flags, close_fds=True)
    log(f"started {exe} serve (models in {env['OLLAMA_MODELS']}, log var/ollama/serve.log)")
    deadline = time.time() + wait
    while time.time() < deadline:
        if client.version():
            return client
        time.sleep(1)
    raise OllamaError("ollama serve did not answer within a minute; see var/ollama/serve.log")


def pull(client: Ollama, model: str, log: Log = print) -> None:
    if client.has_model(model):
        log(f"model {model}: already here")
        return
    state = {"t": 0.0, "t0": time.time(), "done0": None}

    def progress(msg):
        total, done = msg.get("total"), msg.get("completed")
        now = time.time()
        if total and total > (1 << 20) and done is not None:
            if state["done0"] is None:
                state["done0"], state["t0"] = done, now
            if now - state["t"] >= 5 or done >= total:
                state["t"] = now
                rate = (done - state["done0"]) / 1024 / max(now - state["t0"], 0.1)
                left = (total - done) / 1024 / rate / 60 if rate > 0 else float("nan")
                log(f"  {model} {done / 1048576:7.1f}/{total / 1048576:.1f} MB  {rate:5.0f} KB/s  ~{left:.0f} min left")
        elif total and total <= (1 << 20):
            return
        elif msg.get("status") and msg.get("status") != state.get("last"):
            state["last"] = msg["status"]
            log(f"  {model}: {msg['status']}")

    pull_with_retry(client, model, progress, log)


def pull_with_retry(client: Ollama, model: str, progress, log: Log, tries: int = 8) -> None:
    """Ollama resumes a partial pull, so a dropped link just means: ask again."""
    for attempt in range(1, tries + 1):
        try:
            client.pull(model, progress)
            return
        except OllamaError as e:
            if attempt == tries:
                raise
            log(f"  pull interrupted ({e}); retrying in {10 * attempt}s, the download resumes")
            time.sleep(10 * attempt)
