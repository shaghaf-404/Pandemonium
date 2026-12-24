"""Deployment-facing settings: asset location and endpoint env overrides."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pandemonium_red import cli, gateway, paths  # noqa: E402

REPO_RED = pathlib.Path(__file__).resolve().parent.parent


def test_assets_root_defaults_to_checkout(monkeypatch):
    monkeypatch.delenv(paths.ASSETS_ENV, raising=False)
    assert paths.assets_root() == REPO_RED


def test_assets_root_override(monkeypatch, tmp_path):
    monkeypatch.setenv(paths.ASSETS_ENV, str(tmp_path))
    assert paths.assets_root() == tmp_path.resolve()


def test_blank_assets_override_is_ignored(monkeypatch):
    monkeypatch.setenv(paths.ASSETS_ENV, "   ")
    assert paths.assets_root() == REPO_RED


def _run_py(code: str, assets_dir) -> str:
    """Run ``code`` in a fresh interpreter (reloading modules in-process would
    split class identities for the rest of the suite)."""
    env = {**os.environ, paths.ASSETS_ENV: str(assets_dir), "PYTHONPATH": str(REPO_RED)}
    out = subprocess.run([sys.executable, "-I", "-c", code], env=env, capture_output=True, text=True, check=True)
    return out.stdout.strip()


def test_module_constants_follow_assets_dir(tmp_path):
    code = ("import os,sys; sys.path.insert(0, os.environ['PYTHONPATH']);"
            "from pandemonium_red import cli, gateway; print(cli.DEFAULT_ALLOWLIST); print(gateway.FIXTURE_PATH)")
    lines = _run_py(code, tmp_path).splitlines()
    assert pathlib.Path(lines[0]) == tmp_path.resolve() / "config" / "allowlist.example.yaml"
    assert pathlib.Path(lines[1]) == tmp_path.resolve() / "fixtures" / "assets.sample.json"


def test_missing_assets_fall_back_to_builtins(tmp_path):
    """An assets dir with nothing in it must not break the default allowlist or fixture."""
    code = ("import os,sys; sys.path.insert(0, os.environ['PYTHONPATH']);"
            "from pandemonium_red import cli, gateway;"
            "a = cli._resolve_allowlist(cli.DEFAULT_ALLOWLIST); print(a.enforce('127.0.0.1'));"
            "g = gateway.Gateway(exercise_run_id='run-0001', mode='standalone'); print(len(g.prioritized_targets()))")
    first, count = _run_py(code, tmp_path).splitlines()
    assert first and int(count) > 0


def test_shipped_assets_exist_in_checkout():
    for rel in ("config/allowlist.example.yaml", "fixtures/assets.sample.json", "schemas/finding.schema.json"):
        assert (REPO_RED / rel).is_file(), rel


@pytest.mark.parametrize("env,key,default", [
    (cli.HEXSTRIKE_ENV, "hexstrike", cli.DEFAULT_HEXSTRIKE),
    (cli.OLLAMA_ENV, "ollama", cli.DEFAULT_OLLAMA),
    (cli.GRC_ENV, "grc", gateway.DEFAULT_GRC_URL),
])
def test_endpoint_env_overrides_defaults(monkeypatch, env, key, default):
    monkeypatch.delenv(env, raising=False)
    assert cli._default_settings()[key] == default
    monkeypatch.setenv(env, "http://host.docker.internal:9999")
    assert cli._default_settings()[key] == "http://host.docker.internal:9999"
    monkeypatch.setenv(env, "")
    assert cli._default_settings()[key] == default


@pytest.mark.parametrize("bad", ["host:8888", "ftp://x", "file:///etc/passwd", "javascript:1"])
def test_endpoint_env_rejects_non_http(monkeypatch, bad):
    monkeypatch.setenv(cli.HEXSTRIKE_ENV, bad)
    with pytest.raises(SystemExit):
        cli._default_settings()


def test_run_flag_beats_env(monkeypatch, capsys):
    monkeypatch.setenv(cli.HEXSTRIKE_ENV, "http://from-env:1")
    seen = {}

    def fake_round(settings, allowlist, **kw):
        seen.update(settings)
        return 0

    monkeypatch.setattr(cli, "_run_round", fake_round)
    assert cli.main(["run", "--demo", "--hexstrike", "http://from-flag:2"]) == 0
    assert seen["hexstrike"] == "http://from-flag:2"
    seen.clear()
    assert cli.main(["run", "--demo"]) == 0
    assert seen["hexstrike"] == "http://from-env:1"
