#!/usr/bin/env bash
# One-command setup for Pandemonium Red.
#
#   cd pandemonium/red
#   ./install.sh
#
# Creates an isolated Python environment, installs the `pandemo` command,
# and runs the tests. After it finishes:
#
#   source .venv/bin/activate
#   pandemo            # open the console, then type `demo`
#
set -e

cd "$(dirname "$0")"

echo "[*] creating virtual environment (.venv) ..."
python3 -m venv .venv

echo "[*] installing pandemonium-red (+ dev tools) ..."
# shellcheck disable=SC1091
. .venv/bin/activate
pip install -q --upgrade pip
pip install -q -e ".[dev]"

echo "[*] running tests ..."
pytest -q

cat <<'DONE'

[+] done.

  Next:
    source .venv/bin/activate
    pandemo            # opens the console; then type:  demo

  Optional power-ups (only if you want the live LLM / real tools):
    - Ollama  (AI brain):  https://ollama.com   then:  ollama pull llama3
    - HexStrike (tools):   python3 hexstrike_server.py --port 8888
  Inside the console, type `status` to see what's connected.
DONE
