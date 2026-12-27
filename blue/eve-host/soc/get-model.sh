#!/usr/bin/env bash
# qwen2.5:3b from Ollama's own registry, in the folder layout Ollama uses. Every part is checked against its digest.
set -euo pipefail
M=/opt/pandemonium-soc/ollama/models; R=https://registry.ollama.ai/v2/library
get() { # model tag
  local d=$M/manifests/registry.ollama.ai/library/$1; mkdir -p $d $M/blobs
  curl -fsSL "$R/$1/manifests/$2" -o /tmp/man.$1
  for h in $(grep -oE 'sha256:[0-9a-f]{64}' /tmp/man.$1 | sort -u); do f=$M/blobs/sha256-${h#sha256:}
    [ -f $f ] || { curl -fsSL --retry 5 -C - -o $f.part "$R/$1/blobs/$h"; echo "${h#sha256:}  $f.part" | sha256sum -c --quiet && mv $f.part $f; }
  done; mv /tmp/man.$1 $d/$2; echo "$1:$2 ready"; }
get all-minilm latest
get qwen2.5 3b
