#!/usr/bin/env bash
# Official Ollama 0.13.5, CPU part only. The full archive is read once for its checksum but never stored.
set -euo pipefail
W=/opt/pandemonium-soc/ollama; mkdir -p $W/part $W/models/blobs; cd $W
V=0.13.5; SUM=41fb93ff8be35e4d2d22bafd1c42b487efb15b766076d976766bd1ee4db3f8e2
if [ ! -f $W/cpu.ok ]; then
  mkfifo -m 600 pipe.$$; sha256sum < pipe.$$ > sum.txt & S=$!
  python3 /opt/pandemonium-soc/fetch.py "https://github.com/ollama/ollama/releases/download/v$V/ollama-linux-amd64.tgz" 2040202429 | tee pipe.$$ | tar xz -C part --exclude='*cuda*' --exclude='*rocm*' --exclude='*vulkan*' --exclude='*mlx*'
  wait $S; rm pipe.$$; read -r GOT _ < sum.txt
  [ "$GOT" = "$SUM" ] || { echo "CHECKSUM WRONG: $GOT"; exit 1; }
  touch cpu.ok; echo "ollama $V: checksum right, $(du -sm part | cut -f1) MB kept"
fi
