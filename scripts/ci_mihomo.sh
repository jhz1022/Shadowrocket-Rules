#!/usr/bin/env bash
# Linux CI only. Never install a system service or modify the runner's routes.
set -euo pipefail
mkdir -p .build
asset=mihomo-linux-amd64-compatible-v1.19.35.gz
curl --proto '=https' --proto-redir '=https' --retry 3 --max-time 90 -fsSL \
  "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/$asset" -o .build/mihomo.gz
echo '798912cbd19709af3851cfa774870c60750f6475d78dbf3379b56c68cd81ed6f  .build/mihomo.gz' | sha256sum -c -
gzip -dc .build/mihomo.gz > .build/mihomo
chmod 700 .build/mihomo
.build/mihomo -t -d "$PWD/.build" -f "$PWD/dist/mihomo/Mihomo.yaml"
python scripts/verify_mihomo_native.py --binary .build/mihomo
