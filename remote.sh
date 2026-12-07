#!/usr/bin/env bash
# LAB_HOST=user@host ./remote.sh  (needs passwordless sudo on the host)
set -euo pipefail
cd "$(dirname "$0")"
: "${LAB_HOST:?set LAB_HOST=user@host}"
dir="${LAB_DIR:-seclab}"
ssh "$LAB_HOST" "sudo rm -rf ~/$dir && mkdir -p ~/$dir"
COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs -cf - guest host | ssh "$LAB_HOST" "tar -C ~/$dir -xf -"
ssh "$LAB_HOST" "sudo LAB_REPS=${LAB_REPS:-3} LAB_GROUPS=\"${LAB_GROUPS:-default unconfined strict gvisor}\" bash ~/$dir/host/run.sh"
rm -rf results/raw
ssh "$LAB_HOST" "sudo tar -C ~/$dir -cf - results" | tar -xf -
cat results/summary.md
