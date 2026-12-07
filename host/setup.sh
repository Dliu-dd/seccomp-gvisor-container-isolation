#!/usr/bin/env bash
# ssh user@host 'sudo bash -s' < host/setup.sh
set -euo pipefail
if ! command -v docker >/dev/null || ! command -v bpftrace >/dev/null || ! command -v curl >/dev/null || ! command -v gpg >/dev/null || [ ! -e /usr/include/x86_64-linux-gnu/asm/unistd_64.h ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq docker.io bpftrace linux-libc-dev ca-certificates curl gnupg
fi
if ! command -v runsc >/dev/null; then
  curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
  printf 'deb [arch=%s signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main\n' "$(dpkg --print-architecture)" > /etc/apt/sources.list.d/gvisor.list
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq runsc
fi
if ! docker info --format '{{json .Runtimes}}' | grep -q '"runsc"'; then
  runsc install
  systemctl restart docker
fi
docker info --format '{{range $name, $runtime := .Runtimes}}{{$name}} {{end}}'
