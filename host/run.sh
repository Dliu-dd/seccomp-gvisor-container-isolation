#!/usr/bin/env bash
# sudo host/run.sh   env: LAB_REPS (3), LAB_GROUPS ("default unconfined strict gvisor")
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $EUID -eq 0 ]] || { echo 'run as root (bpftrace needs it)' >&2; exit 1; }
[[ $(uname -m) == x86_64 ]] || { echo 'host/trace.bt.in uses x86-64 syscall numbers' >&2; exit 1; }
REPS="${LAB_REPS:-3}"
GROUPS_RUN="${LAB_GROUPS:-default unconfined strict gvisor}"
IMAGE=seclab:local
NGINX=nginx@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de
REDIS=redis@sha256:87c61606a75b9881ae72965b6c1e3a6d676294877cad108035812c34b06b7434
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

group_opts() {
  case "$1" in
    default)    echo "--runtime runc" ;;
    unconfined) echo "--runtime runc --security-opt seccomp=unconfined" ;;
    strict)     echo "--runtime runc --security-opt seccomp=$PWD/host/seccomp/strict.json" ;;
    gvisor)     echo "--runtime runsc" ;;
    *) echo "unknown group $1" >&2; exit 1 ;;
  esac
}

python3 host/seccomp/build_strict.py
rm -rf results/raw results/summary.md
mkdir -p results/raw/host
docker build -q -t "$IMAGE" guest >/dev/null
docker pull -q "$NGINX" >/dev/null
docker pull -q "$REDIS" >/dev/null
if ! docker info --format '{{json .Runtimes}}' | grep -q '"runsc"'; then
  echo 'runsc is not registered; skipping group gvisor' >&2
  GROUPS_RUN="${GROUPS_RUN//gvisor/}"
fi

{
  printf 'date_utc='; date -u +%FT%TZ
  printf 'kernel='; uname -srm
  printf 'os='; (. /etc/os-release && echo "$PRETTY_NAME")
  printf 'cpu='; grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //'
  printf 'docker_server='; docker version --format '{{.Server.Version}}'
  printf 'runc='; runc --version | sed -n 1p
  printf 'runsc='; (runsc --version 2>/dev/null || echo unavailable) | sed -n 1p
  printf 'bpftrace='; bpftrace --version
  printf 'apparmor_restrict_unprivileged_userns='; sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>/dev/null || echo n/a
  printf 'image='; docker image inspect -f '{{.Id}}' "$IMAGE"
  echo "nginx=$NGINX"
  echo "redis=$REDIS"
  echo "reps=$REPS"
} > results/raw/host/environment.txt
docker info --format '{{json .}}' > results/raw/host/docker-info.json
sha256sum host/seccomp/*.json > results/raw/host/seccomp-sha256.txt
python3 guest/probe.py visibility > results/raw/host/visibility.json
python3 - > results/raw/host/syscall-table.json <<'EOF'
import json, re
table = {}
for line in open('/usr/include/x86_64-linux-gnu/asm/unistd_64.h'):
    m = re.match(r'#define __NR_(\w+)\s+(\d+)', line)
    if m:
        table[int(m.group(2))] = m.group(1)
print(json.dumps(table, sort_keys=True))
EOF

# Container waits on stdin until bpftrace is attached to its cgroup.
traced_run() {
  local group="$1" task="$2" rep="$3"
  local name="seclab-$group-$task-$rep" base="results/raw/$group/$task-$rep"
  local fifo="$WORK/$name.fifo" bt="$WORK/$name.bt" errf="$WORK/$name.stderr"
  mkfifo "$fifo"
  docker run --rm -i --name "$name" --network none $(group_opts "$group") "$IMAGE" "$task" --gate \
    < "$fifo" > "$base.guest.json" 2> "$errf" &
  local dpid=$!
  exec 3> "$fifo"
  for _ in $(seq 300); do grep -q WAITING "$errf" 2>/dev/null && break; sleep 0.1; done
  grep -q WAITING "$errf" || { echo "container $name did not start" >&2; cat "$errf" >&2; exit 1; }
  local pid cg
  pid=$(docker inspect -f '{{.State.Pid}}' "$name")
  cg="/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$pid/cgroup")"
  sed "s|__CGROUP__|$cg|" host/trace.bt.in > "$bt"
  bpftrace -q -f json -o "$base.host.json" "$bt" &
  local tpid=$!
  for _ in $(seq 300); do grep -q READY "$base.host.json" 2>/dev/null && break; sleep 0.1; done
  grep -q READY "$base.host.json" || { echo "bpftrace did not attach for $name" >&2; exit 1; }
  echo go >&3
  exec 3>&-
  wait "$dpid" || echo "container $name exited non-zero" >&2
  kill -INT "$tpid"
  wait "$tpid" || true
  rm -f "$fifo"
}

compat_run() {
  local group="$1" nginx=fail redis=fail
  docker run -d --rm --name "seclab-$group-nginx" --network none $(group_opts "$group") "$NGINX" >/dev/null || true
  docker run -d --rm --name "seclab-$group-redis" --network none $(group_opts "$group") "$REDIS" >/dev/null || true
  for _ in $(seq 30); do
    [[ $nginx == ok ]] || { docker exec "seclab-$group-nginx" wget -qO- http://127.0.0.1/ 2>/dev/null | grep -qi nginx && nginx=ok; }
    [[ $redis == ok ]] || { [[ $(docker exec "seclab-$group-redis" redis-cli ping 2>/dev/null) == PONG ]] && redis=ok; }
    [[ $nginx == ok && $redis == ok ]] && break
    sleep 1
  done
  docker rm -f "seclab-$group-nginx" "seclab-$group-redis" >/dev/null 2>&1 || true
  printf '{"nginx": "%s", "redis": "%s"}\n' "$nginx" "$redis" > "results/raw/$group/compat.json"
}

for group in $GROUPS_RUN; do
  echo "== $group"
  mkdir -p "results/raw/$group"
  for rep in $(seq "$REPS"); do
    docker run --rm --network none $(group_opts "$group") "$IMAGE" visibility > "results/raw/$group/visibility-$rep.guest.json"
    for task in cve simple diverse; do
      traced_run "$group" "$task" "$rep"
    done
  done
  compat_run "$group"
done
python3 host/analyze.py
