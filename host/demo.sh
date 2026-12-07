#!/usr/bin/env bash
# sudo host/demo.sh  — quick live check of RQ1, RQ2, RQ4 (well under a minute). Needs seclab:local (built by run.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $EUID -eq 0 ]] || { echo 'run as root (bpftrace needs it)' >&2; exit 1; }
IMAGE=seclab:local
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export WORK
[[ -f host/seccomp/strict.json ]] || python3 host/seccomp/build_strict.py >/dev/null
START=$SECONDS

group_opts() {
  case "$1" in
    A) echo "--runtime runc" ;;
    B) echo "--runtime runc --security-opt seccomp=unconfined" ;;
    C) echo "--runtime runc --security-opt seccomp=$PWD/host/seccomp/strict.json" ;;
    D) echo "--runtime runsc" ;;
  esac
}
group_name() {
  case "$1" in
    A) echo "runc + default seccomp" ;;
    B) echo "runc + unconfined" ;;
    C) echo "runc + strict.json" ;;
    D) echo "gVisor runsc (systrap)" ;;
  esac
}

# Same gating as run.sh: the container waits until bpftrace is attached to its cgroup.
traced() {
  local g="$1" task="$2" name="demo-$1-$2" fifo="$WORK/$1-$2.fifo"
  mkfifo "$fifo"
  docker run --rm -i --name "$name" --network none $(group_opts "$g") "$IMAGE" "$task" --gate \
    < "$fifo" > "$WORK/$g-$task.guest.json" 2> "$WORK/$g-$task.err" &
  local dpid=$!
  exec 3> "$fifo"
  for _ in $(seq 300); do grep -q WAITING "$WORK/$g-$task.err" 2>/dev/null && break; sleep 0.1; done
  local pid cg
  pid=$(docker inspect -f '{{.State.Pid}}' "$name")
  cg="/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$pid/cgroup")"
  sed "s|__CGROUP__|$cg|" host/trace.bt.in > "$WORK/$g-$task.bt"
  bpftrace -q -f json -o "$WORK/$g-$task.host.json" "$WORK/$g-$task.bt" &
  local tpid=$!
  for _ in $(seq 300); do grep -q READY "$WORK/$g-$task.host.json" 2>/dev/null && break; sleep 0.1; done
  echo go >&3
  exec 3>&-
  wait "$dpid" || true
  kill -INT "$tpid"; wait "$tpid" || true
  rm -f "$fifo"
}

printf 'host   %s | docker %s | runsc %s\n\n' "$(uname -srm)" "$(docker version -f '{{.Server.Version}}')" \
  "$(runsc --version 2>/dev/null | sed -n '1s/runsc version //p')"

echo '[1/3] /proc visibility: host vs runc vs gVisor'
python3 guest/probe.py visibility > "$WORK/host.vis.json"
docker run --rm --network none --runtime runc "$IMAGE" visibility > "$WORK/runc.vis.json"
docker run --rm --network none --runtime runsc "$IMAGE" visibility > "$WORK/runsc.vis.json"
python3 - <<'EOF'
import json, os
w = os.environ['WORK']
v = {k: json.load(open(f'{w}/{k}.vis.json'))['result']['items'] for k in ('host', 'runc', 'runsc')}
def val(items, key):
    it = items[key]
    if 'error' in it:
        return it['error']
    x = it['value']
    if key == 'kernel_version':
        x = x.split()[2]
    if key == 'block_devices':
        x = ','.join(x) or '(empty)'
    return str(x)[:30]
rows = [('kernel_version', 'kernel'), ('cpu_model', 'cpu model'), ('kernel_modules', '/proc/modules lines'),
        ('sysctl_kernel_entries', '/proc/sys/kernel files'), ('block_devices', '/proc/partitions')]
print(f"      {'':24}{'host':32}{'runc':32}runsc")
for key, name in rows:
    h = val(v['host'], key)
    line = f"      {name:24}{h:32}"
    for rt in ('runc', 'runsc'):
        x = val(v[rt], key)
        line += ('\033[31m' if x == h else '\033[32m') + f'{x:32}' + '\033[0m'
    print(line)
print("      \033[31mred\033[0m = same as host   \033[32mgreen\033[0m = differs from host")
EOF
echo

echo '[2/3] CVE entry calls: result in container / seen by host kernel (bpftrace)'
for g in A B C D; do
  t0=$SECONDS
  traced "$g" cve
  printf '      %s  %-24s done (%ds)\n' "$g" "$(group_name "$g")" $((SECONDS - t0))
done
python3 - <<'EOF'
import json, os
w = os.environ['WORK']
rows = [('CVE-2024-1086', 'unshare_newuser', 'unshare(NEWUSER)'),
        ('CVE-2026-31431', 'af_alg_socket', 'socket(AF_ALG)'),
        ('CVE-2026-53362', 'inet6_udp_socket', 'socket(AF_INET6)'),
        ('CVE-2026-43499', 'futex_lock_pi', 'futex(LOCK_PI)')]
def hits(g):
    for line in open(f'{w}/{g}-cve.host.json'):
        rec = json.loads(line)
        if rec.get('type') == 'map' and '@hit' in rec['data']:
            return rec['data']['@hit']
    return {}
data = {g: (json.load(open(f'{w}/{g}-cve.guest.json'))['result'], hits(g)) for g in 'ABCD'}
print()
print(f"      {'':16}{'entry call':19}" + ''.join(f'{g:22}' for g in 'ABCD'))
for cve, key, call in rows:
    line = f"      {cve:16}{call:19}"
    for g in 'ABCD':
        guest, hit = data[g]
        seen = key in hit
        cell = f"{guest[cve].get(key, '?')} / {'HOST' if seen else '-'}"
        line += ('\033[31m' if seen else '\033[32m') + f'{cell:22}' + '\033[0m'
    print(line)
EOF
echo

echo '[3/3] distinct syscalls reaching the host kernel (diverse workload)'
for g in A D; do traced "$g" diverse; done
python3 - <<'EOF'
import json, os
w = os.environ['WORK']
net = {'41': 'socket', '42': 'connect', '43': 'accept', '49': 'bind', '50': 'listen', '53': 'socketpair'}
for g, name in (('A', 'runc + default seccomp'), ('D', 'gVisor runsc')):
    nr, comm = {}, {}
    for line in open(f'{w}/{g}-diverse.host.json'):
        rec = json.loads(line)
        if rec.get('type') == 'map':
            nr = rec['data'].get('@nr', nr)
            comm = rec['data'].get('@comm', comm)
    seen = [v for k, v in net.items() if k in nr]
    print(f"      {g}  {name:24}{len(nr):>3} syscalls   from: {', '.join(sorted(comm))}")
    print(f"         {'':24}app network calls on host: {', '.join(seen) if seen else 'none'}")
EOF
printf '\ndone in %ds\n' $((SECONDS - START))
