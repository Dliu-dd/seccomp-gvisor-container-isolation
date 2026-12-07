#!/usr/bin/env python3
"""results/raw -> results/summary.md"""
import json
import statistics
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / 'results'
RAW = ROOT / 'raw'
GROUPS = {
    'default': 'A runc + 預設 seccomp',
    'unconfined': 'B runc + unconfined',
    'strict': 'C runc + 嚴格 seccomp',
    'gvisor': 'D gVisor runsc',
}
GROUPS = {g: label for g, label in GROUPS.items() if (RAW / g).is_dir()}
ENTRIES = [  # cve, guest key, trace key, label
    ('CVE-2024-1086', 'unshare_newuser', 'unshare_newuser', 'nf_tables：`unshare(CLONE_NEWUSER)`'),
    ('CVE-2026-31431', 'af_alg_socket', 'af_alg_socket', 'Copy Fail：`socket(AF_ALG)`'),
    ('CVE-2026-53362', 'inet6_udp_socket', 'inet6_udp_socket', 'ipv6_frag_escape：`socket(AF_INET6, SOCK_DGRAM)`'),
    ('CVE-2026-53362', 'udp_cork', 'udp_cork', 'ipv6_frag_escape：`setsockopt(UDP_CORK)`'),
    ('CVE-2026-43499', 'futex_lock_pi', 'futex_lock_pi', 'GhostLock：`futex(FUTEX_LOCK_PI)`'),
    ('CVE-2023-2598', 'io_uring_setup', 'io_uring_setup', 'io_uring：`io_uring_setup`'),
    ('CVE-2022-0847', 'splice', 'splice', 'Dirty Pipe：`splice`'),
]


def load_json(path):
    return json.loads(path.read_text())


def load_trace(path):
    maps = {}
    for line in path.read_text().splitlines():
        rec = json.loads(line)
        if rec.get('type') == 'map':
            maps.update(rec['data'])
    return {k.lstrip('@'): v for k, v in maps.items()}


def reps(group, task, kind):
    return sorted(RAW.joinpath(group).glob(f'{task}-*.{kind}.json'))


def same(values):
    counts = Counter(values)
    if len(counts) == 1:
        return f'{values[0]} ×{len(values)}'
    return ' / '.join(f'{v} ×{n}' for v, n in counts.items())


def short(value, width=28):
    text = json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value
    return text if len(text) <= width else text[: width - 1] + '…'


def classify(name, guest, host, guest_at, host_at):
    if 'error' in guest:
        return f'無法讀取（{guest["error"]}）'
    g, h = guest['value'], host.get('value')
    if name == 'uptime_s':
        real = abs((guest_at - g) - (host_at - h)) < 30
    else:
        real = g == h
    return '真實' if real else f'不同：{short(g)}'


lines = ['# 實測摘要', '']
HOST = RAW / 'host'
env = [l for l in (HOST / 'environment.txt').read_text().strip().splitlines() if not l.startswith('date_utc=')]
hashes = (HOST / 'seccomp-sha256.txt').read_text().strip().splitlines()
lines += ['環境：', '', '```', *env, '```', '', 'seccomp profile（SHA-256）：', '', '```', *hashes, '```', '']
lines += ['「主機收到」表示 bpftrace 在 `raw_syscalls:sys_enter` 看到這個容器的 cgroup 發出該呼叫。'
          'seccomp 在這個 tracepoint 之前執行，被擋下的呼叫不會出現。'
          'gVisor 容器的 cgroup 裡只有 Sentry、stub 這些 sandbox process，所以 D 組看到的是它們的呼叫。', '']

truth = load_json(HOST / 'visibility.json')['result']
names = list(truth['items'])
lines += ['## RQ1 主機可見性', '', '容器內讀到的值和主機上直接讀的值比對。', '',
          '| 項目 | 主機值 | ' + ' | '.join(GROUPS.values()) + ' |',
          '| --- | --- | ' + ' | '.join('---' for _ in GROUPS) + ' |']
for name in names:
    host_item = truth['items'][name]
    row = [f'`{name}`', short(host_item.get('value', host_item.get('error')), 24)]
    for g in GROUPS:
        outs = []
        for path in reps(g, 'visibility', 'guest'):
            res = load_json(path)['result']
            outs.append(classify(name, res['items'][name], host_item, res['read_at'], truth['read_at']))
        row.append(same(outs))
    lines.append('| ' + ' | '.join(row) + ' |')
lines.append('')

lines += ['## RQ2 CVE 入口可達性', '', '每格是「容器內回傳值 ／ 主機有沒有收到」。kernel 已修補，probe 只呼叫入口，不會觸發漏洞。', '',
          '| CVE | 入口 | ' + ' | '.join(GROUPS.values()) + ' |', '| --- | --- | ' + ' | '.join('---' for _ in GROUPS) + ' |']
for cve, key, hit, desc in ENTRIES:
    row = [cve, desc]
    for g in GROUPS:
        outs = []
        for guest_path in reps(g, 'cve', 'guest'):
            host_path = guest_path.with_name(guest_path.name.replace('.guest.', '.host.'))
            guest = load_json(guest_path)['result'][cve].get(key, '未執行')
            got = load_trace(host_path).get('hit', {}).get(hit, 0) > 0
            outs.append(f'{guest} ／ {"是" if got else "否"}')
        row.append(same(outs))
    lines.append('| ' + ' | '.join(row) + ' |')
lines.append('')

lines += ['## RQ3 收緊 seccomp 的代價', '', '| 測試 | ' + ' | '.join(GROUPS.values()) + ' |', '| --- | ' + ' | '.join('---' for _ in GROUPS) + ' |']
compat = {g: load_json(RAW / g / 'compat.json') for g in GROUPS if (RAW / g / 'compat.json').exists()}
for svc, label in [('nginx', 'nginx 啟動並回應 HTTP'), ('redis', 'redis 啟動並回應 PING')]:
    lines.append(f'| {label} | ' + ' | '.join(compat.get(g, {}).get(svc, '—') for g in GROUPS) + ' |')
for cve, key, label in [('CVE-2022-0847', 'splice', 'Python `os.splice`'), ('CVE-2026-43499', 'futex_lock_pi', 'PI futex 加鎖')]:
    lines.append(f'| {label} | ' + ' | '.join(same([load_json(p)['result'][cve][key] for p in reps(g, 'cve', 'guest')]) for g in GROUPS) + ' |')
for task in ('simple', 'diverse'):
    lines.append(f'| workload `{task}` | ' + ' | '.join(same(['ok' if load_json(p)['result'].get('ok') else 'fail' for p in reps(g, task, 'guest')]) for g in GROUPS) + ' |')
lines.append('')

syscall_names = {int(k): v for k, v in load_json(HOST / 'syscall-table.json').items()}
sets = {}
lines += ['## RQ4 主機實際收到的 syscall 種類', '',
          '每格是各次種類數的中位數（最小–最大）。「聯集」是三次合起來的種類數。', '',
          '| 組別 | `simple` | `diverse` | simple 聯集 | diverse 聯集 | 只在 diverse 出現 |', '| --- | --- | --- | --- | --- | --- |']
for g in GROUPS:
    row = [GROUPS[g]]
    for task in ('simple', 'diverse'):
        per_rep = [set(map(int, load_trace(p).get('nr', {}))) for p in reps(g, task, 'host')]
        sets[g, task] = set().union(*per_rep) if per_rep else set()
        counts = [len(s) for s in per_rep]
        row.append(f'{statistics.median(counts):g}（{min(counts)}–{max(counts)}）' if counts else '—')
    row += [str(len(sets[g, 'simple'])), str(len(sets[g, 'diverse'])), str(len(sets[g, 'diverse'] - sets[g, 'simple']))]
    lines.append('| ' + ' | '.join(row) + ' |')
lines.append('')
lines += ['發出呼叫的主機 process（`diverse`，三次合計）：', '']
for g in GROUPS:
    comms = Counter()
    for p in reps(g, 'diverse', 'host'):
        comms.update(load_trace(p).get('comm', {}))
    lines.append(f'- {GROUPS[g]}：' + '、'.join(f'`{c}` {n}' for c, n in comms.most_common()))
lines.append('')
lines += ['`diverse` 聯集的 syscall 名稱：', '']
for g in GROUPS:
    names_g = sorted(syscall_names.get(n, str(n)) for n in sets[g, 'diverse'])
    lines.append(f'- {GROUPS[g]}（{len(names_g)}）：' + ', '.join(names_g))
(ROOT / 'summary.md').write_text('\n'.join(lines).rstrip() + '\n')
print(ROOT / 'summary.md')
