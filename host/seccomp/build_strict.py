#!/usr/bin/env python3
"""Build strict.json: moby-9ee3204.json without splice/tee/vmsplice and with futex limited to non-PI ops."""
import copy
import hashlib
import json
from pathlib import Path

root = Path(__file__).resolve().parent
source_bytes = (root / 'moby-9ee3204.json').read_bytes()
expected_sha256 = '3320527d4568265ac97a077609b1bfd4cfd0d789eeb9239b7e094b1526675406'
assert hashlib.sha256(source_bytes).hexdigest() == expected_sha256, 'Baseline seccomp profile changed'
source = json.loads(source_bytes)
assert source['defaultAction'] == 'SCMP_ACT_ERRNO'

REMOVED = {'splice', 'tee', 'vmsplice', 'futex'}
# futex op = cmd | PRIVATE(128) | CLOCK_REALTIME(256); 0x7f keeps cmd. PI cmds (6, 7, 8, 11, 12, 13) are left out.
FUTEX_CMD_MASK = 0x7f
FUTEX_NON_PI_CMDS = {
    0: 'FUTEX_WAIT', 1: 'FUTEX_WAKE', 2: 'FUTEX_FD', 3: 'FUTEX_REQUEUE', 4: 'FUTEX_CMP_REQUEUE',
    5: 'FUTEX_WAKE_OP', 9: 'FUTEX_WAIT_BITSET', 10: 'FUTEX_WAKE_BITSET',
}

strict = copy.deepcopy(source)
seen = set()
for entry in strict['syscalls']:
    if entry['action'] == 'SCMP_ACT_ALLOW' and not entry.get('args') and not entry.get('includes'):
        seen |= set(entry['names']) & REMOVED
        entry['names'] = [n for n in entry['names'] if n not in REMOVED]
assert seen == REMOVED, f'Expected unconditional allow entries missing: {REMOVED - seen}'
strict['syscalls'] = [e for e in strict['syscalls'] if e['names']]
for cmd, name in FUTEX_NON_PI_CMDS.items():
    strict['syscalls'].append({
        'names': ['futex'],
        'action': 'SCMP_ACT_ALLOW',
        'args': [{'index': 1, 'value': FUTEX_CMD_MASK, 'valueTwo': cmd, 'op': 'SCMP_CMP_MASKED_EQ'}],
        'comment': f'strict: futex {name} only',
    })
(root / 'strict.json').write_text(json.dumps(strict, indent=2) + '\n')
print('host/seccomp/strict.json: removed splice, tee, vmsplice; futex limited to', ', '.join(FUTEX_NON_PI_CMDS.values()))
