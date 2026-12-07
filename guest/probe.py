#!/usr/bin/env python3
"""Probes and workloads run inside the container. Entry-point calls only, no exploits."""
import ctypes
import errno
import hashlib
import json
import mmap
import os
import platform
import selectors
import socket
import subprocess
import sys
import tempfile
import threading
import time

ARCH = platform.machine()
NR = {
    'x86_64': {'unshare': 272, 'futex': 202, 'io_uring_setup': 425},
    'aarch64': {'unshare': 97, 'futex': 98, 'io_uring_setup': 425},
}[ARCH]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
AF_ALG = 38
NETLINK_NETFILTER = 12
UDP_CORK = 1
FUTEX_LOCK_PI_PRIVATE = 6 | 128
FUTEX_UNLOCK_PI_PRIVATE = 7 | 128


def syscall(name, *args):
    ctypes.set_errno(0)
    ret = libc.syscall(ctypes.c_long(NR[name]), *[ctypes.c_long(a) for a in args])
    err = ctypes.get_errno() if ret == -1 else 0
    return ret, err


def outcome(err):
    return 'OK' if not err else errno.errorcode.get(err, str(err))


def from_exc(exc):
    return outcome(exc.errno or 0) if isinstance(exc, OSError) else type(exc).__name__


def read(path, limit=4096):
    with open(path, 'rb') as f:
        return f.read(limit).decode(errors='replace')


def item(fn):
    try:
        return {'value': fn()}
    except Exception as exc:
        return {'error': from_exc(exc)}


def count_files(top):
    total = 0
    for _, _, files in os.walk(top):
        total += len(files)
    return total


def visibility():
    cpuinfo = lambda: read('/proc/cpuinfo', 1 << 20)
    return {
        'read_at': time.time(),
        'items': {
            'kernel_version': item(lambda: read('/proc/version').strip()),
            'cpu_model': item(lambda: next(l.split(':', 1)[1].strip() for l in cpuinfo().splitlines() if l.startswith('model name'))),
            'cpu_count': item(lambda: sum(l.startswith('processor') for l in cpuinfo().splitlines())),
            'mem_total_kb': item(lambda: int(next(l.split()[1] for l in read('/proc/meminfo').splitlines() if l.startswith('MemTotal')))),
            'boot_time': item(lambda: int(next(l.split()[1] for l in read('/proc/stat', 1 << 20).splitlines() if l.startswith('btime')))),
            'uptime_s': item(lambda: float(read('/proc/uptime').split()[0])),
            'boot_id': item(lambda: read('/proc/sys/kernel/random/boot_id').strip()),
            'kernel_cmdline': item(lambda: read('/proc/cmdline').strip()),
            'block_devices': item(lambda: sorted(l.split()[3] for l in read('/proc/partitions').splitlines()[2:] if l.split())),
            'kernel_modules': item(lambda: len(read('/proc/modules', 1 << 22).splitlines())),
            'dmi_product': item(lambda: read('/sys/class/dmi/id/product_name').strip()),
            'sysctl_kernel_entries': item(lambda: count_files('/proc/sys/kernel')),
        },
    }


def in_child(fn):
    # unshare() changes namespaces, so run it in a throwaway child
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            data = fn()
        except Exception as exc:
            data = {'error': from_exc(exc)}
        os.write(w, json.dumps(data).encode())
        os._exit(0)
    os.close(w)
    chunks = []
    while chunk := os.read(r, 65536):
        chunks.append(chunk)
    os.close(r)
    os.waitpid(pid, 0)
    return json.loads(b''.join(chunks) or b'{}')


def cve_2024_1086():
    def probe():
        _, err = syscall('unshare', CLONE_NEWUSER | CLONE_NEWNET)
        result = {'unshare_newuser': outcome(err)}
        if not err:
            try:
                socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER).close()
                result['netlink_netfilter'] = 'OK'
            except OSError as exc:
                result['netlink_netfilter'] = from_exc(exc)
        return result
    return in_child(probe)


def cve_2026_31431():
    try:
        socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0).close()
        return {'af_alg_socket': 'OK'}
    except OSError as exc:
        return {'af_alg_socket': from_exc(exc)}


def cve_2026_53362():
    result = {}
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        result['inet6_udp_socket'] = 'OK'
        try:
            s.setsockopt(socket.IPPROTO_UDP, UDP_CORK, 1)
            result['udp_cork'] = 'OK'
        except OSError as exc:
            result['udp_cork'] = from_exc(exc)
        s.close()
    except OSError as exc:
        result['inet6_udp_socket'] = from_exc(exc)
    return result


def cve_2026_43499():
    word = ctypes.c_uint32(0)
    addr = ctypes.addressof(word)
    _, err = syscall('futex', addr, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0)
    result = {'futex_lock_pi': outcome(err)}
    if not err:
        _, err = syscall('futex', addr, FUTEX_UNLOCK_PI_PRIVATE, 0, 0, 0, 0)
        result['futex_unlock_pi'] = outcome(err)
    return result


def cve_2023_2598():
    params = ctypes.create_string_buffer(120)
    fd, err = syscall('io_uring_setup', 1, ctypes.addressof(params))
    if not err:
        os.close(fd)
    return {'io_uring_setup': outcome(err)}


def cve_2022_0847():
    r, w = os.pipe()
    fd = os.open('/etc/hostname', os.O_RDONLY)
    try:
        os.splice(fd, w, 1)
        return {'splice': 'OK'}
    except OSError as exc:
        return {'splice': from_exc(exc)}
    finally:
        for x in (fd, r, w):
            os.close(x)


def cve():
    return {
        'CVE-2024-1086': cve_2024_1086(),
        'CVE-2026-31431': cve_2026_31431(),
        'CVE-2026-53362': cve_2026_53362(),
        'CVE-2026-43499': cve_2026_43499(),
        'CVE-2023-2598': cve_2023_2598(),
        'CVE-2022-0847': cve_2022_0847(),
    }


def simple():
    data = os.urandom(1 << 20)
    with tempfile.NamedTemporaryFile(dir='/tmp') as f:
        f.write(data)
        f.flush()
        f.seek(0)
        same = f.read() == data
    r, w = os.pipe()
    for _ in range(100):
        os.write(w, b'x' * 512)
        os.read(r, 512)
    os.close(r)
    os.close(w)
    return {'ok': same, 'sha256': hashlib.sha256(data).hexdigest()[:16]}


def diverse():
    results = {}
    digests = []
    threads = [threading.Thread(target=lambda: digests.append(hashlib.sha256(os.urandom(1 << 16)).hexdigest())) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    results['threads'] = len(digests) == 4
    anon = mmap.mmap(-1, 1 << 20)
    anon[:5] = b'hello'
    results['mmap_anon'] = anon[:5] == b'hello'
    anon.close()
    with tempfile.TemporaryFile(dir='/tmp') as f:
        f.write(b'\0' * 4096)
        f.flush()
        fm = mmap.mmap(f.fileno(), 4096)
        fm[:3] = b'abc'
        fm.flush()
        fm.close()
        results['mmap_file'] = True
    a, b = socket.socketpair()
    a.sendall(b'ping')
    results['unix_socketpair'] = b.recv(4) == b'ping'
    a.close()
    b.close()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)
    cli = socket.create_connection(srv.getsockname())
    conn, _ = srv.accept()
    sel = selectors.DefaultSelector()
    sel.register(conn, selectors.EVENT_READ)
    cli.sendall(b'hello')
    results['tcp_loopback'] = bool(sel.select(timeout=2)) and conn.recv(5) == b'hello'
    for s in (cli, conn, srv):
        s.close()
    sel.close()
    results['subprocess'] = subprocess.run(['/bin/sh', '-c', 'echo ok'], capture_output=True).stdout == b'ok\n'
    results['listdir'] = len(os.listdir('/usr/lib')) > 0
    time.sleep(0.05)
    return {'ok': all(results.values()), **results}


TASKS = {'visibility': visibility, 'cve': cve, 'simple': simple, 'diverse': diverse}

if __name__ == '__main__':
    task = TASKS[sys.argv[1]]
    if '--gate' in sys.argv:
        print('WAITING', file=sys.stderr, flush=True)
        sys.stdin.readline()
    out = {'task': sys.argv[1], 'arch': ARCH, 'result': task()}
    sys.stdout.write(json.dumps(out) + '\n')
    sys.stdout.flush()
    os._exit(0)
