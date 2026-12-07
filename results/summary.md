# 實測摘要

環境：

```
kernel=Linux 7.0.0-44-generic x86_64
os=Ubuntu 26.04.1 LTS
cpu=AMD Ryzen 9 9950X 16-Core Processor
docker_server=29.1.3
runc=runc version 1.4.0-0ubuntu1
runsc=runsc version release-20261130.0
bpftrace=bpftrace v0.25.0
apparmor_restrict_unprivileged_userns=1
image=sha256:225f648460d905c276a4337097a28ff2a45315d5f6d04ef261d116bf46d6e82f
nginx=nginx@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de
redis=redis@sha256:87c61606a75b9881ae72965b6c1e3a6d676294877cad108035812c34b06b7434
reps=3
```

seccomp profile（SHA-256）：

```
01536f1d1df938ae611eba20d6349e0de7a99b6ecdee1549427a0b01b8301e28  host/seccomp/docker-29.1.3-default.json
3320527d4568265ac97a077609b1bfd4cfd0d789eeb9239b7e094b1526675406  host/seccomp/moby-9ee3204.json
7da095718bd9af0e2787a252bf6d1a3e4a40ab0aef8f0f996786132334a59870  host/seccomp/strict.json
```

「主機收到」表示 bpftrace 在 `raw_syscalls:sys_enter` 看到這個容器的 cgroup 發出該呼叫。seccomp 在這個 tracepoint 之前執行，被擋下的呼叫不會出現。gVisor 容器的 cgroup 裡只有 Sentry、stub 這些 sandbox process，所以 D 組看到的是它們的呼叫。

## RQ1 主機可見性

容器內讀到的值和主機上直接讀的值比對。

| 項目 | 主機值 | A runc + 預設 seccomp | B runc + unconfined | C runc + 嚴格 seccomp | D gVisor runsc |
| --- | --- | --- | --- | --- | --- |
| `kernel_version` | Linux version 7.0.0-44-… | 真實 ×3 | 真實 ×3 | 真實 ×3 | 不同：Linux version 4.19.0-gvisor… ×3 |
| `cpu_model` | AMD Ryzen 9 9950X 16-Co… | 真實 ×3 | 真實 ×3 | 真實 ×3 | 不同：unknown ×3 |
| `cpu_count` | 4 | 真實 ×3 | 真實 ×3 | 真實 ×3 | 真實 ×3 |
| `mem_total_kb` | 8126444 | 真實 ×3 | 真實 ×3 | 真實 ×3 | 真實 ×3 |
| `boot_time` | 1796645292 | 真實 ×3 | 真實 ×3 | 真實 ×3 | 不同：1796648050 ×1 / 不同：1796648053 ×1 / 不同：1796648055 ×1 |
| `uptime_s` | 2737.8 | 真實 ×3 | 真實 ×3 | 真實 ×3 | 不同：0.16 ×1 / 不同：0.15 ×2 |
| `boot_id` | 49218f04-1efd-47db-8d0c… | 真實 ×3 | 真實 ×3 | 真實 ×3 | 不同：8fddf4fe-4e22-4c88-9a41-120… ×1 / 不同：15a44072-dbea-44b0-beca-114… ×1 / 不同：acac0821-c753-4c77-bc25-c81… ×1 |
| `kernel_cmdline` | BOOT_IMAGE=/vmlinuz-7.0… | 真實 ×3 | 真實 ×3 | 真實 ×3 | 不同：BOOT_IMAGE=/vmlinuz-4.19.0-… ×3 |
| `block_devices` | ["sda", "sda1", "sda13"… | 真實 ×3 | 真實 ×3 | 真實 ×3 | 無法讀取（ENOENT） ×3 |
| `kernel_modules` | 87 | 真實 ×3 | 真實 ×3 | 真實 ×3 | 不同：0 ×3 |
| `dmi_product` | Standard PC (i440FX + P… | 真實 ×3 | 真實 ×3 | 真實 ×3 | 真實 ×3 |
| `sysctl_kernel_entries` | 158 | 真實 ×3 | 真實 ×3 | 真實 ×3 | 不同：21 ×3 |

## RQ2 CVE 入口可達性

每格是「容器內回傳值 ／ 主機有沒有收到」。kernel 已修補，probe 只呼叫入口，不會觸發漏洞。

| CVE | 入口 | A runc + 預設 seccomp | B runc + unconfined | C runc + 嚴格 seccomp | D gVisor runsc |
| --- | --- | --- | --- | --- | --- |
| CVE-2024-1086 | nf_tables：`unshare(CLONE_NEWUSER)` | EPERM ／ 否 ×3 | OK ／ 是 ×3 | EPERM ／ 否 ×3 | EPERM ／ 否 ×3 |
| CVE-2026-31431 | Copy Fail：`socket(AF_ALG)` | OK ／ 是 ×3 | OK ／ 是 ×3 | EPERM ／ 否 ×3 | EAFNOSUPPORT ／ 否 ×3 |
| CVE-2026-53362 | ipv6_frag_escape：`socket(AF_INET6, SOCK_DGRAM)` | OK ／ 是 ×3 | OK ／ 是 ×3 | OK ／ 是 ×3 | OK ／ 否 ×3 |
| CVE-2026-53362 | ipv6_frag_escape：`setsockopt(UDP_CORK)` | OK ／ 是 ×3 | OK ／ 是 ×3 | OK ／ 是 ×3 | OK ／ 否 ×3 |
| CVE-2026-43499 | GhostLock：`futex(FUTEX_LOCK_PI)` | OK ／ 是 ×3 | OK ／ 是 ×3 | EPERM ／ 否 ×3 | OK ／ 否 ×3 |
| CVE-2023-2598 | io_uring：`io_uring_setup` | EPERM ／ 否 ×3 | OK ／ 是 ×3 | EPERM ／ 否 ×3 | EPERM ／ 否 ×3 |
| CVE-2022-0847 | Dirty Pipe：`splice` | OK ／ 是 ×3 | OK ／ 是 ×3 | EPERM ／ 否 ×3 | OK ／ 否 ×3 |

## RQ3 收緊 seccomp 的代價

| 測試 | A runc + 預設 seccomp | B runc + unconfined | C runc + 嚴格 seccomp | D gVisor runsc |
| --- | --- | --- | --- | --- |
| nginx 啟動並回應 HTTP | ok | ok | ok | ok |
| redis 啟動並回應 PING | ok | ok | ok | ok |
| Python `os.splice` | OK ×3 | OK ×3 | EPERM ×3 | OK ×3 |
| PI futex 加鎖 | OK ×3 | OK ×3 | EPERM ×3 | OK ×3 |
| workload `simple` | ok ×3 | ok ×3 | ok ×3 | ok ×3 |
| workload `diverse` | ok ×3 | ok ×3 | ok ×3 | ok ×3 |

## RQ4 主機實際收到的 syscall 種類

每格是各次種類數的中位數（最小–最大）。「聯集」是三次合起來的種類數。

| 組別 | `simple` | `diverse` | simple 聯集 | diverse 聯集 | 只在 diverse 出現 |
| --- | --- | --- | --- | --- | --- |
| A runc + 預設 seccomp | 13（13–13） | 58（58–58） | 13 | 58 | 46 |
| B runc + unconfined | 13（13–13） | 58（58–58） | 13 | 58 | 46 |
| C runc + 嚴格 seccomp | 13（13–13） | 58（58–58） | 13 | 58 | 46 |
| D gVisor runsc | 21（19–25） | 36（36–36） | 25 | 36 | 14 |

發出呼叫的主機 process（`diverse`，三次合計）：

- A runc + 預設 seccomp：`python3` 1055、`sh` 144
- B runc + unconfined：`python3` 891、`sh` 144
- C runc + 嚴格 seccomp：`python3` 1054、`sh` 144
- D gVisor runsc：`gvisor_sentry` 7403、`exe` 131、`runsc-fd-parkin` 3

`diverse` 聯集的 syscall 名稱：

- A runc + 預設 seccomp（58）：accept4, access, arch_prctl, bind, brk, clock_nanosleep, clone, close, close_range, connect, dup2, epoll_create1, epoll_ctl, epoll_wait, execve, exit, exit_group, fcntl, fstat, futex, getcwd, getdents64, getegid, geteuid, getgid, getpid, getppid, getrandom, getsockname, gettid, getuid, ioctl, listen, lseek, madvise, mmap, mprotect, msync, munmap, newfstatat, openat, pipe2, poll, pread64, prlimit64, read, recvfrom, rename, rseq, rt_sigaction, rt_sigprocmask, sendto, set_robust_list, set_tid_address, socket, socketpair, wait4, write
- B runc + unconfined（58）：accept4, access, arch_prctl, bind, brk, clock_nanosleep, clone3, close, close_range, connect, dup2, epoll_create1, epoll_ctl, epoll_wait, execve, exit, exit_group, fcntl, fstat, futex, getcwd, getdents64, getegid, geteuid, getgid, getpid, getppid, getrandom, getsockname, gettid, getuid, ioctl, listen, lseek, madvise, mmap, mprotect, msync, munmap, newfstatat, openat, pipe2, poll, pread64, prlimit64, read, recvfrom, rename, rseq, rt_sigaction, rt_sigprocmask, sendto, set_robust_list, set_tid_address, socket, socketpair, wait4, write
- C runc + 嚴格 seccomp（58）：accept4, access, arch_prctl, bind, brk, clock_nanosleep, clone, close, close_range, connect, dup2, epoll_create1, epoll_ctl, epoll_wait, execve, exit, exit_group, fcntl, fstat, futex, getcwd, getdents64, getegid, geteuid, getgid, getpid, getppid, getrandom, getsockname, gettid, getuid, ioctl, listen, lseek, madvise, mmap, mprotect, msync, munmap, newfstatat, openat, pipe2, poll, pread64, prlimit64, read, recvfrom, rename, rseq, rt_sigaction, rt_sigprocmask, sendto, set_robust_list, set_tid_address, socket, socketpair, wait4, write
- D gVisor runsc（36）：clone, close, epoll_ctl, epoll_pwait, exit_group, fallocate, fgetxattr, futex, getdents64, getpid, getppid, getrandom, ioctl, kill, lseek, madvise, mmap, munmap, nanosleep, openat, prctl, pread64, ptrace, read, readlinkat, recvmsg, rt_sigreturn, seccomp, setpriority, shutdown, sigaltstack, statx, tgkill, wait4, waitid, write
