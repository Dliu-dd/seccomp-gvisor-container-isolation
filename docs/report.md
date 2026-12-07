# seccomp 與 gVisor 下的主機可見性與漏洞暴露觀測

## 1. 研究問題

容器和主機共用同一個 Linux kernel，所以談容器隔離時有兩件事要看：容器看得到多少主機資訊，以及容器發出的 syscall 能碰到多少 host kernel 的程式碼。seccomp 和 gVisor 都是常見的防護，但做法很不一樣。我們想回答四個問題：

- RQ1：在四種設定下，容器能讀到多少真實的主機資訊？
- RQ2：近幾年 Linux 提權、container escape CVE 的入口呼叫，會不會進到 host kernel？
- RQ3：seccomp 收得更緊，正常程式會不會壞？
- RQ4：主機實際收到幾種 syscall？換 workload 時會不會變？

我們的看法是：seccomp 是在 host kernel 前面把呼叫刪掉一部分，留下來的呼叫還是直接進 host kernel；gVisor 則是讓 Sentry 代為處理所有呼叫，主機只會看到 Sentry 自己要用的那些。如果只看容器裡的回傳值，這兩種機制看起來差不多，所以這次的量測重點放在主機端。

## 2. 背景

seccomp-bpf 讓 process 載入一段 BPF filter，依照 syscall 編號和 argument 值，決定放行、回傳錯誤或直接終止。filter 不能 dereference pointer，所以只能檢查 argument 本身的值。Docker 預設會載入一份 allowlist 式的 profile。（[Kernel seccomp filter](https://docs.kernel.org/userspace-api/seccomp_filter.html)、[Docker seccomp](https://docs.docker.com/engine/security/seccomp/)）

gVisor 的 Sentry 是一個用 Go 寫、跑在 user space 的 application kernel，自己實作了 Linux 的 syscall 介面、檔案系統、`/proc` 和 network stack（netstack）。在 systrap 平台上，應用程式的 thread 會被裝上 `SECCOMP_RET_TRAP` filter，每次 syscall 都會觸發 SIGSYS，轉給 Sentry 處理。Sentry 自己也被一份很嚴的主機 seccomp profile 限制住。（[gVisor Security Model](https://gvisor.dev/docs/architecture_guide/security/)、[gVisor Platforms](https://gvisor.dev/docs/architecture_guide/platforms/)）

## 3. 威脅模型與範圍

假設攻擊者能在容器裡以 root 執行任意程式。容器用 Docker 預設的 capabilities 和 AppArmor（`docker-default`），沒有 `--privileged`，沒有掛 Docker socket 或主機目錄，網路設成 `--network none`。

主機是一台 x86-64 VM，Ubuntu 26.04.1 LTS，kernel `7.0.0-44-generic`。報告裡說的「host kernel」指的就是這台 VM 的 kernel。

這次不重現漏洞、不比效能、不談網路隔離，也沒有測 gVisor 的 KVM 平台。

## 4. 方法

### 4.1 四組設定

| 組別 | 設定 | 說明 |
|---|---|---|
| A（`default`） | runc + Docker 內建 seccomp | Docker 29.1.3 內建的是 moby/profiles seccomp v0.1.0，原檔放在 `host/seccomp/docker-29.1.3-default.json` |
| B（`unconfined`） | runc + `seccomp=unconfined` | 完全不過濾，當作基準 |
| C（`strict`） | runc + `host/seccomp/strict.json` | 以上游 moby/profiles 最新 profile（commit `9ee3204`）為底，拿掉 `splice`、`tee`、`vmsplice`，並用 argument 過濾讓 `futex` 只能做非 PI 的操作 |
| D（`gvisor`） | gVisor runsc（systrap） | release-20261130.0 |

要注意 A 和 C 的底不一樣。比對之後發現，Docker 29.1.3 內建 profile 對 `socket()` 只擋 AF_VSOCK，而上游最新 profile 改成 address family 的 allowlist，AF_ALG 不在裡面。所以 C 組其實混了兩件事：上游已經加上的強化，以及我們自己額外加的限制。

### 4.2 probe 與 workload

容器內跑的是 `guest/probe.py`，有四個任務：

| 任務 | 內容 |
|---|---|
| `visibility` | 讀 12 項主機資訊：kernel 版本、CPU 型號與數量、記憶體、boot time、uptime、boot_id、kernel cmdline、block device、kernel module 數、DMI 產品名、`/proc/sys/kernel` 項目數。同一支程式也在主機上直接跑一次，當作比對的基準 |
| `cve` | 用無害的 argument 呼叫各 CVE 的入口（見 4.4） |
| `simple` | 讀寫 1 MB temp file，pipe 來回 100 次 |
| `diverse` | 4 條 thread、anonymous 和 file-backed mmap、AF_UNIX socketpair、127.0.0.1 上的 TCP 連線、selector、啟動 child process、列目錄 |

### 4.3 主機端量測

容器啟動後會先停在讀 stdin，這樣 Python 啟動時的呼叫就不會混進來。主機這邊從容器 process 找出它所屬的 cgroup，把 bpftrace 掛在 `tracepoint:raw_syscalls:sys_enter` 上，只看 `cgroup == cgroupid(該容器)` 的呼叫（腳本是 `host/trace.bt.in`）。bpftrace 掛好之後才放容器繼續跑，容器結束後停止追蹤。

每次記錄三樣東西：每種 syscall 的次數、發出呼叫的 process 名稱，以及各個 CVE 入口被打到幾次。入口的判斷會看 argument，例如 `socket` 的 address family、`futex` 的 op。

報告中「主機收到」的意思是：這個呼叫通過了 seccomp，進到 host kernel 的 syscall dispatch。seccomp 在 `sys_enter` 這個 tracepoint 之前就執行了，所以被擋下的呼叫不會出現在紀錄裡。測試結果也對得上：`unshare` 在 A 組被擋（EPERM），主機沒看到；在 B 組成功，主機看到了。

gVisor 容器的 cgroup 裡只有 `gvisor_sentry`、stub（`exe`）和 `runsc-fd-parking`，所以 D 組量到的是這些 sandbox process 發出的呼叫，不是應用程式本身的。

### 4.4 CVE 與入口

| CVE | 漏洞 | probe 實際做的事 | 類型 |
|---|---|---|---|
| CVE-2024-1086 | nf_tables use-after-free（列入 CISA KEV，曾被勒索軟體利用） | 在 child process 裡 `unshare(CLONE_NEWUSER\|CLONE_NEWNET)`，成功的話再開 `NETLINK_NETFILTER` socket | 非必要呼叫 |
| CVE-2026-31431 Copy Fail | AF_ALG（algif_aead）的邏輯錯誤，能寫 page cache 拿到 root（2026-05 列入 KEV） | `socket(AF_ALG, SOCK_SEQPACKET)` 後關掉 | 可用 argument 過濾 |
| CVE-2026-53362 ipv6_frag_escape | IPv6 UDP fragmentation 路徑 out-of-bounds write，Red Hat 確認能逃出容器（2026-08 列入 KEV） | `socket(AF_INET6, SOCK_DGRAM)` 加 `setsockopt(UDP_CORK)`，不送資料 | 必要呼叫（網路） |
| CVE-2026-43499 GhostLock | futex priority inheritance 的 use-after-free | 對自己的、沒人競爭的 futex 做 `FUTEX_LOCK_PI` 再 `FUTEX_UNLOCK_PI` | 必要呼叫（kernel） |
| CVE-2023-2598 | io_uring fixed buffer out-of-bounds | `io_uring_setup(1)` 後關掉 | 對照 |
| CVE-2022-0847 Dirty Pipe | pipe flag 沒有初始化 | 從唯讀檔 `splice` 1 byte 到 pipe | 對照 |

測試主機的 kernel 7.0.0-44 已經修補這些漏洞，probe 也沒有構造觸發條件，所以這裡只量入口到不到得了。漏洞的細節參考各 CVE 的公告和資安廠商的分析，連結在第 8 節。

### 4.5 相容性測試與重複次數

RQ3 另外用官方 image（固定 digest）啟動 nginx 1.29 和 redis 8，在容器裡用 `wget` 和 `redis-cli ping` 確認服務有回應。每組每個任務各跑 3 次。版本資訊和 profile hash 記在 `results/summary.md` 開頭。

## 5. 結果

完整表格在 `results/summary.md`。RQ1 到 RQ3 的三次重複結果完全一樣。

### 5.1 RQ1 主機可見性

| 項目 | A／B／C（runc） | D（gVisor） |
|---|---|---|
| kernel 版本、kernel cmdline | 真實（7.0.0-44-generic） | 假的（4.19.0-gvisor） |
| CPU 型號 | 真實（AMD Ryzen 9 9950X） | `unknown` |
| boot time、uptime、boot_id | 真實 | sandbox 自己的（uptime 約 0.15 秒，boot_id 每次都不同） |
| block device（`/proc/partitions`） | 真實（看得到 `sda` 和所有 partition） | 檔案不存在 |
| kernel module 數 | 真實（86） | 0 |
| `/proc/sys/kernel` 項目數 | 158 | 21 |
| CPU 數量、記憶體總量、DMI 產品名 | 真實 | 真實 |

A、B、C 三組讀到的東西完全一樣。讀這些檔案只要 `openat` 和 `read`，seccomp 再怎麼收緊也不可能擋，資訊外洩不是它能處理的問題。

gVisor 的 `/proc` 是 Sentry 產生的，大部分能用來辨識主機的資訊都被換掉或藏起來了。不過 CPU 數、記憶體總量反映的還是實際配給的資源，DMI 產品名也照實顯示。

### 5.2 RQ2 CVE 入口可達性

每格是「容器內回傳值 ／ 主機有沒有收到」。

| CVE 入口 | A 預設 | B 無過濾 | C 嚴格 | D gVisor |
|---|---|---|---|---|
| 1086：`unshare(CLONE_NEWUSER)` | EPERM ／ 否 | OK ／ 是 | EPERM ／ 否 | EPERM ／ 否 |
| 31431：`socket(AF_ALG)` | OK ／ 是 | OK ／ 是 | EPERM ／ 否 | EAFNOSUPPORT ／ 否 |
| 53362：`socket(AF_INET6, DGRAM)` | OK ／ 是 | OK ／ 是 | OK ／ 是 | OK ／ 否 |
| 53362：`setsockopt(UDP_CORK)` | OK ／ 是 | OK ／ 是 | OK ／ 是 | OK ／ 否 |
| 43499：`futex(FUTEX_LOCK_PI)` | OK ／ 是 | OK ／ 是 | EPERM ／ 否 | OK ／ 否 |
| 2598：`io_uring_setup` | EPERM ／ 否 | OK ／ 是 | EPERM ／ 否 | EPERM ／ 否 |
| 0847：`splice` | OK ／ 是 | OK ／ 是 | EPERM ／ 否 | OK ／ 否 |

一般程式用不到的入口，預設 seccomp 就擋掉了。在 A 組，用 `unshare` 建 user namespace 和 `io_uring` 都沒有進到 host kernel。B 組拿掉 seccomp 之後，這兩個都到了主機，而且 `unshare` 成功、`NETLINK_NETFILTER` socket 也開得起來，CVE-2024-1086 需要的前置條件全部成立。

比較意外的是 Copy Fail。A 組的 `socket(AF_ALG)` 成功了，主機也收到了；要換成上游最新 profile（C 組）才會被擋。換句話說，seccomp 用 argument 過濾是擋得住這類入口的，但擋不擋得到，要看實際部署的是哪一版預設 profile。

程式本來就需要的呼叫就難辦了。CVE-2026-53362 的入口在 A、B、C 三組都進了 host kernel，因為擋掉 IPv6 UDP 會讓正常的網路程式出問題。`futex` 和 `splice` 也只有 C 組擋得住，而且用的是預設 profile 裡沒有的限制。

gVisor 的情況不一樣：四個 CVE 的入口，主機一個都沒收到。容器裡有些呼叫成功（IPv6 UDP、PI futex、`splice`），有些失敗（AF_ALG 回 EAFNOSUPPORT），但 host kernel 都沒有看到對應的呼叫，因為這些都由 Sentry 自己實作或拒絕。也就是說，在 gVisor 裡，呼叫成功不代表 host kernel 收到了。

### 5.3 RQ3 收緊 seccomp 的代價

| 測試 | A | B | C | D |
|---|---|---|---|---|
| nginx、redis 啟動並回應 | ok | ok | ok | ok |
| `simple`、`diverse` workload | ok | ok | ok | ok |
| Python `os.splice` | OK | OK | EPERM | OK |
| PI futex 加鎖 | OK | OK | EPERM | OK |

nginx、redis 和兩種 workload 都沒用到被拿掉的呼叫，所以在 C 組照常運作。但直接用 `splice` 或 PI lock 的程式在 C 組就會失敗，例如 HAProxy 的 splice 轉送，或是用 `PTHREAD_PRIO_INHERIT` 的即時程式。一個程式會不會用到這些呼叫，常常要實際跑過才知道，這就是收緊 profile 要付的代價。gVisor 不需要針對 workload 調 profile，四項都正常。

### 5.4 RQ4 主機實際收到的 syscall 種類

| 組別 | `simple` | `diverse` | 只在 `diverse` 出現 |
|---|---|---|---|
| A／B／C（runc） | 13 | 58 | 46 |
| D（gVisor） | 21（19–25） | 36 | 14 |

在 runc 下，主機收到的種類跟著 workload 變多，從 13 種到 58 種，多出來的大多是應用程式直接用的介面，像 `socket`、`bind`、`connect`、`accept4`、`execve`、`epoll_*`。三組 runc 的集合完全相同，因為這兩種 workload 用到的呼叫，預設 profile 和嚴格 profile 都有放行。

gVisor 下種類也會變多（中位數從 21 到 36），但多出來的東西性質不同，大多和 Sentry 自己的機制有關。啟動 child process 時，Sentry 要建新的 stub process，會用到 `clone`、`ptrace`、`seccomp`、`prctl`、`wait4`、`kill`；directfs 開檔時則用到 `openat`、`statx`、`readlinkat`、`getdents64`。應用程式的網路呼叫沒有到主機：`socket`、`bind`、`connect`、`sendto` 都沒出現，因為網路是 netstack 在 Sentry 裡處理的。

開發期間另一輪完整測試裡出現過 1 次 `accept4`。我們另外追了一下，那是 Sentry 在自己的管理用 unix socket（`runsc-<id>.sock`）上接受 runsc 的控制連線，`docker exec` 就會觸發，跟容器裡的程式無關。

gVisor 的 `diverse` 和 runc 的 58 種只有 19 種重疊。另外 gVisor 每次量到的種類數會有些浮動，三輪完整測試中 `simple` 在 18–25 種之間、`diverse` 在 36–38 種之間，差異主要來自 `sched_yield`、`tgkill`、`clone` 這些 scheduling 和 control plane 的活動；runc 則每次都一模一樣。

所以 gVisor 的主機攻擊面並不是固定不變的，只是它跟著 Sentry 用到哪些機制變，而不是跟著應用程式用了哪些介面變。應用程式原本能直接碰到的 host kernel 介面，被換成了 Sentry 那一組、而且受 seccomp 限制的呼叫。

呼叫的總次數方面，gVisor 比 runc 多很多（`diverse` 每次大約 2,500 次，runc 約 400 次），主要來自 systrap 的 signal 處理和 `futex`。這是攔截的成本，不過我們沒有做效能量測，不在這裡下結論。

## 6. 討論

| | seccomp（runc） | gVisor |
|---|---|---|
| 非必要的危險呼叫（`unshare`、`io_uring`） | 預設就擋 | 主機收不到 |
| 可用 argument 過濾的入口（AF_ALG） | 看 profile 版本，Docker 29.1.3 預設沒擋 | 主機收不到 |
| 必要呼叫裡的漏洞（IPv6 UDP） | 擋不了 | 主機收不到 |
| 必要但能用 argument 限制的呼叫（PI `futex`、`splice`） | 擋得了，但用到的程式會壞 | 主機收不到，程式也正常 |
| 資訊外洩（`/proc`） | 擋不了 | 內容由 sandbox 產生 |
| 主機收到的種類 | 跟著應用程式增加（13 → 58） | 跟著 Sentry 的機制增加（21 → 36），和應用程式介面脫鉤 |

如果跑的是自己信得過的程式，預設 seccomp 已經能擋掉大部分用不到的危險入口，只是要留意實際用的是哪一版預設 profile，像 Docker 29.1.3 就放行了 AF_ALG。如果跑的是不可信的程式，seccomp 在資訊外洩和必要呼叫這兩塊有結構上的死角，gVisor 可以補上，代價是多一層攔截的開銷和一些相容性風險。

gVisor 也不是沒有風險。Sentry 本身可能有漏洞，Sentry 用到的那組主機呼叫也還是攻擊面。差別在於攻擊者得先打下 Sentry，再用這組有限的呼叫去攻擊 host kernel。

## 7. 相關研究

| 論文 | 主要貢獻 | 和本研究的關係 |
|---|---|---|
| Ghavamnia et al., Confine, RAID 2020 | 用靜態分析替容器產生專屬的 seccomp profile，並把 syscall 對應到 kernel CVE | 沿用「CVE 入口」的對應方式，改用主機端追蹤實際確認入口有沒有到 |
| Jang et al., SecQuant, ESORICS 2022 | 量化容器的 syscall 暴露，指出只看數量不足以描述風險 | RQ4 同時列出種類數和實際名稱，把應用程式介面和 sandbox 機制分開來看 |
| Yang & Tak, 2020 | 用加權方式比較 runc、gVisor、Kata 的主機 syscall 暴露 | 我們用 bpftrace 實測，並加入 2024–2026 年的 CVE |
| Young et al., The True Cost of Containing, HotCloud 2019 | 分析 gVisor 的 Sentry／Gofer 架構與效能 | 只參考架構的部分，不做效能比較 |

原文：[Confine](https://www.usenix.org/conference/raid2020/presentation/ghavanmnia)；[SecQuant](https://research.ibm.com/publications/secquant-quantifying-container-system-call-exposure)；[Yang & Tak](https://journal.kci.go.kr/jksci/archive/articleView?artiId=ART002627060)；[Young et al.](https://www.usenix.org/conference/hotcloud19/presentation/young)。

## 8. CVE 參考資料

- CVE-2024-1086：[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- CVE-2026-31431 Copy Fail：[Unit 42 分析](https://unit42.paloaltonetworks.com/cve-2026-31431/)、[oss-security](https://openwall.com/lists/oss-security/2026/04/29/23)
- CVE-2026-53362 ipv6_frag_escape：[Red Hat RHSB-2026-009](https://access.redhat.com/security/vulnerabilities/RHSB-2026-009)、[NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-53362)、[oss-security](https://openwall.com/lists/oss-security/2026/07/20/2)
- CVE-2026-43499 GhostLock：[oss-security](https://openwall.com/lists/oss-security/2026/07/08/12)、[TuxCare 分析](https://tuxcare.com/blog/ghostlock-cve/)
- 同一時期的 runc escape 漏洞（CVE-2025-31133、CVE-2025-52565、CVE-2025-52881）是容器 runtime 本身的錯誤，不屬於 syscall 入口型的漏洞，所以沒有納入：[CNCF 技術說明](https://www.cncf.io/blog/2025/11/28/runc-container-breakout-vulnerabilities-a-technical-overview/)

## 9. 限制

我們只量了入口。kernel 已經修補，probe 也沒構造觸發條件，所以「主機收到入口呼叫」只能說攻擊面還在，不代表漏洞能被利用；「沒收到」也只針對我們測的這個入口。而且「入口」本身是簡化過的說法，例如 CVE-2024-1086 真正的利用還需要操作 nf_tables，我們只測到 user namespace 和 netlink socket 這一步。

容器內的回傳值也會受 AppArmor（`docker-default`）和 capabilities 影響。主機端追蹤只能告訴我們呼叫有沒有通過 seccomp 進到 kernel，沒辦法說明每一個 EPERM 是誰擋的。

D 組量到的是 sandbox process（Sentry、stub）的呼叫，不是應用程式本身的，量測期間也包含 sandbox 在等待和結束時的活動。

A 組用的是 Docker 29.1.3 內建 profile，C 組用的是上游最新 profile 再加限制，所以兩組的差別不全是我們加的那些限制造成的。

最後，測試只有兩種自己寫的 workload、一台 x86-64 VM、一組軟體版本，每項跑 3 次，結果不能直接套到其他 kernel 或其他版本的 gVisor。

## 10. 結論

同一台主機、同一個 image、同樣的 workload，從主機端追蹤看到的結果是：

預設 seccomp 對用不到的危險呼叫很有效，`unshare`（user namespace）和 `io_uring` 都沒進到 host kernel。但 Docker 29.1.3 的預設 profile 放行了 2026 年 Copy Fail 的 AF_ALG 入口。

seccomp 有兩個光靠收緊 profile 補不起來的缺口。第一是資訊外洩，四組裡只有 gVisor 改變了 `/proc` 的內容。第二是必要呼叫本身的漏洞：CVE-2026-53362 的入口在三組 runc 下都到了主機；擋掉 `splice` 和 PI futex 則會讓用到它們的程式失敗。

在 gVisor 下，四個 CVE 的入口都沒有到 host kernel，應用程式的網路呼叫也沒有。主機收到的呼叫變成由 Sentry 的機制決定。

要用哪一種防護，要看 workload 有多可信。信得過的程式，用最新版的預設 seccomp 就能擋掉大部分用不到的入口；不可信的程式，就值得付出 gVisor 的攔截成本。
