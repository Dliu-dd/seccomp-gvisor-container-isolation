# seccomp 與 gVisor 下的主機可見性與漏洞暴露觀測

我們把同一個容器分別放在四種設定下跑：runc 搭配 Docker 預設 seccomp、runc 不開 seccomp、runc 搭配我們收緊過的 seccomp，以及 gVisor。容器裡記下每個呼叫的回傳值；主機上則用 bpftrace 看哪些 syscall 真的進了 host kernel。

主要觀察：

- seccomp 確實能把用不到的呼叫擋在外面，像 `unshare`、`io_uring` 預設就進不來。但它管不到兩種情況：一是讀 `/proc` 就能拿到的主機資訊，二是程式本來就需要、自己卻有漏洞的呼叫，例如 `socket(AF_INET6)`、`splice`、`futex`。
- Docker 29.1.3 內建的 seccomp 沒有擋 `AF_ALG`，所以 Copy Fail（CVE-2026-31431）的入口在預設設定下會到主機。
- 在 gVisor 下，主機看到的是 Sentry 自己發出的呼叫。四個 CVE 的入口都沒有到主機，應用程式的網路呼叫也沒有，`/proc` 裡大部分內容是 sandbox 自己生的。

## 研究問題

| | 問題 | 怎麼量 |
|---|---|---|
| RQ1 | 容器能讀到多少真實的主機資訊？ | 在容器內讀 12 項 `/proc`、`/sys` 資訊，跟主機直接讀到的值比對 |
| RQ2 | CVE 的入口呼叫會不會進到 host kernel？ | 容器內的回傳值，加上 bpftrace 在主機上有沒有看到這個呼叫（含 argument） |
| RQ3 | seccomp 收緊之後，正常程式會不會壞？ | nginx、redis 能否啟動並回應；`os.splice`；PI futex |
| RQ4 | 主機實際收到幾種 syscall？換 workload 會不會變？ | 用 bpftrace 依容器 cgroup 統計，比較兩種 workload |

| 組別 | 設定 |
|---|---|
| A | runc + Docker 29.1.3 內建 seccomp |
| B | runc + `seccomp=unconfined` |
| C | runc + `host/seccomp/strict.json`（上游最新的 Moby profile，再擋掉 `splice`／`tee`／`vmsplice` 和 PI futex） |
| D | gVisor runsc（systrap 平台） |

測的 CVE 是 CVE-2024-1086（nf_tables）、CVE-2026-31431（Copy Fail）、CVE-2026-53362（ipv6_frag_escape）和 CVE-2026-43499（GhostLock），另外拿 CVE-2023-2598（io_uring）和 CVE-2022-0847（Dirty Pipe）當對照。probe 只呼叫入口、argument 都是無害的，不會真的觸發漏洞，而且測試主機的 kernel 已經修補過。

數據在 [results/summary.md](results/summary.md)，分析和討論在 [docs/report.md](docs/report.md)。

## 怎麼跑

需要一台 x86-64 Linux 主機，能 SSH 登入，帳號要有免密碼 sudo。我們用的是 Ubuntu 26.04 VM。

第一次先在主機上裝好 Docker、bpftrace、kernel headers 和 gVisor：

```bash
ssh user@host 'sudo bash -s' < host/setup.sh
```

接著在自己的電腦上執行下面這行。它會把 `guest/`、`host/` 傳到主機，跑完 4 組各 3 次，再把結果抓回 `results/`：

```bash
LAB_HOST=user@host ./remote.sh
```

如果已經在 Linux 主機上，也可以直接跑：

```bash
sudo host/run.sh
```

`LAB_REPS` 可以改重複次數，`LAB_GROUPS` 可以只跑部分組別，例如 `LAB_GROUPS="default gvisor"`。

跑過一次完整測試之後（需要 `seclab:local` image），`sudo host/demo.sh` 會現場重跑 RQ1、RQ2、RQ4 的重點比較（幾秒鐘），錄好的影片在 [docs/demo/demo.mp4](docs/demo/demo.mp4)。

## 目錄

`guest/` 放容器裡跑的東西，`host/` 放主機上跑的東西。

```
remote.sh            從自己的電腦透過 SSH 跑整套測試
guest/
  Dockerfile         python:3.13-slim，固定 digest
  probe.py           probe 和 workload（visibility、cve、simple、diverse）
host/
  setup.sh           安裝 Docker、bpftrace、gVisor
  run.sh             跑四組容器、掛 bpftrace、測 nginx/redis，最後產生摘要
  demo.sh            現場 demo：RQ1、RQ2、RQ4 重點比較
  trace.bt.in        bpftrace 腳本樣板
  analyze.py         results/raw → results/summary.md
  seccomp/
    docker-29.1.3-default.json   Docker 29.1.3 內建 profile（A 組，留作對照）
    moby-9ee3204.json            上游 moby/profiles 最新 profile
    build_strict.py              從上游 profile 產生 strict.json
    strict.json                  C 組 profile
docs/
  report.md          報告
  demo/demo.mp4      demo 影片
  third-party.md     Moby seccomp profile 的來源與授權
  licenses/
results/
  summary.md         整理過的結果表
  raw/
    host/            主機端資料（環境、RQ1 的基準值、syscall 對照表、profile hash）
    <組別>/          每次執行的容器輸出、bpftrace 輸出、compat.json
```

組別目錄對應：`default` 是 A、`unconfined` 是 B、`strict` 是 C、`gvisor` 是 D。`results/raw/host/docker-info.json` 沒有進 Git。

## 解讀時要注意

- 「主機收到」是指這個呼叫通過了 seccomp、進到 host kernel 的 syscall 分派。不代表呼叫成功，也不代表執行到了有漏洞的那段程式碼。
- gVisor 容器的 cgroup 裡跑的是 Sentry 這些 sandbox process，所以 D 組統計的是 sandbox 發出的呼叫。
- 我們只確認入口到不到得了，不能拿來證明漏洞能不能被利用。
