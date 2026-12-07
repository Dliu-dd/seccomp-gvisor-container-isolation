# 第三方內容

`host/seccomp/` 底下兩份 seccomp profile 取自 Moby 專案，採 Apache License 2.0 授權，全文見 [licenses/moby-profiles-apache-2.0.txt](licenses/moby-profiles-apache-2.0.txt)。

- `docker-29.1.3-default.json`：moby/moby `docker-v29.1.3` tag 的 `vendor/github.com/moby/profiles/seccomp/default.json`（moby/profiles seccomp v0.1.0），也就是 Docker 29.1.3 預設套用的 profile。
- `moby-9ee3204.json`：[moby/profiles](https://github.com/moby/profiles) commit `9ee3204f0d0cfa19ca2c6a7b0fcf5a2b353954ae` 的 `seccomp/default.json`。

`strict.json` 是 `build_strict.py` 從 `moby-9ee3204.json` 改出來的。
