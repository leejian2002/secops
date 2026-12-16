# 可疑扫描识别 / nginx 日志接入 / 蜜罐禁区：任务交接文档

- 日期：2026-12-16
- 仓库：`secops-suite`
- 当前主线：Gitee `main`，最近两个相关提交 `0c5fac6`、`96e12d1`
- 文档目标：让没有参与本轮工作的接手者，能独立理解这套东西做了什么、现在能用到什么程度、哪些是已知坑、下一步该先做什么

---

## 1. 交接概览

### 1.1 这套东西解决什么问题

生产机器上的 nginx 访问日志是排查扫描、爆破、恶意爬虫的第一手数据，但过去存在两个断点：

1. nginx 默认只写 `access.log`（combined 格式），scanwatch 和 fail2ban 的自建规则读的是 `access.secops.log`，机器上根本没有这份日志；
2. 蜜罐路径（`/secops-trap/`、`/.secops-canary`）只写在参考配置片段里，装完机器没有对应 `location`，蜜罐 jail 即使开启也收不到任何数据。

本轮把这两步并进安装流程：

- 自动写入 `log_format secops` + `access.secops.log`（`0c5fac6`）；
- 自动注入蜜罐 `location`、预建 `secops-trap.log`、默认启用 `nginx-secops-trap` jail、铺 logrotate（`96e12d1`）。

组件关系：

```text
nginx 请求
  ├─ access_log /var/log/nginx/access.secops.log  ──> scanwatch（只读，产出可疑事件）
  ├─ access_log /var/log/nginx/access.log         ──> 原有日志，不受影响
  └─ 命中 /secops-trap 或 /.secops-canary
        └─ access_log /var/log/nginx/secops-trap.log ──> fail2ban jail nginx-secops-trap
                                                        （maxretry=1，bantime=30 天）
```

scanwatch 的定位必须说清楚：**只读日志、只产出事件、写审计、走告警通道；不写 nft、不调用 fail2ban、不改任何策略。** 真正的封禁由 fail2ban 的 `nginx-secops-*` 规则完成，且蜜罐规则与本轮 scanwatch 是两条独立链路。

### 1.2 当前状态

| 能力 | 状态 | 说明 |
|---|---|---|
| `secops nginx-log` 自动接入 `access.secops.log` | 可用 | dev-122 真机验证过；幂等、改前备份、`nginx -t` 失败自动回滚 |
| 蜜罐 `location` 自动注入 | 可用 | 注入每个 server；已有等价配置会复用，不重复写 |
| 蜜罐日志 `secops-trap.log` 预建 | 可用 | 先于 jail 启用；避免 logpath 不存在导致 fail2ban 起不来 |
| `nginx-secops-trap` 默认开启 | 可用 | 模板 `Enabled: true`，`install.sh` 第 7.2 步自动启用；真机验证过 30 天封禁（源地址为临时覆盖产生的私网/回环地址） |
| logrotate | 可用 | `/etc/logrotate.d/secops-nginx`，轮转后 `kill -USR1` 让 nginx 重开文件 |
| scanwatch 常驻识别 | **部分可用** | 只解析 nginx 单行文本 access log；判定与告警链路可跑，但冷却记账时机、告警可靠性、双日志源重复计数有已知问题 |
| 端口扫描识别（nft/conntrack/netflow） | **未实现** | 当前只能看到 HTTP 访问日志，纯端口扫描（不访问 HTTP）完全不可见 |
| 指纹规则 `nginx-secops-scan` | **未生效** | 模板和 filter 已存在，但默认 `enabled=false`，安装脚本不启用，也未做真机验证 |
| 告警失败重试/队列 | **未实现** | 失败只写一条审计，不重试、不排队，也不写 journald |
| 公网真实来源被蜜罐封禁 | **未实测** | 验证时用临时 jail 覆盖绕过了 ignoreip，真实公网入向未验证 |

**总体结论：日志接入与蜜罐链路是可用状态；scanwatch 是“可演示、可观测，但生产前需要先收敛 3 个已知问题”的部分可用状态。**

---

## 2. 已落地的改动（含 commit）

### 2.1 `0c5fac6`：安装时自动接入 nginx `access.secops.log`

提交标题：`feat(deploy): 安装时自动接入 nginx access.secops.log 日志配置`

主要文件：

| 文件 | 作用 |
|---|---|
| `internal/nginxlog/nginxlog.go` | 接入流程：探测 nginx、算计划、落盘、`nginx -t`、reload、失败回滚 |
| `internal/nginxlog/conf.go` | 最小 nginx 配置解析器 + 改动计划；定义 `log_format secops` 字段契约 |
| `internal/nginxlog/conf_test.go` | 注入/幂等/继承日志等单测 |
| `cmd/secops/nginxlog.go` | `secops nginx-log` CLI 与安装日志输出 |
| `cmd/secops/main.go` | 注册 `nginx-log` 子命令 |
| `deploy/install.sh` | 新增第 7.1 步，安装时调用 `secops nginx-log` |
| `internal/f2b/diagnose.go` | 诊断文案指向自动接入能力 |
| `README.md` | 文档补充 |

CLI：

```bash
sudo secops nginx-log [--dry-run] [--no-reload] [--json]
                      [--nginx-conf /etc/nginx/nginx.conf]
                      [--log-path /var/log/nginx/access.secops.log]
                      [--format secops]
                      [--trap-log-path /var/log/nginx/secops-trap.log]
                      [--no-trap]
                      [--logrotate-dir /etc/logrotate.d]
```

行为：

- 找 nginx：`PATH` 或 `/usr/sbin/nginx`、`/usr/local/nginx/sbin/nginx`、`/sbin/nginx`；找不到就**跳过并说明**，不自动安装 nginx。
- 先跑一次 `nginx -t` 确认“改之前本来就是好的”，否则拒绝改动，避免改完分不清责任。
- `log_format` 属于 http 上下文，写到 include 目录下的固定片段，默认是 `/etc/nginx/conf.d/secops-access-log.conf`（实际目录由配置里的 include 决定，以命令输出为准）。
- 已有等价 `log_format secops` 时不重复定义；如果同名但字段不同，保留用户的定义并给出警告（不覆盖）。
- http 层**已经有写文件的 `access_log`**（主流发行版默认在 `nginx.conf` 的 http 块里写 `access.log`）时，追加一份 `access_log ... access.secops.log secops`，给“自己没有写 access_log、靠继承”的 server 兜底。
- 对“自己写了 `access_log`”的 server，就地追加一份，两份日志并行写；**不覆盖、不删除原有 `access_log`**。
- 对显式 `access_log off` 的 server / http 层不改，避免改变“这台机器不记日志”的策略。
- 如果 http 层**完全没有** `access_log`，脚本不会凭空加 http 层日志（不改日志策略）；此时只有“自己写了 `access_log`”的 server 会写 `access.secops.log`。
- 不加 `limit_req`、`limit_conn` 等会改变行为的指令。

幂等与回滚：

- 内容已等价 → 输出“无需改动”，不 reload；但仍会补齐可能被删掉的日志文件 / logrotate 片段。
- 改前备份：同目录 `.secops-bak-<unix时间戳>-<原文件名>`，点文件不会被 nginx include 通配符加载。
- 写完跑 `nginx -t`，失败则把新建的删掉、改过的写回原文。
- `nginx -t` 通过且 nginx 正在运行才 reload；reload 失败同样回滚配置。
- 没有 nginx、找不到主配置、找不到 include 目录：跳过或失败并说明，安装脚本只告警，不阻断 secops 本体安装。

### 2.2 `96e12d1`：蜜罐默认开启 + location / 日志 / logrotate 自动接入

提交标题：`feat(deploy): 蜜罐默认开启 + nginx 蜜罐 location/日志/logrotate 自动接入`

主要文件：

| 文件 | 作用 |
|---|---|
| `internal/nginxlog/conf.go` | 蜜罐 `location` 注入、等价 location 复用、只影响蜜罐路径 |
| `internal/nginxlog/nginxlog.go` | 预建蜜罐日志、logrotate 接入、`ensureArtifacts` |
| `internal/nginxlog/logrotate.go` | 日志文件预建 + `/etc/logrotate.d/secops-nginx` |
| `cmd/secops/nginxlog.go` | 输出蜜罐 location / 日志 / logrotate 的实际动作 |
| `cmd/secops/f2bjail.go` | `secops f2b jail <模板> --enable/--disable`，含日志存在性校验与幂等 |
| `cmd/secops/main.go` | 注册 `f2b jail`、补充 `nginx-log` 用法说明 |
| `internal/f2b/f2b.go` | `nginx-secops-trap` 模板改为 `Enabled: true`；jail 渲染固定 `backend = polling` |
| `internal/f2b/diagnose.go` | 区分“日志不存在”与“日志存在但为空”，避免默认开启的蜜罐被回放闸门误拒 |
| `internal/api/f2b.go` | 管理台启用时的日志/空日志诊断口径 |
| `deploy/install.sh` | 第 7.2 步自动启用 `nginx-secops-trap` |
| `deploy/nginx/secops-anti-scan.conf` | 手工参考片段同步更新 |
| `deploy/fail2ban/filter.d/nginx-secops-trap.conf`、`deploy/fail2ban/README.md` | 规则与文档同步 |
| `README.md` | 6.44 节完整记录 |

实现的四件事：

1. **蜜罐 location 自动注入**
   - 匹配串固定：`^/(secops-trap|\.secops-canary)`；
   - 注入到**每个** http 上下文里的 `server {}`，包括“只继承 http 层日志”的站点；
   - 命中时写 `access_log /var/log/nginx/secops-trap.log secops;` 并 `return 404`；
   - 已有等价 location（匹配串含 `secops-trap` / `.secops-canary`，或已把日志写到蜜罐文件）直接复用，绝不重复注入；重复 `location` 会让 `nginx -t` 报 duplicate。

2. **日志文件预建**
   - 在配置通过 `nginx -t` 之后、reload 之前，确保 `secops-trap.log` 存在；
   - 只建不截断；代码在没有现成文件时按 `0640` 创建。真机实测为 `644 root:root`（`nginx -t` 会先打开并建出日志文件，此时保留它创建的权限），不影响 root 读取。

3. **jail 默认开启**
   - `internal/f2b/f2b.go` 里 `nginx-secops-trap` 模板 `Enabled: true`；
   - 参数：`maxretry=1`、`findtime=86400`、`bantime=2592000`（30 天）、`port=http,https`、`banaction=nftables-multiport`、`backend=polling`；
   - `ignoreip` 默认：`127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10`；
   - 生成文件：`/etc/fail2ban/jail.d/nginx-secops-trap.local`、`/etc/fail2ban/filter.d/nginx-secops-trap.conf`；
   - `install.sh` 第 7.2 步调用 `sudo secops f2b jail nginx-secops-trap --enable`。

4. **logrotate**
   - 片段：`/etc/logrotate.d/secops-nginx`；
   - 两份日志同组轮转：`daily / rotate 14 / missingok / notifempty / compress / delaycompress / create 0640 root root / sharedscripts`；
   - `postrotate` 用 `kill -USR1 "$(cat /run/nginx.pid)"` 让 nginx 重开文件；
   - 内容相同不重写；`--logrotate-dir -` 可关闭这一步。

`secops f2b jail` 的幂等与回滚：

- 本机没有 `fail2ban-client` → 直接跳过并提示，返回 0（不阻断安装）。
- 启用时日志不存在 → **跳过而不是写 `enabled=true`**（logpath 不存在会让 fail2ban 启动失败）；`--force` 可强行写。
- 停用时文件本来不存在 → 输出“本来就没启用，无需停用”。
- jail + 自建 filter 已与目标一致（忽略“生成时间”那行）→ 不写、不重启 jail。
- 写文件前备份原内容；`fail2ban-client -t` 失败 → 恢复原文件。
- 通过后优先 `fail2ban-client restart <jail>`，失败退回 `reload`；reload 失败只告警，文件保留，等 fail2ban 启动/重载后生效。

注意事项：

- `nginx -t` / reload 失败时，**配置改动会回滚，但已预建的日志文件和 logrotate 片段不会回滚**。这两个动作本身幂等且无副作用，保留是刻意的。
- `deploy/nginx/secops-anti-scan.conf` 是“手工接管 / 加限流”的参考，不会被自动 include；自动接入只做日志和蜜罐 location，不做 `limit_req_zone` / `map`。

---

## 3. 当前实现边界（重要）

### 3.1 只看文本 access log，端口扫描不可见

`internal/scanwatch` 的唯一数据源是 nginx 的**单行文本**访问日志，支持 `log_format secops` 与 `combined` 两种字段顺序，共用同一个正则解析器。

明确不支持：

- Apache 日志、JSON 行、多行日志；
- nginx `error.log`；
- nftables 日志、conntrack、netflow、eBPF、pcap；
- 纯 TCP/UDP 端口扫描（没有 HTTP 请求就不会产生 access log）。

因此“某 IP 扫了 1-65535 端口但一个 HTTP 请求都没发”这类行为，当前 scanwatch **完全看不到**。这不是阈值问题，是数据源缺失。

### 3.2 两条判定

| 类型 `kind` | 判定 | 默认参数 | 备注 |
|---|---|---|---|
| `scan` | 滑窗内同一 IP 请求总量 **>** 30，且 4xx+5xx 占比 **>** 0.8 | 窗口 300 秒 | 严格大于；第 31 条请求才可能触发；错误占比 80% 整不触发 |
| `rhythm` | 相邻请求间隔的变异系数 CV **<=** 0.25 | 至少 8 个间隔样本；窗口 300 秒 | 不要求错误率；监控探针、固定节拍爬虫也会命中 |

补充：

- 间隔只统计“后一条时间晚于前一条”的正间隔，最多保留最近 64 个；
- 事件里同时记录 `interval_entropy_bits`（分桶香农熵）作为辅助指标；
- 事件字段：`kind`、`ip`、`window_start`、`window_end`、`total`、`status_2xx/3xx/4xx/5xx`、`error_ratio`、`interval_cv`、`interval_entropy_bits`、`interval_samples`、`ua`、`note`；落库时追加 `detected_at`、`trust`、`rdns_reason`；
- rDNS 只做 `verified / mismatch / unknown` 标注，不参与封禁；
- 善意爬虫（Googlebot 等）同样会触发阈值，这是设计上接受的误报，需要人工忽略或加白。

### 3.3 冷却：按 `IP+类型` 记账，且记账时机偏早

当前实现：

- key 是 `"<ip>|<kind>"`，即同一 IP 的 `scan` 与 `rhythm` 各自有 30 分钟静默期；
- 记账发生在 `Watcher.Add()` 产出事件时（`allow()` 内部立刻写 `w.last`），**早于**：
  - 忽略名单过滤；
  - 事件落库；
  - 审计写入；
  - 告警投递。
- 因此以下情况都会“占掉”30 分钟窗口：
  - 没有配置任何告警通道（`skip`）；
  - webhook / SMTP 投递失败（`error`）；
  - IP 已被用户加入忽略名单（事件被丢弃，但冷却已记）。
- 冷却表会随 `scanwatch-state.json` 落盘，窗口内的记录跨重启保留；落盘时机是“有事件立刻写，否则每 60 秒”，所以崩溃时最近一小段可能丢。

影响：通道故障期间，重复扫描不会再次告警；等通道恢复后，要等冷却过期才可能再次看到同一 IP 的同类事件。这是一个**可观测性缺口**，不是安全问题，但会让“告警静默”与“没有扫描”难以区分。

### 3.4 告警：无重试、无队列、错误不进 journald

- 一轮轮询里的所有事件合成**一条**告警，主题 `[secops] 可疑扫描告警：<host> 检出 N 个来源`；
- 通道复用 `av.AlertChannels(cfg)`：
  - 显式配置了 `av.alert_channels`（`mail` / `webhook`）就按配置走；
  - 留空则自动选择已配置传输的通道：`notify.webhook` 非空 → webhook；`notify.smtp_host` 非空且 `notify.to` 非空 → mail；
- 没有通道 → 审计 `scanwatch.alert`，`result=skip`，reason 写明“未配置告警通道”；
- 发送失败 → 审计 `result=error`，detail 带 error；
- **没有重试、没有队列、没有退避**；
- daemon 不往 stdout / journald 打日志，失败信息只存在于 `/var/lib/secops/audit.jsonl`；
- 审计写入本身如果失败，也只是静默（`audit.Log.Append` 的错误被忽略），不会影响采集。

### 3.5 其他边界

- 日志读取上限：每轮每个文件最多读 8 MiB；`.gz` 每轮最多 3 个文件、每个最多解压 8 MiB；
- 状态表上限 5 万 IP，超过后淘汰最久未活动的 IP；
- 事件环形缓冲最多 300 条，累计计数 `total` 单独保留；
- `scanwatch-events.json`、`scanwatch-state.json` 含**原始 IP**，固定 0600；
- 审计里的 IP 已脱敏到网段（`203.0.113.0/24`）；
- CLI 读 0600 状态文件，非 root 会读失败并提示，不会静默显示为空。

---

## 4. 配置与文件清单

### 4.1 配置优先级

| 文件 | 权限 | 谁写 | 作用 |
|---|---|---|---|
| `/etc/secops/config.json` | `0640 root:secops` | 人手工编辑 | 基线配置；程序不回写 |
| `/var/lib/secops/runtime-settings.json` | `0600` | 管理台 / 管理 API | 运行期覆盖；优先级高于 `config.json` |

规则：

- 启动或 CLI 读取时，先加载 `config.json`，再 `ApplyRuntimeSettings(stateDir)`；
- `runtime-settings.json` 里的字段用指针区分“没改”和“显式改”：
  - 没提交的字段保持基线；
  - 显式提交的字段覆盖基线；
  - 删除 `runtime-settings.json` 即回到 `config.json` 基线。
- scanwatch 的覆盖段是 `scanwatch`，字段与 `config.json` 的 `scanwatch` 段一一对应：`enabled`、`logs`、`log_format`、`poll_seconds`、`window_seconds`、`min_requests`、`error_ratio`、`rhythm_cv`、`cooldown_minutes`、`rdns`、`read_gzip`。
- 当前 `etc/config.json` 模板里**没有** `scanwatch` 段，加载时由 `config.Default()` / `Validate()` 补默认值；要改出厂默认，需要手工加段。
- 管理台保存后，内存中的 `Cfg.ScanWatch` 立即更新，daemon 下一轮轮询生效（最多一个 `poll_seconds`）；阈值/日志源变化时 watcher 会用内存快照重建，**不会清空当前窗口统计**。

### 4.2 scanwatch 相关状态文件

全部在数据目录 `/var/lib/secops`：

| 文件 | 写入方 | 内容 |
|---|---|---|
| `scanwatch-state.json` | daemon | 滑窗快照：每个 IP 的样本、间隔、UA、静默期 `cooldowns`；有事件立刻写，否则每 60 秒 |
| `scanwatch-events.json` | daemon | 近期事件环形缓冲，最多 300 条 + 累计 `total` |
| `scanwatch-ignored.json` | 管理台 / CLI | 忽略名单，只影响本机 scanwatch，不动策略；daemon 每轮重读 |
| `scanwatch-status.json` | daemon | 运行态：每个日志源的 `path/offset/size/last_read_at/lines/rotated_lines/last_error`、`parsed_lines`、`unparsed_lines`、`tracked_ips`、`total_detected`、`last_error` |
| `scanwatch-offset-<sha1前12>.json` | daemon / Tailer | 每个日志源独立 offset，多日志源互不干扰 |
| `scanwatch-offset-<sha1前12>.json.rotated.json` | daemon / Tailer | `.gz` 已读版本标记（大小 + mtime），避免重复消费 |

注意：

- offset 文件按日志绝对路径的 SHA-1 前 12 位派生；换日志路径等于换游标，会从头读；
- 文件变小（copytruncate）或 inode 变化（rename + 新建）都会从头读；
- `scanwatch-state.json` 里的 `cooldowns` 是排查“为什么不再报”的关键，别随手删。

### 4.3 审计文件

- 路径：`/var/lib/secops/audit.jsonl`
- 权限：`0640`
- 结构：JSONL，带 `seq`、`prev`、`hash` 的 SHA-256 哈希链
- 写入者：`secopsd` / root CLI；管理面通过 unix socket 交给 daemon 写，避免多进程同时追加破坏链

scanwatch 相关审计动作：

| action | result | 说明 |
|---|---|---|
| `scanwatch.detect` | `ok` | 每个事件一条；Target 是脱敏网段；detail 含 kind、计数、占比、窗口、CV、UA、trust |
| `scanwatch.alert` | `ok` / `error` / `skip` | 每轮告警结果；`skip` 表示无可用通道，`error` 带错误原因 |
| `scanwatch.state` | `error` | 事件库或窗口快照落盘失败 |

**不要删审计文件里的行，也不要用编辑器改行。** 哈希链按 `prev_hash` + 当前记录计算，删一行或改一个字节都会让 `secops audit verify` 在断点处失败。需要控制体积时，应停机后整文件归档并移除（新文件会从 genesis 重新起链），而不是删中间行；目前代码没有内置审计轮转。

### 4.4 日志路径

| 路径 | 用途 |
|---|---|
| `/var/log/nginx/access.secops.log` | scanwatch 默认数据源；`nginx-secops-scan` / `nginx-secops-badbot` 读它 |
| `/var/log/nginx/access.log` | 原有访问日志；自动接入不会覆盖或删除 |
| `/var/log/nginx/secops-trap.log` | 蜜罐专用；`nginx-secops-trap` 读它 |
| `/var/log/fail2ban.log` | fail2ban 运行日志（模板 `f2b.log_path` 默认值） |
| `/var/lib/secops/audit.jsonl` | 审计哈希链 |

### 4.5 fail2ban / nginx 产物

| 路径 | 说明 |
|---|---|
| `/etc/nginx/conf.d/secops-access-log.conf` | 自动写入的 http 上下文片段（实际目录以 `nginx-log` 输出为准） |
| `/etc/logrotate.d/secops-nginx` | secops 管理的 nginx 日志轮转 |
| `/etc/fail2ban/jail.d/nginx-secops-trap.local` | 蜜罐 jail，默认 `enabled = true` |
| `/etc/fail2ban/filter.d/nginx-secops-trap.conf` | 蜜罐 filter |
| `/etc/fail2ban/filter.d/nginx-secops-scan.conf` | 指纹 filter（jail 默认未启用） |
| `/etc/fail2ban/filter.d/nginx-secops-badbot.conf` | 扫描器 UA filter（jail 默认未启用） |

---

## 5. 常用排查命令

以下命令默认在目标 Linux 机器上以 root 执行；`jq` 需要单独安装。

### 5.1 看运行态与配置

```bash
sudo secops scanwatch status | jq
```

重点字段：

- `enabled`：配置里的开关；
- `logs`：当前生效的日志源（已经合并 `runtime-settings.json`）；
- `alert_channels`：当前可用告警通道；
- `status.enabled`：daemon 运行态是否真的在采集；
- `status.sources[].offset / lines / last_error`：每个日志源的读取进度；
- `status.tracked_ips`：当前滑窗在册 IP 数；
- `status_age_seconds`：状态文件多久没更新（远大于 `poll_seconds` 说明 daemon 没跑）；
- `events_total` / `events_kept` / `ignored`：累计事件、环形缓冲保留数、忽略名单数量。

如果配置开了但 daemon 没采集，命令会返回 1 并在 stderr 提示检查 `secopsd` 与日志路径。

### 5.2 查事件

```bash
sudo secops scanwatch list -n 50 | jq
sudo secops scanwatch list -n 50 --all | jq        # 包含已忽略
sudo jq '.events[0:10]' /var/lib/secops/scanwatch-events.json
```

事件里的 `ip` 是原始地址，`ip_masked` 是脱敏地址；对外粘贴时用脱敏形式。

### 5.3 查 `scanwatch.alert` 的 skip / error / ok

```bash
sudo tail -n 5000 /var/lib/secops/audit.jsonl \
  | jq -c 'select(.action=="scanwatch.alert") | {ts,result,detail}' \
  | tail -n 20
```

只看失败的：

```bash
sudo tail -n 5000 /var/lib/secops/audit.jsonl \
  | jq -c 'select(.action=="scanwatch.alert" and .result!="ok") | {ts,result,detail}'
```

顺手校验审计链：

```bash
sudo secops audit verify
```

### 5.4 看冷却表

```bash
sudo jq '.cooldowns' /var/lib/secops/scanwatch-state.json
```

key 形如 `203.0.113.88|scan`、`203.0.113.88|rhythm`；value 是上次产出事件的时间。只保留仍在冷却期内的记录，过期后下一次快照会清掉。

### 5.5 看可用通道

```bash
sudo secops scanwatch status | jq '.alert_channels'
sudo secops env | jq '.av_scan.alert_channels'
```

通道为空时，`scanwatch.alert` 会记 `skip`，不会尝试投递。

### 5.6 看日志源与 offset

```bash
sudo jq '.sources' /var/lib/secops/scanwatch-status.json
sudo ls -l /var/lib/secops/scanwatch-offset-*.json
sudo jq '.scanwatch' /var/lib/secops/runtime-settings.json
```

### 5.7 手工回放（不动 daemon 状态）

```bash
sudo secops scanwatch --log /var/log/nginx/access.secops.log
sudo secops scanwatch --log /var/log/nginx/access.secops.log --follow --interval 5s
sudo secops scanwatch --log /var/log/nginx/access.secops.log --rdns
```

默认 offset 是 `<log>.secops-offset.json`，与 daemon 的 `scanwatch-offset-<sha1>.json` 不是同一份；手工回放只输出 JSON 事件，不写防火墙、不写 daemon 事件库。

### 5.8 看蜜罐 jail 与封禁

```bash
sudo fail2ban-client status nginx-secops-trap
sudo fail2ban-client get nginx-secops-trap logpath
sudo fail2ban-client get nginx-secops-trap bantime
sudo nft list ruleset | grep -A8 'addr-set-nginx-secops-trap'
```

### 5.9 重新接入 nginx 日志 / 蜜罐

```bash
sudo secops nginx-log --dry-run      # 先看要改哪些文件
sudo secops nginx-log                # 幂等接入/补齐
sudo secops nginx-log --no-trap      # 只接访问日志，不注入蜜罐 location
sudo secops f2b jail nginx-secops-trap --disable
sudo secops f2b jail nginx-secops-trap --enable
```

---

## 6. 未完成 / 待决策

### 6.1 指纹规则：模板已存在，但没有真正生效

用户提出的规则是：

- 路径/扩展名指纹：`/.env`、`/.git/HEAD`、`/actuator`、`/swagger-ui`、`.sql`、`.bak`、`.zip` 等；
- 只匹配 4xx/5xx；
- 5 分钟内 6 次 → 封 24 小时。

代码现状（需要如实说明，避免“以为没做，其实做了一半”）：

- `internal/f2b/f2b.go` 里已有模板 `nginx-secops-scan`：
  - `logpath = /var/log/nginx/access.secops.log`
  - `maxretry = 6`
  - `findtime = 300`
  - `bantime = 86400`
  - `banaction = nftables-multiport`
  - `Enabled: false`
- filter 已存在：`/etc/fail2ban/filter.d/nginx-secops-scan.conf`（或仓库 `deploy/fail2ban/filter.d/nginx-secops-scan.conf`），覆盖的指纹比用户列出的更多（还包含 `/wp-login.php`、`/phpmyadmin`、`/console`、`/manager/html`、`/v2/api-docs`、`/druid`、`/nacos`、`/solr/`、`/_ignition`、`/telescope`、`/vendor/phpunit`、`/cgi-bin/`、`/.DS_Store`、`.tar.gz`、`.old`、`.swp` 等）。
- 但 filter 的状态码只列了 `400|403|404|405|500`，**不是所有 4xx/5xx**；`401`、`429`、`502`、`503` 等不会命中。模板描述里的“4xx/5xx”是概括说法，实际以正则里的枚举为准。
- `install.sh` **只启用** `nginx-secops-trap`，不启用 `nginx-secops-scan`。
- 没有针对这条规则做过真机回放、影子期或封禁验证。

因此准确表述是：**规则已实现为内置模板，但默认关闭、安装不启用、未验证，所以从产品行为上看尚未落地生效。**

待决策：

1. 是否把 `nginx-secops-scan` 也默认开启？默认开启的风险是健康检查、业务下载 `.zip` 返回 404 等误报，以及“5 分钟 6 次”对 CDN/反代后的真实 IP 是否成立；
2. 如果不默认开启，是否在安装输出/管理台给一个明确的“建议启用”提示；
3. 启用前先 `fail2ban-regex` 回放真实日志 + 影子期（`banaction=dummy`），确认命中量与误报；
4. 若要默认开启，需要同时处理 `ignoreip`（内网探针、监控、CDN 回源地址）。

### 6.2 冷却记账时机不合理

背景见 3.3。当前 `allow()` 在产出事件时就写 `w.last`，导致：

- 通道为空 / 投递失败 / IP 已忽略，都会占掉 30 分钟窗口；
- 同一 IP 在通道故障期间的重复扫描不会再产生事件，故障恢复后也无法补报；
- 忽略名单的“忽略”语义与“冷却”耦合，用户点忽略后，取消忽略也可能要等冷却过期才再次看到事件。

待决策：

1. 是否把冷却拆成两个概念：
   - `detected`：判定层去重，避免同一窗口刷事件；
   - `alerted`：投递成功后才记账，失败可重试；
2. 或者保留当前 `detected` 冷却，但投递失败时**回滚**冷却（实现上要小心并发）；
3. 忽略名单命中时不应写冷却；
4. 是否给告警失败加一个简单的内存重试队列（例如下一轮重试 1 次），或至少写 journald 让 `journalctl -u secopsd` 能看到。

### 6.3 dev-122 上 scanwatch 双日志源未收敛，会重复计数

真机 `runtime-settings.json` 里 `scanwatch.logs` 仍是：

```json
["/var/log/nginx/access.log", "/var/log/nginx/access.secops.log"]
```

而 nginx 自动接入后，同一请求会同时写 `access.log` 和 `access.secops.log`。scanwatch 把两个文件都当独立数据源，每个请求被计两次：

- 请求量阈值是“严格大于 30”，双源计数下约 16 个真实请求就会触发；
- `error_ratio` 仍是比例，影响较小，但 `total`、状态码计数、事件展示都会翻倍；
- 两个文件轮转节奏不同，offset 也各自独立，长期运行会出现“一个源落后、一个源超前”的假象。

待决策：

1. 生产上只保留 `access.secops.log` 作为 scanwatch 源；`access.log` 留给原有系统/其他工具；
2. 如果确实需要读 `access.log`（例如某些站点没接 secops 格式），要按站点拆分日志源，避免同一请求进入两个源；
3. 迁移时注意：删掉一个源后，对应的 `scanwatch-offset-<sha1>.json` 可以保留（不影响），也可以清理；
4. 自动接入脚本目前**不会**改 `runtime-settings.json`，这是刻意的（不改用户运行期配置），因此需要人工或管理台收敛。

### 6.4 公网真实来源被蜜罐封禁未实测

真机验证时，回环和私网地址默认在 `ignoreip` 里，本机又没有公网入向 80，所以用了一个临时 jail 覆盖：

- `ignoreself=false`
- `ignoreip=10.0.0.0/8`

制造出“非白名单源”后，fail2ban 才 `Found 127.0.0.1` → `Ban 127.0.0.1`，并验证了 nft 集合与 `curl` 被 reject。

这意味着：

- `maxretry=1`、`bantime=2592000`、filter 正则、jail 默认开启、日志落盘、nft action 这些环节都验证过；
- 但“真实公网 IP 访问 `/secops-trap/` 后被封 30 天”没有在真实公网入向环境验证；
- CDN / 反代场景下，nginx 看到的可能是回源 IP，`ignoreip` 与 `real_ip` 配置会影响最终封谁。

待决策 / 待验证：

1. 用一台外部 VPS 或端口映射产生真实非私网源 IP，验证一次完整链路；
2. 确认生产是否有 CDN / 反代；如果有，先配置 `real_ip_header` / `set_real_ip_from`，再启用蜜罐，避免封回源 IP；
3. 确认 `ignoreip` 是否包含运维跳板机、监控探针、内网网关。

### 6.5 本机 `go test ./...` 的 3 个既有失败

在这台 Windows 开发机上运行 `go test ./...` 会有 3 个失败，均与本次改动无关，属于 Windows 与 Linux 的路径 / 文件权限语义差异：

| 测试 | 失败点 | 原因 |
|---|---|---|
| `internal/av` `TestDecideProtectsSystemPaths` | `/bin/ls` 等被判定为可 `delete`，没有降级为 `quarantine` | `IsProtectedPath` 按 Unix 绝对路径前缀判断，Windows 上 `/bin/ls` 不是同一套路径语义 |
| `internal/av` `TestQuarantineRoundTrip` | 隔离区 payload 权限期望 `0000`，实际 `0444` | Windows 不保留 POSIX 权限位，`chmod` 语义不同 |
| `internal/config` `TestRuntimeFeedsRoundTrip` | 覆盖文件权限期望 `0600`，实际 `0666` | 同上，Windows 文件权限语义不同 |

这些失败不应作为“本轮改动破坏测试”的依据；Linux 上 README 记录的 `make check` 是全绿的。接手后如果要在这台 Windows 上开发，建议：

- 用 `go test ./internal/scanwatch ./internal/nginxlog ./internal/f2b` 做局部验证；
- 或在 WSL / Linux 容器里跑全量 `make check`；
- 不要为了“让 Windows 全绿”去改生产语义的权限断言。

---

## 7. 验证记录

### 7.1 验证环境

- 主机：dev-122
- 系统：Ubuntu 24.04
- nginx：1.24.0
- Fail2Ban：1.0.2
- 特点：`sites-enabled/default` 故意**没有** server 级 `access_log`，全靠 http 层继承，用来覆盖“只继承日志的站点”这条路径

### 7.2 scanwatch（2026-12-14）

已验证：

- `make check` 全绿，新增/覆盖的测试包括 `TestStateSnapshotRestore`、`TestCooldownSurvivesRestart`、`TestTailerRotatedGzip`、`TestEventStoreRingAndIgnore`、`TestOffsetPathDistinct`、`TestScanWatchDefaults/Validation`、`TestRuntimeSettingsScanWatchApply`；
- 真 secopsd + 合成 access log（TEST-NET-3 地址）：
  - 35 行、1 秒间隔、6 条 200 + 29 条 404；
  - 第 9 行产出 `rhythm`（CV=0）；
  - 第 31 行产出 `scan`（31 条里 25 条 4xx，占比 80.6%）；
  - 三个 IP 各 2 条，共 6 条事件；
- 审计出现 6 条 `scanwatch.detect`（Target=`203.0.113.0/24`）与 2 条 `scanwatch.alert ok`；本地 webhook 桩收到 2 条告警（Markdown 表格、IP 脱敏、含“未写防火墙”提示）；
- `secops scanwatch status/list` 显示的 offset（4269 字节）与事件列表、管理台面板一致；
- **重启续读**：追加 3 行 → `systemctl restart secopsd` → offset 直接到文件末尾、只解析这 3 行、`tracked_ips=3`（窗口恢复）、事件仍为 6 条（静默期跨重启生效）；
- **多日志源**：第二个日志源 35 行 → 单独产出 `rhythm` + `scan`，两个 offset 文件互不影响；
- **`.gz`**：写入 `access.secops.log.1.gz`（35 行）→ 产出 `rhythm` + `scan` 且只消费一次；
- **忽略名单**：POST 忽略后事件标记 `ignored=true`，取消后恢复；
- **管理台**：浏览器登录实测「需要处理 → 近期可疑 IP」列出 6 条待处理（如 `疑似扫描 · 203.0.113.88 · 请求 31 · 4xx/5xx 87%`），每条有「忽略/加白名单」；配置页「可疑扫描」显示“采集中”、日志路径与开关正确回填；
- 验证后已还原：临时管理台账号、`runtime-settings.json`、测试日志、`scanwatch-*.json` 全部清理，开关回到 `false`；未对任何策略/防火墙表做改动。

### 7.3 蜜罐 / nginx 自动接入（2026-12-16）

已验证：

- 干净状态：`secops-trap.log` 不存在、`logrotate.d/secops-nginx` 不存在、`default` 里 `secops-trap` 命中 0；
- `install.sh` 输出：`http 上下文：/etc/nginx/conf.d/secops-access-log.conf（新建）`、`server 块追加 access_log：1 个文件`、`蜜罐 location：2 个 server`、`logrotate：新建`、`nginx -t 通过，已 reload`；备份 `.secops-bak-1797409296-default`；
- 日志先于 jail：装完 `secops-trap.log` 已存在（`mode=644 root:root size=0`），随后才写 jail；
- jail 文件：`enabled = true`、`bantime = 2592000`、`backend = polling`、默认 `ignoreip`；`fail2ban-client status` 出现 `nginx-secops-trap`，`File list: /var/log/nginx/secops-trap.log`；
- 命中：本机 `curl http://127.0.0.1/secops-trap/` → HTTP 404，`secops-trap.log` 落一行，`access.secops.log` 里没有这条（不重复计数）；
- 真封 + 30 天（临时 jail 覆盖）：`Found 127.0.0.1` → `Ban 127.0.0.1`，`Currently banned: 1`，`bantime=2592000`，nft 集合 `addr-set-nginx-secops-trap` 里有 `127.0.0.1`，再访问 `curl` exit=7；`unbanip` 后恢复 404；临时覆盖已删除并 reload，`ignoreip` / `ignoreself` 回默认；
- fail2ban 重启：`systemctl restart fail2ban` → active，5 个 jail 全在；
- 轮转：`logrotate -f /etc/logrotate.d/secops-nginx` → 两份日志各自生成 `.1`、新文件 `0640 root:root`，nginx 主进程 PID 不变；轮转后再访问，新 `secops-trap.log` 与 `access.secops.log` 都有新行（`kill -USR1` 生效）；
- 重跑安装：输出“无需改动 / 已是目标状态”，三份文件 md5 前后一致，`grep -c 'location ~ ^/(secops-trap'` 仍是 2（没有重复注入），`nginx -t` 通过；
- `access.log` 不受影响：重跑前后文件仍在增长，末尾是本次请求；
- 蜜罐命中不会进 `access.secops.log`（避免 scanwatch 重复计数）：`runtime-settings.json` 里 `scanwatch.logs` 仍是 `access.log` + `access.secops.log`，全文 `secops-trap` 出现 0 次；
- 一键停用/再启用：`--disable` → jail 列表少一个、文件 `enabled = false`；`--enable` → 回到 5 个 jail、`enabled = true`；两次 `fail2ban-client -t` 都通过。

### 7.4 明确没验证过的部分

- 公网真实来源 IP 被蜜罐封 30 天的完整链路（见 6.4）；
- `nginx-secops-scan` 指纹规则的真实日志回放、影子期、误报率、封禁效果；
- dev-122 双日志源收敛后的行为（当前仍重复计数）；
- 冷却记账时机调整后的行为（当前代码未改）；
- 告警重试 / 队列 / journald 可见性（当前代码未实现）；
- 纯端口扫描可见性（当前不支持 nft/conntrack/netflow）；
- `.gz` 大文件与长期积压：只验证了 35 行小文件，真实 nginx 每天数百 MB、多个 `access.log.N.gz` 未压测；
- 多日志源只测了 2 个合成文件，未在“多个站点 + 不同轮转策略”下长期运行；
- rDNS 真实爬虫复测：dev-122 出站 DNS 受限，只有早期本地 DNS 结论；
- 窗口快照 5 万 IP 量级下 `scanwatch-state.json` 的大小与写盘耗时；
- 管理台「加白名单」按钮未在本轮重新点击验证（避免动线上表），只确认按钮存在且调用路径未改；
- CDN / 反代未还原真实 IP 时，scanwatch 与 fail2ban 都会看到回源地址；
- CLI 以非 root 读取 0600 状态文件的权限回归；
- 生产 SMTP / webhook 真实端点连通性（沿用既有结论）。

---

## 8. 接手建议（按优先级）

### P0：先让数据可信

1. **收敛 dev-122 的 scanwatch 日志源**
   - 把 `runtime-settings.json` 的 `scanwatch.logs` 改成只保留 `/var/log/nginx/access.secops.log`；
   - 确认真实站点都通过 http 层或 server 层写入了 `access.secops.log`；
   - 观察 1 天，确认 `total` 不再翻倍、offset 正常推进。

2. **决定冷却记账时机**
   - 最低限度：忽略名单命中时不写冷却；投递失败时不要在 `allow()` 里提前占用 30 分钟；
   - 更完整：拆成 `detected` 与 `alerted` 两层，投递成功才记 `alerted`；
   - 改完后补单测：通道为空、投递失败、忽略名单、跨重启四种场景。

3. **决定指纹规则是否启用**
   - 先 `fail2ban-regex` 回放真实 `access.secops.log`，统计命中量与误报；
   - 影子期运行（`banaction=dummy`），观察 3-7 天；
   - 再决定是否默认启用、是否调整 `maxretry/findtime/bantime`、`ignoreip` 是否覆盖监控/跳板机。

4. **补一次公网来源的蜜罐封禁验证**
   - 用外部 VPS 或端口映射产生非私网源 IP；
   - 验证 `fail2ban-client status`、nft 集合、`bantime=2592000`、解封流程；
   - 如有 CDN / 反代，先确认 `real_ip` 配置，避免封错。

### P1：让告警可运营

5. **告警失败可观测**
   - 至少把 `scanwatch.alert error` 同时写 journald / stderr，让 `journalctl -u secopsd` 能看到；
   - 再考虑简单重试或队列；
   - 在 `secops scanwatch status` 输出最近一次告警结果与时间，减少翻审计。

6. **规模与长期运行验证**
   - `.gz` 大文件、多站点、多轮转策略下连续跑 7 天；
   - 5 万 IP 状态文件的写盘耗时与内存占用；
   - 确认 `read_gzip` 在生产是否值得开。

7. **管理台/CLI 增加冷却可见性**
   - 现在只能 `jq` 看 `cooldowns`；建议在「可疑扫描」页显示当前冷却中的 IP+类型+到期时间；
   - 加一个“测试告警通道”按钮（已有 `/api/v1/settings/alert/test` 可复用）。

### P2：补能力与工程卫生

8. **端口扫描可见性**
   - 如果确实需要识别纯端口扫描，另起数据源（nft log / conntrack / netflow / eBPF），不要硬塞进 scanwatch 的 access log 解析器；
   - 先明确误报与性能预算，再决定是否做。

9. **Windows 测试语义**
   - 保持 Linux 语义断言不变；
   - 如需在 Windows 开发，给权限相关测试加 `//go:build linux` 或跳过说明，避免“全量测试永远红”；
   - 用 WSL / Linux 容器跑 `make check` 作为准入门槛。

10. **文档与配置同步**
    - 若决定默认启用指纹规则，同步更新 `install.sh`、`deploy/fail2ban/README.md`、`README.md` 6.44/相关章节；
    - 若决定收敛日志源，更新 dev-122 的 `runtime-settings.json` 并在 README 验证表里补一条。

---

## 附录：关键代码位置

| 文件 | 内容 |
|---|---|
| [`internal/scanwatch/scanwatch.go`](../internal/scanwatch/scanwatch.go) | 日志行解析、滑窗、`scan`/`rhythm` 判定、冷却 `allow()` |
| [`internal/scanwatch/daemon.go`](../internal/scanwatch/daemon.go) | secopsd 常驻循环、轮询、事件落库、审计、告警 |
| [`internal/scanwatch/state.go`](../internal/scanwatch/state.go) | 滑窗快照与恢复、冷却持久化 |
| [`internal/scanwatch/store.go`](../internal/scanwatch/store.go) | 状态文件路径、事件环形缓冲、忽略名单 |
| [`internal/scanwatch/tailer.go`](../internal/scanwatch/tailer.go) | offset 增量读取、truncate/rename 处理、`.gz` 消费 |
| [`cmd/secops/scanwatch.go`](../cmd/secops/scanwatch.go) | `scanwatch status/list` 与手工回放 |
| [`cmd/secops/nginxlog.go`](../cmd/secops/nginxlog.go) | `nginx-log` CLI 与安装日志 |
| [`internal/nginxlog/nginxlog.go`](../internal/nginxlog/nginxlog.go) | 接入流程、探测、校验、reload、回滚 |
| [`internal/nginxlog/conf.go`](../internal/nginxlog/conf.go) | nginx 配置解析、log_format/access_log/蜜罐 location 计划 |
| [`internal/nginxlog/logrotate.go`](../internal/nginxlog/logrotate.go) | 蜜罐日志预建、`/etc/logrotate.d/secops-nginx` |
| [`cmd/secops/f2bjail.go`](../cmd/secops/f2bjail.go) | `f2b jail --enable/--disable`、日志存在性校验、幂等 |
| [`internal/f2b/f2b.go`](../internal/f2b/f2b.go) | 模板库、jail 渲染、`Apply` 备份/校验/回滚 |
| [`internal/config/settings_runtime.go`](../internal/config/settings_runtime.go) | `runtime-settings.json` 结构与覆盖优先级 |
| [`internal/audit/audit.go`](../internal/audit/audit.go) | JSONL 哈希链审计 |
| [`deploy/install.sh`](../deploy/install.sh) | 第 7.1 步 nginx 日志接入、第 7.2 步蜜罐 jail |
| [`deploy/nginx/secops-anti-scan.conf`](../deploy/nginx/secops-anti-scan.conf) | 手工参考片段（限流 + 蜜罐 + 主日志） |
| [`deploy/fail2ban/filter.d/nginx-secops-trap.conf`](../deploy/fail2ban/filter.d/nginx-secops-trap.conf) | 蜜罐 filter |
| [`deploy/fail2ban/filter.d/nginx-secops-scan.conf`](../deploy/fail2ban/filter.d/nginx-secops-scan.conf) | 指纹 filter |
| [`deploy/fail2ban/README.md`](../deploy/fail2ban/README.md) | fail2ban 模板与启用说明 |
| [`README.md`](../README.md) | 6.26/6.27（scanwatch）、6.43/6.44（fail2ban 与蜜罐） |
