# secops — Linux 服务器开源安全软件（v1.0.0）

面向单机 / 小规模 Linux 服务器的一体化安全套件：**病毒扫描与隔离** + **IP 情报封禁 / 白名单** +
**fail2ban 与规则工厂** + **GeoIP 国家省级封禁** + **Web 管理面**。

本仓库是 **开源 v1.0.0**：可编译、可单测、可部署，核心能力（扫描隔离、情报封禁、fail2ban 与
规则工厂、GeoIP、端口监测、防火墙治理、Web 管理面）均可在受控环境使用。请先读下面的
「已实现 / 未实现」清单再决定生产部署——我们刻意不把未完成的能力说成已完成。

配套方案文档：`Linux服务器开源安全软件-可行性调研与方案完善.md`（§5 各模块详设、§13 两周 Spike 清单、
风险编号 R1–R12）。本 README 里的 FR 编号与该文档一致。

---

## 1. 一分钟理解它做什么

```
              ┌──────────────── 唯一写防火墙的进程 ────────────────┐
  ClamAV ───▶ │ secopsd (root, 无网络端口)                          │
  ipset/nft ◀─│  · 独立表 inet secops，只做加法，不接管默认策略        │
  fail2ban ◀─ │  · 每次变更：快照 → nft -f 原子应用 → 60s 待确认 → 自动回滚│
  情报源    ─▶│  · JSONL 哈希链审计（改一条就断链）                   │
              └───────────────┬────────────────────────────────────┘
                              │ unix socket + SO_PEERCRED（只认 uid）
                     ┌────────┴────────┐
                secops CLI        secops web（非 root，只听 127.0.0.1，用户名密码登录；Bearer 可选）
```

三条纪律（写在代码里，不只是文档）：

1. **永不把自己关在门外**：`deny_covers_allow`（黑名单盖住白名单）直接拒绝应用；任何 apply 都有
   60 秒确认窗口，超时自动回滚，且守护进程重启后会补做"倒计时丢失"检查（写到 `pending.json`）。
2. **永不误删系统**：`av.action=delete` 在 `/bin /sbin /lib /lib64 /usr/bin /usr/sbin /usr/lib /usr/lib64
   /usr/local/bin /usr/local/sbin /boot /etc /root /proc /sys /dev` 下一律降级为**隔离**（可还原权限、
   属主、mtime）；隔离区 payload 权限 0000。
3. **情报不越许可**：abuse.ch 数据只在本机运行时使用，不落公开库、不做再分发；GeoIP 用 DB-IP City Lite
   （CC BY 4.0），展示处署名 `IP Geolocation by DB-IP`。

---

## 2. 快速开始（3 条命令看效果）

```bash
make check          # gofmt + go vet + go test -race（纯 Go 依赖，无 cgo）
make build          # 产出 bin/secops
./bin/secops env    # 探测：nft/ipset/clamdscan/fail2ban 是否存在、有无待确认变更
```

只读预演（**不改内核**，推荐先跑这个）：

```bash
./bin/secops fw plan --policy etc/policy/fw.json
./bin/secops net conflict --allow-file allow.txt --deny-file deny.txt --json
./bin/secops geo sample --out /tmp/sample.csv
./bin/secops geo build --csv /tmp/sample.csv --country CN --key cn
```

服务器上装成服务，一条命令（含建账号、装二进制与 Web、装 unit、补 `api.allow_uids`、
生成令牌、启动、**有 nginx 时自动接入 `access.secops.log` + 蜜罐日志与 location**、
**默认开启蜜罐 jail（命中 1 次封 30 天）**、铺 logrotate、自检）：

```bash
sudo bash deploy/install.sh            # 本地有这个包时
sudo bash deploy/install.sh --url <二进制URL>   # 二进制不在本地时
sudo bash deploy/uninstall.sh          # 卸载（默认保留 /etc/secops 与 /var/lib/secops）
sudo bash deploy/uninstall.sh --purge  # 连配置和数据一起删
```

装完策略在 `/var/lib/secops/policy/fw.json`（守护进程读这一份），令牌 `/etc/secops/web.token`
（0640 root:secops，因为 secops-web 以非 root 用户跑）。

真正应用（生产上务必保留带外通道：云控制台 / 串口 / IPMI）：

```bash
secops fw apply                       # 落快照 → 原子应用 → 打印令牌与回滚命令
secops fw confirm <token>             # 人或脚本在 60s 内确认
# 没人确认时，用 systemd-run 保证到点回滚（不依赖守护进程存活）
systemd-run --on-active=60s --unit=secops-guard --collect secops guard-watch --token <token>
```

Web 管理面：

```bash
# install.sh 已 enable+start 两个服务；升级只需重跑同一条命令
systemctl status secopsd secops-web
# 管理面只监听回环：本机浏览器直接打开，远程用 SSH 隧道
ssh -L 8443:127.0.0.1:8443 <你>@<服务器>   # 然后打开 http://127.0.0.1:8443
# 首次部署会跳到 /setup 设置第一个账号（密码只存 PBKDF2 哈希）
# 之后用 /login 登录；会话 Cookie 为 HttpOnly + SameSite=Strict，写操作另带 CSRF 令牌
```

Bearer 令牌仍然保留，但**默认关闭**，只给脚本调用用：

```bash
sudo secops token-init                       # 生成/轮换 /etc/secops/web.token（0640 root:secops）
# config.json 设 "web": {"bearer_enabled": true} 后重启 secops-web
curl -H "Authorization: Bearer $(sudo cat /etc/secops/web.token)" http://127.0.0.1:8443/api/v1/status
```

---

## 3. 已实现 / 未实现（诚实清单）

### 3.1 已实现（有代码 + 有单测或演练脚本）

| 能力 | 位置 | 状态 |
|------|------|------|
| CIDR 解析（含 `IP:port`、`[v6]:port`）、聚合去重、双向冲突检测（前缀树） | `internal/netutil` | 单测覆盖 |
| 区间转最少 CIDR（GeoIP 核心算法，v4/v6） | `internal/netutil.RangeToPrefixes` | 单测验证覆盖等价性 |
| nft 规则渲染（独立表 `inet secops`、allow 链 -200 先于 deny 链 -100、`allow_only` 兜底丢弃） | `internal/fw` | 单测覆盖 |
| 防火墙缺则安装（`fw install`）：发行版识别与 `av install` 共用 `internal/distro`，按家族生成 nftables 安装计划；已有 nft 幂等短路；**不启用** nftables.service（默认配置常含 `flush ruleset`） | `internal/fw/install.go` `cmd/secops/main.go` | 单测覆盖六家族、幂等与 root 路径；2026-12-09 dev-122 真机验证 dry-run/幂等/只读验证（见 6.10） |
| 变更事务：快照 → `nft -f` 原子应用 → `pending.json` → 60s 确认 / 自动回滚 / 重启补检 | `internal/fw` `internal/rollback` `internal/policy` | 单测覆盖过期回滚与幂等 |
| JSONL 哈希链审计 + 篡改检测 + 尾部 1MiB 增量恢复 | `internal/audit` | 单测覆盖篡改断链 |
| 运行期状态持久化：SQLite（WAL + 事务原子替换）、进程锁；旧版 `state.json` 首次读取自动导入并保留 `state.json.migrated` 备份 | `internal/store` `internal/config` | 单测覆盖往返、整体替换、并发读写、旧 JSON 迁移与损坏保护；纯 Go 驱动 `modernc.org/sqlite`，`CGO_ENABLED=0` 交叉编译通过（见 6.11） |
| 隔离区：完整元数据、payload 0000、精确还原（chown/权限/mtime）、系统路径强制降级 | `internal/av` | 单测覆盖往返与覆盖保护 |
| 扫描引擎体检与降级：三态（未安装 / 已装但 clamd 未运行 / 可用）、读 `clamd.conf` LocalSocket 与各家族默认 socket、扫描前自动尝试启动 clamd 并等 socket、起不来降级 `clamscan` 并在结果里写明原因；错误去重截断（clamd 连不上只留一句）；**已装但 clamd 停时主操作改为「启动 clamd」**（`POST /api/v1/av/clamd/start`：起服务 + 等 socket + 复查，被 systemd 条件跳过的单元用 clamd 二进制兜底，见 6.18.8） | `internal/av/health.go` `internal/av/scan.go` `internal/api/av.go` `web/index.html` | 单测覆盖三态分类、报错摘要/去重、降级触发与参数替换；2026-12-11 dev-122 真机验证三态 + 降级命中 EICAR + `clamdscan` 命中 + 界面点「启动 clamd」变为 ready（见 6.18 / 6.18.8） |
| ClamAV 安装（`av install`）：识别 debian/rhel/fedora/suse/arch/alpine，包管理器安装（apt 统一走 `internal/pkgmgr`，带 `-o APT::Sandbox::User=root`，见 6.18.8）+ freshclam/clamd 服务 + 等待病毒库就绪；安装前后探测版本、`--upgrade` 先卸载低版本、freshclam 403/429 EOL 诊断；`--from-source` 在 glibc 太旧时装不上官方 1.4.x 时从源码构建到 `/opt/clamav`（镜像下载 + SHA256/gzip 校验、rustup/rsproxy、EICAR 验证）；**管理台一键安装**（异步任务 + 阶段进度 + 按 glibc/源版本自动选包管理器或源码构建） | `internal/av/install.go` `internal/av/source.go` `internal/api/av.go` `cmd/secops/main.go` | 单测覆盖发行版识别、安装计划、版本比较、升级受阻报错、EOL 诊断、源码安装步骤与四类安装路径推荐；2026-12-09 在 Ubuntu 24.04 真机实装通过，2026-12-11 在 Ubuntu 20.04（glibc 2.31）源码实装 1.4.7 通过（见 6.9）；Web 端 dry-run/幂等/错误分类有单测；2026-12-11 用与 secopsd 相同能力集验证 apt 路径（修复前 `exit 100 / Failed to setgroups`，修复后 `update` 成功），见 6.18.8 |
| 第二引擎与实时监控：YARA webshell 规则（内置 8 条 + 自定义规则目录，编译失败报文件行号，与 ClamAV 命中合并并标注引擎）、LMD 签名更新（`maldet --update-sigs` → 链接进 ClamAV 病毒库 → 重载 clamd，失败按网络/校验/链接/重载分类）、inotify 实时监控（inotifywait、事件合并与队列上限、缺依赖明确提示） | `internal/av/yara.go` `internal/av/lmd.go` `internal/av/realtime.go` `internal/av/engines.go` `internal/api/av.go` `web/index.html` | 单测覆盖 YARA 输出解析/编译错误行号/同目录归并、LMD 统计与链接（含"已在库目录不重复建链"）、节流与丢弃、排除正则、失败分类；2026-12-11 dev-122 真机验证双引擎命中、LMD 签名加载（+51,466 条）、inotify 命中隔离（见 6.19） |
| 定时全盘 + 10 分钟增量 + 命中即时告警：`HH:MM` / `SUN 03:00` 解析、mtime 游标、失败退避、webhook/SMTP 告警 | `internal/av/schedule.go` `internal/av/alert.go` `internal/scansched` | 单测覆盖触发/退避/游标/webhook；`RunDue` 增量实跑与 webhook 告警通过（见 6.9） |
| 情报管线：清洗（保留网段/本机/过宽前缀/去重）→ 聚合 → 条数塌缩异常拒绝 → ETag/429/64MiB 限制 | `internal/intel` | CLI 演练通过 |
| GeoIP CSV → 集合（国家/省州筛选、MaxEntries 上限、空匹配报错）；管理台 Geo 卡片可编辑模式/粒度/国家，保存即按当前库生成并回显前缀数与策略引用条数 | `internal/geo` `internal/api/geo_build.go` `web/index.html` | 单测覆盖；2026-12-11 dev-122 用真库（75 MB）生成 CN 19,783 个前缀，界面点验通过（见 6.8.4） |
| fail2ban：参数校验、jail 模板渲染（**11 个模板**，含 3 条自建漏扫/蜜罐/坏爬虫规则）、`fail2ban-regex` 干跑闸门（**有数据却命中 0 条禁止上线**；日志存在但为空 → 允许启用但审计记 `verified=false` 并回显警告）、**蜜罐 jail 默认开启**（`secops f2b jail <名> --enable/--disable`）、**管理台一键安装**（按发行版家族装包 + 启动服务 + 装后自检） | `internal/f2b` | 单测覆盖 11 模板渲染 + 3 条自建正则对样本日志的真实匹配（含 ignoreregex）、六家族安装计划、五类失败诊断；2026-12-11 dev-122 真机一键安装 Fail2Ban 1.0.2 通过（见 6.17）；蜜罐默认开启的端到端验证见 6.44 |
| AI 规则工厂：**四种协议**（OpenAI Chat Completions / OpenAI Responses / Anthropic Messages / Gemini Generate Content，各自真实路径/鉴权/请求体/响应解析）、Web 管理台配置协议/Base URL/Key/模型 + 「测试连接」（状态码/耗时/请求路径/返回模型，401/403/404/429/超时/连接失败分类）、严格 JSON 草案、危险正则/越界字段拒绝、脱敏采样、`fail2ban-regex` 干跑、log-only 影子期、人工 `approve`/`promote`、哈希链审计；**绝不自动 apply** | `internal/llm` `internal/rulefactory` `internal/api/ai.go` `web/index.html` `cmd/secops/ai.go` | 单测用 httptest 桩覆盖四种协议的请求构造与响应解析、成功/格式错误/超时/429/危险规则/命中 0 条，以及 Web 配置/测试连接各错误分支；**真实厂商调用已实测**（2026-12-11 `spark-x2.6` 正常，6196 ms，见 6.16.4）；**2026-12-14 dev-122 用 `spark-x2.6` 真机跑通"生成 → 影子期 → 发布 → 清理"全链路**（见 6.28 / 6.29 / 6.30） |
| 漏扫 / 恶意爬虫识别：路径指纹、蜜罐禁区（maxretry=1、默认开启、命中即封 30 天）、UA 指纹三级；**nginx 侧 `log_format` + `access.secops.log` + 蜜罐 location 与日志文件由 `secops nginx-log`（install.sh 自动调用）幂等接入**，并铺 `/etc/logrotate.d/secops-nginx` | `internal/f2b` `internal/nginxlog` `deploy/nginx/` `deploy/fail2ban/` | 正则单测 + 配置计划/幂等/复用单测；2026-12-16 dev-122 端到端：装完日志已在、访问 `/secops-trap/` 命中、封 30 天、解封恢复（见 6.44） |
| 端口级白名单（FR-14）：per-port 集合 `ap_<port>_<proto><family>` + 守卫链 `priority -300`（先于全局 allow，链内保留 established 放行）；端口封禁 `deny_ports` | `internal/fw` `internal/policy` | 单测覆盖渲染、双栈、端口冲突 |
| 容器端口治理（FR-25）：`fwd_in`/`fwd_out` 挂 `forward priority -10`，按网桥名匹配；入向做 deny + allow_only，出向只做 deny；`docker.Detect` 列出 0.0.0.0 发布端口并在 `fw plan`/`env` 标出"secops 管不到" | `internal/docker` `internal/fw` `internal/policy` | 端口映射解析单测；无 docker 环境降级为可解释提示 |
| 重启自愈与巡检：apply/rollback 落盘 `active.nft`（内核真实规则 dump）；`secopsd` 启动 `Boot` 恢复被清掉的表、回滚超期变更；`guard.reconcile_seconds`（默认 30s）巡检，网桥漂移只告警 | `internal/reconcile` `internal/fw/active.go` | 单测覆盖可恢复判定、漂移、超期 pending；真机验证见 spike 12 |
| 管理入口识别：`secops peers` 从 `/proc/net/tcp{,6}` 解析 SSH 来源 IP + DMI 判厂商 + 控制台提示，绝不自动改策略 | `internal/hostinfo` | 单测覆盖十六进制小端解析、厂商映射、CGNAT 警告 |
| 本地恶意 IP 查看与导出（不做举报站）：按来源/族/关键字筛 + 分页；CSV（带 `source_license`/`feed_updated_at`）/ TXT 全量导出，单次上限 30 万条 | `internal/api/intel.go` `internal/api/server.go` `web/index.html` | 单测覆盖筛选、分页、CSV/TXT 与非法 format；数据源为 `state.Feeds[].Entries`（聚合后的 CIDR） |
| Web 登录认证：用户名密码（PBKDF2-HMAC-SHA256 只存哈希）、首次 `/setup` 初始化、内存会话 + HttpOnly/SameSite=Strict Cookie、非安全方法强制 CSRF、5 次/15 分钟失败限流、登出；Bearer 保留但默认关闭 | `internal/auth` `cmd/secops/web.go` `web/index.html` | 单测 9 组（认证 8 + 审计写入 1）；2026-12-09 dev-122 端到端验证（见 6.12） |
| 运行报告（日报/周报/月报）：窗口计算、只读采集、Markdown 渲染、归档、SMTP（强制 STARTTLS）/webhook 投递、幂等与失败退避、Web 分别设置接收人；**接收人默认继承告警渠道收件人并预填到输入框**，SMTP 可用时默认勾「邮件」，「实际发送给」始终显示真实地址；手工「立即发送」强制重发、按钮有进行中态并按通道回显成功/失败 | `internal/report` `internal/api/reports.go` `cmd/secops/main.go` `web/index.html` | 单测 9 组（窗口/触发点/接收人/渲染脱敏/幂等/告警）+ 继承/迁移 9 组；dev-122 状态接口与浏览器实测预填、默认通道与继承、立即发送与邮件投递，见 6.7.8 / 6.21.4 / 6.21.5 / 6.21.8 |
| 告警渠道连通测试：管理台「测试邮件 / 测试 Webhook」用表单当前值（含未保存）真发一封测试信 / 真打一次 webhook，回显耗时、SMTP 问候语/STARTTLS/认证/最终响应、HTTP 状态与响应片段；失败分 config/dns/connect_refused/timeout/tls/auth/recipient_rejected/sender_rejected/plaintext_refused/http/network/smtp；同通道 10 秒冷却，审计 `notify.test` 不记密码、webhook 只记 `scheme://host/…`；webhook 支持通用/企业微信/钉钉（关键词/加签）/飞书/Slack 五种格式，通用格式也识别 errcode 等平台错误，并按 URL 域名预选格式 | `internal/report/probe.go` `internal/report/webhook.go` `internal/api/alertprobe.go` `web/index.html` | 单测用假 SMTP / httptest 覆盖成功、认证失败、收件人被拒、连接被拒、明文拒绝、webhook 各格式字段与平台 errcode；2026-12-12 dev-122 真实 SMTP 投递、本地桩逐一验证 5 种格式、真实企业微信地址复测 40058 与 wecom 成功，见 6.21 / 6.21.6 / 6.21.7 |
| API（unix socket + `SO_PEERCRED` uid 白名单，fail-closed）+ Web 静态页 + 登录会话/Bearer 反代 | `internal/api` `cmd/secops/web.go` `web/index.html` | 认证登录已做端到端验证（6.12）；`secopsd` 常驻启动仍未验证（见 3.2 第 4 条） |
| systemd 两个 unit（含硬化指令）、nft 参考规则集、fail2ban 上线纪律 | `deploy/` | 文本产物 |

### 3.2 未实现（明确缺口，按优先级）

1. **端口白名单的作用域边界**（FR-14 已补齐，见 6.3）：端口白名单只作用于**宿主 input**，
   容器内部的"端口→来源"限制由 `docker` 段 + `deny_ports` 覆盖，不支持"容器 A 的 8080 只给容器 B"这种东西向策略。
2. **AI 规则工厂的验证边界**：生成、严格校验、干跑、影子期、人工确认、Web 配置与「测试连接」
   已实现（见 6.16）；**真实厂商调用已于 2026-12-11 用 `spark-x2.6` 实测通过（正常，6196 ms）**；
   **2026-12-14 已在 dev-122 真机跑通 `approve`（dummy 影子期）→ `promote`（nftables-multiport 真封禁）
   → 清理**（见 6.30）。日志聚类采样已实现（见 6.28），Web 生成入口已实现（见 6.29）。
   仍未验证：长期影子期命中率/误封率、非 nginx 日志源的真实规则质量、promote 后外部源 IP 的
   实际丢包效果（只有 nft 集合与规则证据）。
3. **举报站**：**确认放弃**，不实现举报/审核/申诉/备案等任何 UGC 能力；独立 PRD（`../恶意IP举报站-PRD.md`）
   仅作为决策记录保留。产品内只保留"本机已收集条目"的只读查看与导出（见 6.8.8）。
4. **端到端启动验证缺口**：`secopsd`/`secops web` 的 **systemd 常驻启动**、SMTP 成功发信仍未做真机验证
   （登录认证本身已在 dev-122 用临时 root 端到端验证，见 6.12）；
   `fw install` 的真实装包路径也没跑过（dev-122 已预装 nft，移除它会破坏现网 ufw 依赖）；
   `fw apply` 的 60 秒确认窗口与超时自动回滚已在 dev-122 真机验证（见 6.10）。
   病毒扫描这一轮已在 Ubuntu 24.04 真机完成安装、EICAR 命中/隔离、webhook 告警
   （命中链路用真实 `clamscan` + 本机最小签名库，原因见 6.9.4），但**定时全盘/增量的长周期常驻行为**
   只做了单测与单次 `RunDue` 验证，没有连续跑满一周；RHEL/SUSE/Arch/Alpine 的安装计划只有单测，
   没在对应发行版实装。这部分由 `../spike/` 脚本在具备条件的主机上首跑确认。

---

## 4. 目录结构

```
secops/
├── go.mod                 # module secops, go 1.21, 纯 Go 依赖（SQLite 驱动，无 cgo）
├── Makefile               # check/build/arm64/dist/install/uninstall
├── cmd/secops/            # CLI 入口（main.go 命令分发；web.go 管理面）
├── internal/
│   ├── netutil/           # CIDR 解析/聚合/前缀树/区间转前缀/冲突
│   ├── config/            # JSON 配置 + 硬校验 + Rebase（演练目录）
│   ├── audit/             # 哈希链审计
│   ├── store/             # state.db（SQLite/WAL）读写 + 旧 JSON 迁移 + 进程锁
│   ├── fw/                # nft 后端探测、渲染、应用、快照
│   ├── rollback/          # 待确认状态 + 超时回滚
│   ├── policy/            # 策略编译 + 变更事务（CLI 与 API 共用）
│   ├── av/                # 引擎探测、扫描、处置决策、隔离区
│   ├── intel/             # 情报拉取/清洗/异常拒绝
│   ├── geo/               # GeoIP CSV → 集合（含合成样本）
│   ├── f2b/               # fail2ban 参数校验/模板渲染/干跑
│   ├── llm/               # OpenAI Chat Completions 兼容客户端（可指讯飞星火 MaaS）
│   ├── rulefactory/       # AI 规则草案：严格 JSON/危险正则拒绝/脱敏/干跑/影子期/审计
│   ├── api/               # unix socket API + SO_PEERCRED 鉴权
│   └── auth/              # Web 账号（PBKDF2 哈希）、内存会话、CSRF、登录限流
├── etc/                   # config.json、policy/fw.json 样例
├── deploy/                # systemd units、nft 参考规则集、fail2ban 模板说明
└── web/index.html         # 管理台单页（概览/配置/记录三层页签；无外部依赖、无 CDN）
```

---

## 5. 主要配置项（`etc/config.json`）

| 键 | 作用 | 安全默认 |
|----|------|----------|
| `guard.confirm_seconds` | 变更确认窗口，超时自动回滚 | 60（允许 10–600） |
| `guard.reconcile_seconds` | 巡检间隔：表被清掉/重启丢规则时自动恢复 | 30（0 关闭，最大 600） |
| `guard.rescue_ips` | 应急白名单，清洗情报时永不封自己 | `[]`，建议填运维出口 IP |
| `av.action` | 命中处置：`quarantine`/`delete`/`alert` | `quarantine`（系统路径下 delete 会降级） |
| `av.full_scan_enabled` / `av.full_scan_at` | 定时全盘扫描开关与时间（`03:30` 每天 / `SUN 03:00` 每周） | 开启，`SUN 03:00` |
| `av.full_scan_roots` | 全盘扫描根（留空回退 `av.scan_roots`） | `["/"]`，`/proc` `/sys` 等在 `exclude_dirs` 中排除 |
| `av.incremental_enabled` / `av.incremental_minutes` | 增量扫描开关与间隔（只扫 mtime 游标之后的文件） | 开启，10 分钟 |
| `av.incremental_roots` | 增量扫描目录（建议只写常写目录；留空回退全盘根） | `/home /root /tmp /var/www /opt /srv /usr/local` |
| `av.alert_channels` | 命中后的即时告警通道 `mail`/`webhook`；留空自动选已配置的通道 | 留空（配了 `notify.webhook` 就发 webhook，配了 SMTP+to 就发邮件） |
| `av.scan_yara` | 第二引擎（YARA webshell 规则）：`auto`（有 yara/yr 就用）/`on`（缺引擎要报错）/`off` | `auto` |
| `av.yara_rules_dirs` | 额外的自定义 YARA 规则目录（`*.yar`/`*.yara`）；内置 8 条 webshell 规则始终生效 | `[]`；编译失败会报出文件与行号 |
| `av.realtime_enabled` | 实时监控开关（依赖 `inotify-tools` 的 `inotifywait`）；管理台可改，写运行期覆盖并热启停 | `false`；缺依赖时状态页明确提示，不会静默 |
| `av.realtime_dirs` / `av.realtime_exclude` | 监控目录（留空回退 `incremental_roots`）与额外排除目录；目录也可在管理台增删 | `[]` / `[]`（`exclude_dirs` 与隔离区始终排除） |
| `av.realtime_debounce_ms` / `av.realtime_max_queue` | 同一文件的事件合并窗口与待检队列上限（超限丢弃并计数） | 1500 ms / 512 |
| `intel.min_prefix_bits` | 拒绝比该长度更短的网段（防 `/0` 全网封禁） | 8 |
| `intel.feeds[].license` | 该源的许可备注，写进审计与导出 | 样例里两条默认 **disabled**，需自备 Auth-Key 并接受 ToS |
| `geo.mode` | `deny-only`（封这些国家）/ `allow-only`（只允许这些国家） | `deny-only` |
| `api.allow_uids` | 允许连 unix socket 的 uid | `[0]`（root）；`secops-web` 的 uid 需加入 |
| `web.listen` | 管理面监听地址 | `127.0.0.1:8443`，**校验强制回环**，填 0.0.0.0 会拒绝启动 |
| `web.users_file` | 管理台账号库（只存密码哈希） | `/var/lib/secops/web/users.json`（0600，仅 `secops` 可写） |
| `web.session_ttl_minutes` | 浏览器会话有效期 | 480（5..10080 分钟） |
| `web.bearer_enabled` | 是否启用 Bearer 令牌（脚本调用） | `false`；浏览器默认走用户名密码登录 |
| `web.cookie_secure` | 会话 Cookie 是否带 Secure（HTTPS 反代时开启） | `false` |
| `ai.enabled` | AI 规则工厂总开关；关闭时 `secops ai ...` 直接拒绝 | `false` |
| `ai.protocol` | 上游协议：`openai`（Chat Completions，默认）/`openai-responses`（Responses）/`anthropic`（Messages）/`gemini`（原生 generateContent）；历史值 `spark`/`custom` 继续按 OpenAI 兼容格式发送 | `openai` |
| `ai.base_url` / `ai.models` | 服务根地址（各协议都填到"版本层"：`/v1`、`/v1beta`、星火 `/v2`，不含 `/chat/completions`、`/responses`、`/messages`、`/models/...`；留空按协议取厂商默认）与模型列表 | `https://api.openai.com/v1`；Anthropic `https://api.anthropic.com/v1`；Gemini `https://generativelanguage.googleapis.com/v1beta`；星火 `https://maas-api.cn-huabei-1.xf-yun.com/v2` |
| `ai.endpoint` / `ai.model` | 旧字段：完整地址与默认模型；新配置建议只写 `protocol`/`base_url`/`models` | 留空由 `base_url` 派生；`model` 留空取 `models` 第一项 |
| `ai.key_file` / `ai.key_env` | key 来源：仓库外文件（建议 0600）或环境变量；Web 管理台保存的 key 优先级最高 | `/etc/secops/ai.key` / `SECOPS_AI_KEY`；**配置里没有内联 key 字段** |
| `ai.timeout_seconds` / `ai.max_tokens` | 单次调用超时与输出上限 | 30 秒 / 1024 |

---

## 6. 与方案文档的映射（关键 FR）

| FR | 需求 | 本骨架状态 |
|----|------|-----------|
| FR-01/02 | 自动装 ClamAV、追 LTS 版本 | ⚠️ `av install` 已实现（debian/rhel/fedora/suse/arch/alpine）；Ubuntu 24.04 真机实装 1.5.4 通过；Ubuntu 20.04（glibc 2.31）用 `--from-source` 源码实装 1.4.7 通过；其他发行版仅单测 |
| FR-03/04 | 全盘周扫、目录 10 分钟增量扫 | ✅ 定时全盘（默认周日 03:00）+ 增量 mtime 游标（默认 10 分钟），daemon 内调度；单次触发真机验证，长周期未观察（见 6.9） |
| FR-05/06 | 邮件告警、可配置删除 | ⚠️ 处置已做（含强制降级）；命中即时告警已接 webhook/SMTP；真实 SMTP 成功路径仍未验证 |
| FR-09/10 | 情报拉取封禁、ipallow | ✅ 情报/白名单已做；端口级作用域已补齐（FR-14，见 6.3） |
| FR-13/14 | 国家省市黑白名单、冲突检查、端口级 allow | ✅ 冲突双向检查（含端口白名单被黑名单覆盖）；✅ per-port 集合 + 守卫链 |
| FR-16/17 | fail2ban 基础规则、AI 规则供选择 | ⚠️ 11 个模板 + 干跑闸门 + Web 一键安装已做；AI 生成/严格校验/影子期/人审/Web 配置与测试连接已实现（见 6.16），`spark-x2.6` 真实调用已实测，`approve`/`promote` 真机写盘待验证 |
| FR-20 | 无防火墙则安装 | ✅ `fw install`（debian/rhel/fedora/suse/arch/alpine 计划 + 幂等短路 + 只读验证）；dev-122 验证幂等与 dry-run，无 nft 机器的真实装包未验证 |
| FR-21..24 | Web 管理面 | ⚠️ 登录认证（用户名密码/会话/CSRF/限流）+ 单页只读状态 + 策略预览/应用/确认/回滚 + 审计查看；账号与配置管理留到下一批 |
| FR-25 | Docker 容器端口治理 | ✅ `fwd_in`/`fwd_out`（forward priority -10）+ 探测 0.0.0.0 发布端口并告警 |

---

## 6.3 端口级白名单与容器端口治理（FR-14 / FR-25）

### 场景一：22 端口只给运维 IP、6379 绝不出网

```json
{
  "allow": ["203.0.113.7/32"],
  "allow_ports": [
    {"port": 22, "proto": "tcp", "note": "运维 SSH"},
    {"port": 5432, "cidrs": ["10.8.0.0/24", "fd00:8::/48"], "note": "只给应用网段"}
  ],
  "deny_ports": [{"port": 6379, "note": "redis 绝不外露"}]
}
```

生成三条链，按优先级 -300 → -200 → -100 依次执行：

```nft
chain ingress_port_guard {            # priority -300，最先执行
  type filter hook input priority -300; policy accept;
  iif lo accept
  ct state established,related accept # 必须有，否则 apply 会切断在用 SSH
  ip saddr != @ap_22_tcp4 tcp dport 22 counter drop
  ip saddr != @ap_5432_tcp4 tcp dport 5432 counter drop
  tcp dport 6379 counter drop
}
```

要点：**端口守卫会绕过全局白名单** —— `allow` 里的 IP 访问 6379 一样被丢（这是"关端口"的正确语义，
`fw plan` 会打警告）；`allow_ports` 省略 `cidrs` 时自动回退全局 `allow`；只写单栈地址会警告"另一族不受限制"。

### 场景二：Docker 容器端口

`docker run -p 8080:80` 的流量经 `nat PREROUTING` 的 DNAT 改写后走 **forward**，宿主 `input` 链完全看不到 ——
只做 input 链的防火墙会让人误以为端口已受保护。开启 `docker` 段后由 forward 链接管：

```json
"docker": { "enabled": true, "ifaces": ["docker0"], "egress_deny": true }
```

```nft
chain fwd_in {   # 入向：container 的 tcp/80 由内网 IP 发起，源地址就是真实客户端
  oifname { "docker0" } ip saddr @intel4 counter drop
  oifname { "docker0" } ip saddr != @allow4 counter drop   # 仅 allow_only 时生成
}
chain fwd_out {  # 出向：只封黑名单，绝不做白名单（否则容器断网断 DNS）
  iifname { "docker0" } ip daddr @intel4 counter drop
}
```

必须知道的四条：

1. **`priority -10` 是硬要求**：Docker 把规则插在 `filter`/`forward` 的 priority 0，同优先级顺序不可控。
2. **不要往 `DOCKER-USER` 插规则**：Docker 重启会重排，且脱离 secops 快照回滚。
3. **按容器内端口认端口**：DNAT 之后宿主 `8080` 已不存在，容器侧看到的是 `tcp dport 80`；
   所以 `deny_ports` 只作用于宿主 input，容器端口要靠 `docker` 段 + 镜像自身配置。
4. **边界**：`--network host` 容器走 input 链、无需 docker 段；k8s/CNI 动态网桥（`cni0`/`cali*`）不在自动发现范围，
   需手动写 `ifaces`；容器东西向（A 容器访问 B 容器）不受管。

自查：

```bash
secops env | jq .docker          # 网桥名、容器数、对外发布端口
secops fw plan                   # 未开 docker 但存在 0.0.0.0 发布端口时，会在 docker.unmanaged_public_ports 里列出
```

---

## 6.4 重启、docker 重启与管理入口白名单

### 故障矩阵（reboot / docker restart 之后到底会怎样）

| 事件 | 内核里发生什么 | 本产品行为 | 残留风险 |
|------|----------------|-----------|----------|
| 服务器 reboot | nft 规则**不持久化**，`inet secops` 整个消失 | `secopsd` 启动即 `Boot`：用 `active.nft` 重新 `nft -f`，审计记 `reconcile.restore` | secopsd 起来前的几十秒是空窗，需云安全组兜底 |
| reboot 时确认窗口没走完 | `pending.json` 倒计时停在半路 | `Boot` 判定超期 → 先回滚到上一版 → 再恢复；未超期则不动内核，等确认 | 时钟剧烈跳变时判定偏保守（倾向回滚） |
| `systemctl restart docker` | Docker 重建自己的 `DOCKER*` 链（filter/forward priority 0） | 我们的 `inet secops` 不受影响；`fwd_in`/`fwd_out` 在 priority -10 仍先执行 | 无（除非网桥名变了） |
| 新建/重建 docker 网络 | 网桥名可能 `br-1a2b` → `br-9f8e` | 巡检比对 `active.json` 里的网桥列表，写 `reconcile.drift` 审计 | **只告警不改规则**：需人把新网桥写进 `docker.ifaces` 再 apply |
| 有人 `nft flush ruleset` | 所有表都没了 | 30s 巡检发现表缺失 → 按 `active.nft` 自动恢复 | 最多 30s 空窗（`guard.reconcile_seconds` 可调） |
| reboot 后 docker 自己起不来 | 容器全 Down，`docker0` 可能不在 | 不阻塞：宿主规则照常恢复，forward 链对不存在的网桥是空匹配 | 容器业务不可用（与本产品无关） |

自查与自愈：

```bash
secops fw reconcile                 # 只读：表在不在、有无落盘规则、pending 是否超期、网桥是否漂移
sudo secops fw reconcile --boot     # 自愈：回滚超期变更 + 恢复被清掉的表
journalctl -u secopsd | grep -E "reconcile|boot"   # 启动自愈与巡检留痕
```

三条部署纪律：

1. **不要再写 `nftables.service` 去加载本表**（会与 secopsd 抢写，回滚失效）；本表由 secopsd 独占。
2. **`docker.ifaces` 写死网桥名**，别依赖自动发现（自动发现只用于首装引导）；给 docker 配 `bip`/`default-address-pools` 固定网段。
3. **云安全组保留 22 放行**，作为"本机规则写错"的最后一道外网闸门。

> 诚实的结论：做不到"确保"，只能做到"**可恢复 + 可判定**"。仍可能锁死你的三个点：secopsd 启动前的空窗、规则本身写错（`allow_only` 把运维 IP 判错）、`active.nft` 丢失 —— 分别靠云安全组、`rescue_ips` + 控制台、备份兜。

### 管理入口怎么识别、要不要加白

```bash
secops peers     # 在正在 SSH 的会话里跑：输出真实来源 IP + 云厂商 + 控制台提示
```

原理：读 `/proc/net/tcp{,6}` 中"连到本机 22 且 ESTABLISHED"的远端地址（`/proc` 用 32 位小端十六进制，`10.0.0.5` 写作 `0500000A`），叠加 `SSH_CONNECTION` 与 `/sys/class/dmi/id/*` 判断厂商，不发任何网络请求。

三条结论：

1. **控制台/VNC 不需要也不能加白**：云厂商的 VNC/串口控制台走管理网或带外（IPMI/iDRAC/串口），不经过 guest 防火墙；公网形态（阿里云 Workbench、腾讯云 OrcaTerm、AWS Instance Connect）源 IP 不固定且未公布。把它们当**带外救火通道**，不是白名单对象。
2. **要加白的是"你从哪连过来"**：跳板机/办公出口 IP，放进 `guard.rescue_ips`（清洗情报时永不封自己）+ 策略 `allow`；出口 IP 会变时用 `guard.emergency_ttl_hours` 应急窗口，别写死。
3. **不要照云助手 agent 加白**：阿里云 Assistant / 腾讯云 ti-agent 走 `100.64.0.0/10`（CGNAT）或厂商内部地址，同一 IP 不可复现；`peers` 遇到 `100.64.` 会明确警告。

上线顺序：`secops peers` → 跳板 IP 写入 `rescue_ips` 与 `allow` → `secops fw plan` 确认 `deny_covers_allow` 为空 → `fw apply` → **保持当前 SSH 会话别退**，另开窗口验证能登录 → `fw confirm`。任一步失败，等 60s 自动回滚或 `fw rollback`。

---

## 6.5 容器暴露面建议闭环（新容器自动发现 → Web 待确认 → 确认窗口）

回答"新部署一个对外服务的容器，它能不能被自主发现并提交到 Web 上等人确认"：能，已经把整条链路跑通在真机上。

### 6.5.1 链路

```
docker ps / --network host / CNI 设备
      ↓ 每 suggest.scan_seconds（默认 60s，daemon 内 go suggest.Watch）
suggestions.json（带稳定 ID = sha1(kind|key)[:10]，Merge 保留 accepted/dismissed 与 first_seen）
      ↓ GET /api/v1/suggestions          （Web 面板"容器暴露面建议"）
      ↓ POST /api/v1/suggestions/accept  （= CLI: secops suggest accept --id X）
policy/overlay.json（机器可写的增量层，只追加 deny_ports/allow_ports/extra_ifaces/enable_docker）
      ↓ 编译 → policy.Apply
60s 确认窗口（pending token；到点未确认自动回滚到上一版快照）
```

四条语义边界（刻意这么设计）：

- **只写建议，永不改规则**。扫描线程没有写内核的权限路径；接受动作必须由人点，且仍然走 60s 确认窗口。
- **`manual` 类不允许一键接受**（`--network host` 容器、CNI 设备、`k8s` 网桥）：返回 `ErrManual`，只给文案"端口由 input 链管辖，forward 段无效 / 请手工写规则"。这类东西自动纳管等于自动封死业务。
- **已覆盖就不提示**：同 `proto/port` 已在 `deny_ports` 或 `allow_ports` 里 → 视为已覆盖；`docker.enabled && allow_only` 时不再提示端口（由 forward 链统一治理）。
- **消失即清理**：容器停掉后再扫，open 项自动删除；已 accepted/dismissed 的保留 30 天供追溯。
- **同端口双栈去重**：`0.0.0.0` 与 `[::]` 两条发布记录合并为一条建议（否则会出现两条同 ID 建议）。

### 6.5.2 真机验证记录（Ubuntu 6.8 / nft 1.0.9 / docker 27.5.0，10+ 生产容器）

| 验证项 | 做法 | 结果 |
|--------|------|------|
| 端口发现 | `secops suggest scan` | 17 条 high（6832/udp、5778、16686、54321、3306、8080、50000、2010…），带容器名 |
| 双栈去重 | 修复后重扫 | items=17，uniq_ids=17（修复前同端口两条同 ID） |
| 新容器自主发现 | `docker run -p 18443:80` 后扫描 | 新增 `d71c99fd2e` "容器端口 18443/tcp 对外暴露（sc-demo → 容器 80）" |
| 停容器自动清理 | 删容器后扫描 | 18443 残留 0 条，open 回到 17 |
| `--network host` 识别 | `--network host` 起容器 | `env.docker.host_network=["sc-host"]`；建议 kind=host_network / severity=medium / action=manual（拒绝一键接受） |
| `nft -c` 语法闸门 | `sudo secops fw plan` | `nft_check:"ok"`（真实 nft 1.0.9 解析 15 条网桥、1 条 manual deny、端口白名单） |
| 规则真实生效 + 命中计数 | 隔离 netns（veth 10.9.0.1/10.9.0.2，netns 内监听 18080） | 施加上下文 200 → 施加后 000（丢弃）；`tcp dport 18080 counter packets 4 bytes 240 drop` |
| Web/API 接受闭环 | netns 内起 daemon（unix socket），POST scan/accept | overlay 落 `deny_ports 18443`，内核出现 `tcp dport 18443 ... drop`，返回 pending token（deadline +60s，actor=web） |

真机验证纪律：所有 apply 都发生在 `ip netns` 里（nft 表随 netns 删除一起消失），线上 `inet` 表与 SSH 2509 全程未动。

### 6.5.3 用法

```bash
secops suggest list                       # 当前待确认（JSON）
secops suggest scan                       # 立刻扫一次（daemon 也会周期性扫）
secops suggest accept --id d71c99fd2e --dry-run   # 先看会加什么
secops suggest accept --id d71c99fd2e --cidrs 10.8.0.0/24   # 只放行应用网段（否则全局 deny）
secops suggest accept --id d71c99fd2e     # 写 overlay + apply，进入 60s 确认窗口
secops fw confirm <token>                 # 确认，不确认就到点自动回滚
secops suggest dismiss --id X             # 忽略（保留 30 天）
```

Web 面板："容器暴露面建议" → 扫描 / 接受（二次 confirm，接受后展示 pending token）。

### 6.5.4 已知边界（没做的）

- **k8s/CNI 只识别不纳管**：`cni0`/`flannel.1`/`vxlan.calico`/`cilium*`/`cali*`/`podman0` 会被发现并提示，一律 `manual`。
- **端口与 `deny_ports` 不是自动双向联动**：建议只是"建议"，不会因为容器删了就把 deny 规则删掉（overlay 只追加；撤销要人改 `overlay.json` 再 apply）。
- **`docker.enabled` 仍需人开**：扫到网桥只会提示"未纳入规则集"，不会自动 `enable_docker`（自动开等于自动改变 forward 语义）。
- **只在 Linux + nft 后端**：`iptables` 后端不提供建议闭环（`nft -c` 校验同理）。

## 6.6 docker 网络重建后的治理（清理失效网桥 / 纳入新网桥）

docker 重建网络时，网桥名会从 `br-old` 变成 `br-new`。这时会出现两种"看起来没事、其实治理范围已经错了"的状态：

| 现象 | 内核里是什么 | 后果 |
|------|--------------|------|
| 旧网桥 `br-old` 已经不存在，但策略里还写着 | 规则还在，`iifname "br-old"` 永远不命中 | 不是漏洞，但盘点治理范围时会误判成"已覆盖" |
| 新网桥 `br-new` 已起来，策略里没有 | 该网桥上的容器流量完全不受 secops 治理（链在、规则在、就是不命中） | 真实防护缺口 |

**默认不会自动建规则**：新网桥只会变成一条 `new_iface` 建议（`suggest.scan` 周期产出），必须人点"纳入"。想让它自动跟，把 `suggest.auto_add_ifaces` 设为 `true`：daemon 会自动接受 `new_iface` 类建议，但仍然写 overlay + 走 60 秒确认窗口，不确认照样回滚；端口、host 网络、CNI 永远不会自动处理。

### 6.6.1 CLI

```bash
secops docker list                       # 策略网桥 vs 主机网桥 vs 失效/未纳入
secops docker attach --dry-run           # 看会纳入哪些
secops docker attach                     # 纳入"全部"未纳管网桥（会打开 docker 段）
secops docker attach -ifaces br-a1b2c3d4e5f6   # 只纳入点名的那一个
secops docker prune --dry-run            # 看会清理哪些
secops docker prune                      # 清理"全部"已失效的 docker 网桥
secops docker prune -ifaces br-old       # 只清理点名的那一个
```

### 6.6.2 Web（`/api/v1/docker/*`）

- `GET /api/v1/docker/networks` → `{view:{policy_ifaces, live_ifaces, stale, missing, host_network, cni, enabled}, auto_add_ifaces, scan_seconds}`
- `POST /api/v1/docker/attach`（body 可带 `{"ifaces":[...]}`，不传即全部未纳管的）
- `POST /api/v1/docker/prune`（body 可带 `{"ifaces":[...]}`，不传即全部已失效的）

面板"docker 网络治理"里两个按钮直接对应后两个接口，都带二次确认，执行后回显 pending 令牌。

### 6.6.3 安全边界（为什么这样设计）

1. **只改 overlay，不改 `fw.json`**：`overlay.json` 新增 `drop_ifaces`（减法），语义是"编译时视同不存在"，人写的策略文件一个字节都不动。
2. **清理前必须复核**：`prune` 会对每个网桥重新 `docker.Detect()`，只要它还在（或 docker 不可达），一律拒绝——防止把刚被重建回来的活网桥从编译视图里抹掉，静默丢治理。
3. **只认 docker 自有网桥**：只有 `docker0` 与 `br-*` 参与"失效"判定，人手写的 `eth1`/`bond0` 不会被误删。
4. **批量而不是逐条**：每次 apply 都开一个 60 秒确认窗口，逐条点会互相阻塞（第二次 apply 被"存在未确认变更"拒绝），所以做成一次批量变更、窗口只开一次。

### 6.6.4 真机验证（2026-11-21，47.105.44.184）

```
docker network create sc-net-a        → 新网桥 br-27eb1e16f1f9（宿主 15 个未纳管网桥）
POST /api/v1/docker/attach {"ifaces":["br-27eb1e16f1f9"]}
   → added=1，pending=90f1…，netns 内规则出现 12 行含该网桥，overlay 写入 extra_ifaces + enable_docker=true
docker network rm sc-net-a            → 宿主上网桥已消失
POST /api/v1/docker/prune {"ifaces":["br-27eb1e16f1f9"]}
   → removed=1，netns 内该网桥规则行数 0，overlay 写入 drop_ifaces
secops docker prune -ifaces docker0   → 拒绝："网桥 docker0 仍然存在，拒绝移除（可能刚被重建）"
```

> 验证时的一个真实约束：`/sys/class/net` 跟随进程所在 netns，所以在隔离 netns 里跑 daemon 会"看不见"任何网桥。因此测试里发现环节在宿主 namespace 做（只读），nft 变更放在 netns 里做（表随 netns 消失）。生产环境 daemon 跑在宿主 namespace，没有这个问题。

## 6.7 运行日报 / 周报 / 月报（Web 上分别设置接收人）

### 6.7.1 它解决什么

运维真正需要的不是又一块大盘，而是"每周一早上有一封邮件告诉我：这台机器上周有没有被改过、
规则还在不在、有没有新容器把端口暴露到公网"。所以报告是**纯只读统计**：

- 数据来源：`policy/fw.json` + `overlay.json` + `suggestions.json` + `audit.jsonl` + nft counter + `docker ps`；
- 不改规则、不触发 apply、不进确认窗口；
- 三种粒度各自独立：可以只开日报、只给一个人发；也可以周报发给团队、月报发给 IT。

### 6.7.2 配置放在哪（为什么不写 config.json）

| 文件 | 内容 | 谁改 |
|---|---|---|
| `/etc/secops/config.json` | `report.enabled` / `timezone` / `keep_days` / `allow_plain_smtp`，以及 SMTP 凭据 | 人，手工编辑 |
| `<root>/report-plan.json` | 日报/周报/月报各自的 `enabled`、`at`、`recipients`、`channels`、`subject`、`include_names` | Web 管理台 / `secops report set` |
| `<root>/report-state.json` | 每种报告"上次发到哪一期"，用于防重复 | 程序 |
| `<root>/reports/` | 归档的 Markdown 原件（`daily-2026-11-20.md` 等），按 `keep_days` 清理 | 程序 |

和 `overlay.json` 同一个理由：`config.json` 是人的声明（含密码、排版、注释性字段），
程序回写它迟早出事。所以"发给谁、几点发"这类经常改的东西单独一份文件，改一次记一条审计
（`report.plan.update`）。

### 6.7.3 时间窗与触发（说清楚，避免"日报统计的是哪一天"这种扯皮）

| 类型 | `at` 格式 | 触发点 | 窗口 |
|---|---|---|---|
| 日报 | `08:30` | 每天该时刻 | 前一日 00:00 → 当日 00:00 |
| 周报 | `MON 08:30`（MON..SUN 或 1..7） | 每周该时刻 | 上次同一触发点 → 本次（默认即上周一→本周一） |
| 月报 | `1 08:30`（1..28） | 每月该日该时刻 | 上月同一日 → 本月同一日（`1` 即自然月） |

月报的日期刻意只允许 1..28：29/30/31 在二月排不出来，"这个月没有月报"是最难排查的故障。

窗口 Key 用**起始日**（`2026-11-20` / `2026-11-13` / `2026-10`），不用 ISO 周号：
周报允许任意星期几触发，`11-13~11-20` 硬标成 W47 会让人以为覆盖 11-16~11-22。

### 6.7.4 CLI

```bash
secops report status                      # 计划 + 通道告警 + 最近发送 + 归档列表
secops report gen daily -dry-run -stdout   # 只渲染，不发送（先看内容对不对）
secops report gen daily                    # 归档 + 按计划通道发送
secops report gen daily -force             # 同一期已经发过，强制重发
secops report gen weekly -dry-run -config /etc/secops/config.json

# 设置（也可以全在 Web 上点）
secops report set --kind daily -enable -at "08:30" \
  -to "ops@example.com,oncall@example.com" -channels file,mail
secops report set --kind monthly -at "1 09:00" -to "it@example.com" -channels file,mail
```

`-dry-run` 不归档、不写 state、不投递；判定口径就是"先 dry-run 看一遍，再发"。

### 6.7.5 API 与 Web

| 方法 | 路径 | 作用 |
|---|---|---|
| GET | `/api/v1/reports` | 计划 + 告警 + 最近发送 + 归档列表 |
| POST | `/api/v1/reports/plan` | 改某一类的 `enabled`/`at`/`recipients`/`channels`/`subject`/`include_names` |
| POST | `/api/v1/reports/run` | `{"kind":"daily","dry_run":true}` 预览；`false` 真发 |
| GET | `/api/v1/reports/archive?name=daily-2026-11-20.md` | 读归档原文（限归档目录内的 .md 基名） |

Web 管理台新增"运行报告"面板：三张卡片（日报/周报/月报），各自有
**启用开关、发送时间、接收人（多行邮箱）、通道勾选（落盘/邮件/webhook）**，
外加「预览」「立即发送」。「立即发送」会弹二次确认并列出接收人——因为它真的会发邮件。
**接收人留空 = 继承告警渠道收件人**（`notify.to`），卡片下方回显「实际发送给：…（继承告警渠道接收人）」；
要单独发给别人就在那类报告里显式填写覆盖（见 6.21）。

### 6.7.6 安全与投递边界

1. **默认不外发**：三种报告出厂都是 `enabled=false`、通道只有 `file`。发给谁是安全决策。
2. **明文 SMTP 默认拒绝**：25 端口要显式 `report.allow_plain_smtp=true`；587 必须 STARTTLS 成功，
   服务器不支持 STARTTLS 就**拒绝发送并报错**（不用 `smtp.SendMail` 的静默降级）。
3. **只支持邮箱**：手机号/IM 需要额外凭据与通道，本版不假装支持；接收人做 CRLF 与域名校验，
   单据上限 50 人（防把 SMTP 配额打爆、防误粘全公司邮箱）。
4. **报告脱敏**：不写 allow/deny 的具体 IP（只给条数），不写令牌与 SMTP 密码；
   容器名/网桥名默认打码成"未纳管网桥#1"，需要时才开 `include_names`。
5. **幂等**：同一窗口 Key 只发一次；失败最多重试 3 次（间隔 ≥10 分钟）后停止并留审计，
   不把对方 SMTP 打成黑名单。
6. **部分成功不重试**：`partial`（例如归档成功、邮件失败）视为已发送，避免重复打扰；
   修好通道后 `secops report gen <kind> -force` 重发，审计里能看到 `partial` 与失败原因。

### 6.7.7 报告里写什么

一句话结论（按高/中/低排序的待办）→ 关键指标表（每行标注口径）→ 防火墙（后端、表、规则条数、
命中 TOP5）→ 策略规模（只出计数）→ 容器与网桥（失效/未纳入）→ 待确认建议 → 审计（窗口事件数、
失败数、链校验）→ 需要处理 → 口径与未覆盖。

两处刻意写进正文的"丑话"：

- **nft counter 是累计值**（自最近一次 apply 起算），不是本窗口增量；窗口内变更量看审计事件；
- **周报/月报没有逐日趋势**（没有历史采样库），是"窗口内审计事件 + 当前快照"的汇总。

### 6.7.8 已验证 / 未验证（本机，2026-11-21）

已验证（`--root /tmp/scr`，非 root，本机无 nft/docker）：

```
report status                          → 默认计划（三份均关闭、仅 file）
report set --kind daily -enable ...    → 写入 report-plan.json，告警："mail 通道缺 notify.smtp_host"
report gen daily -dry-run -stdout      → 完整 Markdown，窗口 2026-11-20，无 nft 时如实降级
report gen daily                       → 归档 reports/daily-2026-11-20.md，state 记 partial（mail 缺配置）
report gen daily（第二次）             → skipped："这一期（2026-11-20）已经发过"
daemon 起来后 30s 内                  → 到点自动生成，state.trigger=schedule
POST /api/v1/reports/plan             → 改周报为 FRI 18:00 + 两个接收人，审计留痕
POST /api/v1/reports/plan（坏邮箱）    → 400："接收人不是邮箱地址"
POST /api/v1/reports/plan（31 号）     → 400："monthly 的日期必须是 1..28"
webhook 通道                          → 假 HTTP 服务收到 3167 字节 JSON（kind/window/subject/markdown）
mail 通道（假 SMTP 不宣告 STARTTLS）   → 拒绝："不支持 STARTTLS，已拒绝明文投递"
```

未验证（必须写进验收报告）：

- **真实 SMTP 投递成功路径**：只在"拒绝明文"这条路径上验过，需要用真实 587/465 服务器跑一次；
- **Web 面板点击回归**：只有静态页 + JS 语法检查，没有浏览器点击测试；
- **真机（47.105.44.184）上的报告内容**：本机无 nft/docker，规则条数、命中 TOP、网桥对照三节在真机上还需跑一遍；
- **月报跨月边界**：单测覆盖窗口计算，但没有跨月实际触发。

## 6.8 情报源与地理库：让用户自己注册、回填 key

这条链解决一个现实问题：AbuseIPDB、abuse.ch、MaxMind 都不是"装上就能用"的源，它们要的是**用户自己**去注册、拿到属于自己的 key。让人去 SSH 改 config.json，等于大多数用户永远不会开这些源。所以 Web 上直接给注册入口，粘回 key 就当场拉一次验证。

### 6.8.1 三个源的形态差异（都走同一条管线，但头不一样）

| 源 | 要什么 | 请求头 | 返回 |
|---|---|---|---|
| `spamhaus-drop` | 不需要 | — | 文本，CIDR |
| `abuse-ssl-blacklist` | abuse.ch Auth-Key（auth.abuse.ch 个人资料页生成，一个 key 通用于 URLhaus/MalwareBazaar/SSLBL） | `Auth-Key` | 文本，`IP:端口` |
| `abuseipdb-blacklist` | AbuseIPDB API Key（Account → API） | `Key` + `Accept: text/plain` | 文本，一行一个 IP |

`config.Feed` 为此加了三个可选字段：`auth_header`（key 放哪个头，留空=同时发 `Auth-Key` 与 `Authorization: Bearer`）、`accept`、`register_url`（有值 = 这个源必须自备 key，界面才出现"去注册"）。`Parse` 也顺手兼容了 `IP:端口`（SSLBL 的实际格式），端口不当情报。

### 6.8.2 回填流程（Web 三步）

1. 点「去注册 / 取 key」→ 在对方站点注册、生成 key（我们**不代持账号、不内置任何共享 key**）。
2. 粘进输入框 → 「保存并验证」。
3. secops 立刻向该源拉一次，回来告诉你保留/新增/移除多少条；失败就把对方的状态码翻成人话（401 = key 不对，429 = 配额或限流）。

填了 key 默认启用；也可以只启用不填（`spamhaus-drop` 这种不需要 key 的源）。

### 6.8.3 东西存在哪（为什么不写 config.json）

`/etc/secops/config.json` 是 0640 root:secops 的基线文件，守护进程只有读权限。为了存一个 key 去把它改成可写，是把"配置基线"变成"高频写目标"，不划算。所以：

- `/var/lib/secops/intel-feeds.json`（0600）：每个源的 `auth_key` 与 `enabled`
- `/var/lib/secops/maxmind.json`（0600）：MaxMind 的 `account_id` / `license_key`
- `/var/lib/secops/geo/geolite2-country.csv`（0644）：转换后的地理库

**优先级：这两个覆盖文件 > config.json。**出问题删掉文件就回到基线，不用 diff 主配置。界面与接口只回显 key 尾 4 位，审计日志记的也是 `****abcd`。

### 6.8.4 MaxMind GeoLite2：为什么下载 CSV 而不是 mmdb

读 `.mmdb` 要额外第三方库（maxminddb-golang），和"无 cgo、尽量少依赖"的约束冲突。MaxMind 同时发布 CSV 包，用标准库 `archive/zip` + `encoding/csv` 就能解：读 `Locations-en.csv` 建 `geoname_id → 国家` 映射，读 `Blocks-IPv4/IPv6.csv` 把 `network`（本来就是 CIDR）换算成首/末地址，输出成 secops 自己的 CSV 列序，下游 `geo.Build` 一行不改。

下载同时支持两种鉴权：填了 Account ID 走 basic auth + 永久链接；只填 License Key 走旧的 `geoip_download?...&license_key=` 口子（MaxMind 仍在重定向支持）。下载完若 `geo.countries` 已点名国家，顺手把集合写进 `state.geo`（**规则要再应用一次才生效**），没点名就只装库。

在线下载固定写 `<state>/geo/geolite2-country.csv`；`geo.source=auto` 时会**优先使用这份在线库**，`geo.data_file`（如 DB-IP City Lite）只作本地备用——否则会出现"下载成功但仍显示未装库"。管理台下载最长等 4 分钟，反代写超时已放宽到 6 分钟，成功后会显示库版本、文件大小、网段数与已生成集合数。

**生成口径也能在管理台改**：GeoLite2 卡片里的「模式 / 粒度 / 国家 / 省 / 市」是可直接编辑的控件。保存后立刻按当前库生成集合并回显本次生成了多少前缀、落在哪些集合键、被当前策略的 `geo` 引用了几条（按条目精确比对）；没装库、没勾国家、策略没引用时都会写明下一步，不静默。粒度提供 **国家 / 省份 / 城市** 三档：省、市字段只有 City 库才有，选这两档却没装 City 库时会明确提示缺哪份库（详见 §6.34）。

许可：GeoLite2 需免费账号，使用与再分发受 MaxMind EULA 约束，界面与文档保留 `GeoLite2 data created by MaxMind, available from https://www.maxmind.com`。对方有每日下载次数限制，界面文案明说"点一次就够"。

### 6.8.5 API

```
GET  /api/v1/intel/feeds       源清单（含 has_key / key_hint / 条数 / 上次错误）
POST /api/v1/intel/key         {name, auth_key?, enabled?}  回填并落盘 0600
POST /api/v1/intel/sync        {name}  立即拉一次（受 min_interval_minutes 约束）
GET  /api/v1/geo/status        库文件、凭据状态、已生成集合（含每条集合的前缀数与生成时间）、三份库的安装/版本
GET  /api/v1/geo/settings      同上（开关 / 数据源 / 模式 / 粒度 / 国家 / 省 / 市 / ASN）
POST /api/v1/geo/settings      {enabled?, source?, mode?, granularity?, countries?, provinces?, cities?, asns?}
                               有库且选了国家时顺手启动一次生成，返回 job
POST /api/v1/geo/key           {account_id?, license_key}
POST /api/v1/geo/download      {kind?} 下载 + 解包 + 转 CSV + 按配置生成集合；kind=country|city|asn
POST /api/v1/geo/build         {kind?, csv_path?, countries?, asns?, province?, city?, key?, skip_header?} 本地 CSV 构建（异步任务）
POST /api/v1/fw/policy/entries {list:"allow"|"deny"|"geo"|"allow_entries"|"deny_entries", add_entries?, remove_entries?, add?, remove?, apply?}
                               allow/deny 统一写条目字段（旧 add/remove 的 CIDR 也会折算成条目）；geo 仅保留查看/清理
GET  /api/v1/geo/build/status  构建进度与结果（含 policy_refs：被策略引用的条数）
```

### 6.8.6 安全边界

- 这些接口都在 `/api/v1/*` 下，仍然走 unix socket + 每请求 `SO_PEERCRED` 校验 + 管理令牌，不额外开端口。
- 手动同步受 `min_interval_minutes` 限制，防止有人连点把对方配额烧光；上次失败允许立刻重试（多半是 key 填错又改对了）。
- 外部情报只进 `intel4/intel6` 集合，链序 端口守卫(-300) → 白名单(-200) → 封禁(-100)，**白名单先 accept，外部情报永远盖不掉自己的 allow**。
- 不代持账号、不内置 key、不代理注册；所有凭据由最终用户自己提供。

### 6.8.7 已验证 / 未验证

已验证：header 按源声明发送（单测用 httptest 断言 `Key` 与 `Accept: text/plain`）；明文 IP 解析；内网/保留段清洗；重复同步被 429/409 挡住；CSV 包转换（含 `represented_country` 优先级、`/0` 末地址计算）与 `geo.Build` 对接；覆盖文件 0600 与优先级。

未验证：真实 AbuseIPDB key / abuse.ch Auth-Key 的线上拉取（沙箱里没有可用凭据）；MaxMind 真实账号的整包下载（同上，用合成 zip 覆盖了解包与转换路径）。

### 6.8.8 本地恶意 IP：只看与导出，不做举报站

原方案里的"自建恶意 IP 举报站"整块取消：它要备案、要审核队列、要申诉流程、要防刷单（一次误伤就是几千台机器一起拉黑），成本与主程序不是一个量级。产品里保留的是它真正有用的那一半——**把本机已经收集到的条目看清楚、导出去**。

- 界面：「本地恶意 IP」区块，按来源 / 族（v4/v6）/ 关键字筛，默认显示 200 条，表头显示 `共 N 条（v4 a / v6 b）`，两者恒等。
- 导出：`GET /api/v1/intel/export?format=csv|txt[&source=&family=&q=]`。CSV 带 `source_license` 与 `feed_updated_at` 两列，防止文件离开上下文后被人当成"我们的数据"再分发；TXT 是每行一个 CIDR，可直接喂给别的防火墙。
- 列表：`GET /api/v1/intel/entries`，返回 `total/v4/v6/rows/sources`。
- 口径：导出的是**聚合后的 CIDR**，跟 nft 集合里存的完全一致；不是原始散 IP。单次导出上限 30 万条，超了要求按来源收窄。
- 数据来源：只读状态库（`state.db`）里各情报源的 `entries`（经清洗、聚合后落盘），不读原始响应、不改任何状态；没同步过的源不会出现在列表里。
- 已验证：`TestIntelEntriesFilterAndPaging`（来源/族筛选、分页、total=v4+v6）与 `TestIntelExportCSVAndTXT`（CSV 列含许可与更新时间、TXT 行数、非法 format 400）。未做浏览器点击回归，与 3.2 第 4 条同一限制。

## 6.9 病毒扫描：安装、定时全盘、10 分钟增量与即时告警

### 6.9.1 安装（`av install`）

```bash
secops av install --dry-run              # 只打印将执行的命令与发行版判断
sudo secops av install                   # 装包 + 启用 freshclam/clamd + 等病毒库
sudo secops av install --no-service      # 只装包（容器/无 systemd 环境）
sudo secops av install --distro ubuntu   # 覆盖发行版（debian|rhel|fedora|suse|arch|alpine）
sudo secops av install --upgrade         # 已装低版本：先卸载旧版再安装推荐版本
sudo secops av install --from-source     # 发行版包/官方二进制都不可用：从源码构建 1.4.7
```

- 识别 `/etc/os-release` 的 `ID` / `ID_LIKE`，映射到 debian / rhel / fedora / suse / arch / alpine 六类；
  识别不了直接报错并给出"请手工安装 ClamAV"的提示，不做猜测。
- 安装**前后**都会探测 `clamscan/clamdscan/freshclam --version`。安装后仍低于上游推荐 **1.4.x** 时
  会明确判断并返回非 0 退出码，不会把"发行版只给了 0.103 旧包"当成安装成功。
- `--upgrade`：检测到已装 0.103 等低版本时，先做 glibc 可行性检查，通过后先卸载旧包再按发行版安装；
  检查失败会**在卸载前**退出，避免留下没有扫描器的系统。
- **Ubuntu 20.04 限制**：官方 ClamAV 1.4.x 二进制包要求 glibc ≥ 2.34，而 20.04 只有 2.31，且发行版源
  只有 0.103.x（已 EOL）。因此 `--upgrade` 会如实报错并建议改用 `--from-source` 从源码构建。
- freshclam 返回 403/429 或 "no longer supported" 时，会识别为 EOL 相关失败并转成升级/换镜像提示，
  不再只回显原始日志。
- 只使用发行版包管理器与官方服务，不改 ClamAV 配置、不写第三方源（`--from-source` 例外，见下）。
- 安装后轮询病毒库（包安装默认 180 秒，源码安装默认 1800 秒）；库未就绪会**跳过启动 clamd**，
  避免留下一个每 3 秒重启的失败单元。首次下载数百 MB，网络慢时先让 `clamav-freshclam` 跑完，
  再 `systemctl restart clamav-daemon`（源码版对应 `clamav-src-clamd`）。
- 必须 root；非 root 运行会明确提示 `sudo secops av install`。

#### 从源码安装（`--from-source`）

适用场景：发行版自带 ClamAV 低于 1.4.x，且官方 1.4.x 二进制包因 glibc 太旧装不上
（典型：Ubuntu 20.04 / glibc 2.31，官方包要求 2.34）。

```bash
sudo secops av install --from-source --dry-run   # 只列出磁盘/依赖/下载/编译/配置步骤
sudo secops av install --from-source             # 实际构建并启用源码版 clamd
```

关键行为（都是实测过的坑）：

- **路径与版本**：构建 ClamAV 1.4.7 到 `/opt/clamav`（`bin/`、`sbin/`、`etc/`、`lib/`、`share/`）。
  不卸载发行版 ClamAV；只要 `/opt/clamav/etc/clamd.conf` 存在，`secops` 探测扫描引擎时优先使用
  `/opt/clamav/bin/clamdscan`，并把该配置显式传给 clamdscan（1.4.7 已取消 `--socket`）。
- **耗时/资源**：4 核机器编译约 4 分钟；ClamAV 本体安装约 **132 MiB**，另外首次会用 rustup 在
  `/opt/clamav/{rustup,cargo}` 装 Rust 工具链（约 **620 MiB**，只在首次源码安装时下载）；
  编译峰值内存约 2 GiB；首次病毒库约 **108 MiB**、约 18 分钟；clamd 加载约 362 万条签名后
  RSS 约 **985 MiB**。构建前会检查 `/var/tmp` 所在分区至少 **6 GiB** 可用，不足直接报错，不会先装一半。
- **编译依赖**：自动安装 `cmake/make/g++/pkg-config` 与
  `zlib1g-dev libbz2-dev libxml2-dev libjson-c-dev libpcre2-dev libmspack-dev libssl-dev
  libncurses-dev libcurl4-openssl-dev`（其他家族用对应包名）。安装后二次检查，仍缺就报出具体命令。
- **Rust 坑**：Ubuntu 20.04 apt 的 rustc 1.75 读不了 `Cargo.lock` v4，编译会在 Rust 阶段失败。
  `--from-source` 会检查 `rustc ≥ 1.80`，不满足时用 **rustup + rsproxy.cn 镜像**装 stable 到
  `/opt/clamav/{rustup,cargo}`；源码包自带 vendored crates，可离线编译。
- **下载与校验**：默认按 `ghfast.top` → `gh-proxy.com` → `github.moeyy.xyz` → GitHub 直连的顺序回退；
  下载后做 **SHA256（1.4.7 固定值）+ `gzip -t`** 双重校验，损坏包会被丢弃并换下一个地址。
  可用 `SECOPS_CLAMAV_SOURCE_URL`（逗号分隔）、`SECOPS_CLAMAV_SOURCE_SHA256`、
  `SECOPS_CLAMAV_SOURCE_VERSION`、`SECOPS_CLAMAV_BUILD_DIR` 覆盖。
- **服务与配置**：生成最小 `clamd.conf` / `freshclam.conf`（socket `/run/clamav/clamd-src.ctl`、
  日志 `/var/log/clamav/clamd-src.log`、数据库 `/var/lib/clamav`），写入独立单元
  `clamav-src-clamd.service`；若存在发行版 `clamav-daemon`/`clamav-freshclam` 会先停用，避免抢 socket。
- **安装后验证**：自动写一个临时 EICAR 文件并调用源码版 `clamdscan` 扫描，必须命中
  `Eicar-Test-Signature` 才算成功；扫描失败或未命中都会返回非 0，不会报"安装成功"。
- **卸载**：`sudo systemctl disable --now clamav-src-clamd && sudo rm -rf /opt/clamav
  /etc/systemd/system/clamav-src-clamd.service`；病毒库在 `/var/lib/clamav`，可保留给发行版 ClamAV。

### 6.9.2 定时全盘与增量

| 项 | 默认 | 说明 |
|---|---|---|
| 全盘 | `SUN 03:00` | `av.full_scan_at` 支持 `HH:MM`（每天）或 `DOW HH:MM`（每周，MON..SUN 或 1..7） |
| 增量 | 每 10 分钟 | 只扫 mtime ≥ 上次游标（再回退 2 分钟重叠）的普通文件；候选上限 20 万，超出截断并审计 |
| 游标 | `<root>/av-scan-state.json` | daemon 重启后继续；全盘失败 30 分钟内不重试，增量失败等下一个 10 分钟 |
| 排除 | `av.exclude_dirs` + 隔离区 | `/proc` `/sys` `/dev` `/run` `/snap` `/var/lib/clamav` `/var/lib/docker/overlay2` `/var/lib/secops` |

daemon 启动时会同时起 `reconcile`、`suggest`、`report`、`av` 四个调度 goroutine；扫描是同步执行，
同一时刻不会并发跑两轮。`secops env` 的 `av_scan` 字段能看到上次全盘/增量时间、命中数与上次错误。

**systemd 权限**：`deploy/systemd/secopsd.service` 为隔离/删除把扫描根目录加进了 `ReadWritePaths`
（`/home /root /tmp /var /opt /srv /usr/local /etc /usr /bin /sbin /lib /lib64 /boot`），
并把 `ProtectHome`/`PrivateTmp` 调整为可扫描宿主持久目录；如果你只想检测（`av.action=alert`）不想处置，
把这些写路径收回 `/var/lib/secops` 即可。升级 unit 时请用新文件覆盖并 `systemctl daemon-reload`。

### 6.9.3 即时告警

命中后立即按 `av.alert_channels`（留空则自动选已配置的通道）投递：

- `webhook`：复用报告模块的 POST JSON（`kind=alert`、`subject`、`markdown`），10 秒超时、不跟随跳转；
- `mail`：复用报告模块的强制 STARTTLS 实现；25 端口明文仍受 `report.allow_plain_smtp` 限制；
- 告警失败只写审计 `av.alert result=error`，不影响隔离/删除本身；`av scan --no-alert` 可临时关闭。

审计口径：每条命中一条 `av.detect`，每轮扫描一条 `av.scan`（含 hits/quarantined/deleted/duration），
每次告警一条 `av.alert`。

### 6.9.4 真机验证（Ubuntu 24.04，2026-12-09）

已验证：

```
secops av install --dry-run     → 识别 ubuntu/debian，5 步计划正确
sudo secops av install          → apt 安装 clamav / clamav-daemon / clamdscan 1.5.4 成功；
                                   engine=clamdscan、version="ClamAV 1.5.4"
secops env                     → tools 中出现 clamdscan/clamscan/freshclam
EICAR 命中 → 隔离 → webhook     → [quarantine] /tmp/avtest/eicar.com → <id>（签名 Eicar-Test-Signature）；
                                   hook 收到 kind=alert 的 JSON（subject/主机/文件/处置齐全）；
                                   av list 能查到隔离记录
RunDue(incremental)            → candidate_files=1、命中 1、已隔离 1、webhook 告警成功，
                                   并写入 av-scan-state.json（last_incremental/last_hits）
```

验证方式说明（避免把"验证过"说大）：dev-122 出口带宽约 65 KB/s，官方病毒库在验收时间内只下载了
约 17 MB，未等完整库。因此命中链路用**本机自建的最小 EICAR 签名库 + 真实 `clamscan`** 验证：
在临时 PATH 里放一个 `clamdscan` shim（过滤掉 clamd 专用参数后转调 `clamscan --database=<最小库>`），
secops 本体走的仍是真实的 `Internal/av` 扫描、处置、告警代码路径。安装、服务、扫描器版本是真实 apt/ClamAV。

未验证 / 已知限制（必须写进验收报告）：

- **官方病毒库完整下载后的全盘扫描耗时与资源占用**：网络太慢，没有等完整库跑整盘；
- **Ubuntu 20.04（glibc 2.31）安装 ClamAV 1.4.x**：官方二进制包要求 glibc ≥ 2.34，实测装不上；
  已用 `av install --from-source` 在该环境源码构建 1.4.7 并通过 EICAR 验证（见 6.9.5）；
- **RHEL/Fedora/SUSE/Arch/Alpine 的实装**：只有安装计划单测，没有对应发行版机器；
- **源码安装在其他 glibc 2.17+ 发行版上的兼容性**：只在 Ubuntu 20.04 实测；
- `secopsd` 常驻后的**跨周定时行为**：触发/退避/游标逻辑有单测，`RunDue` 的增量路径已实跑，
  但没有让 daemon 连续运行一周观察；全盘定时同理；
- 真实 SMTP 告警成功路径（与 6.7.8 同一条未验证项）。

### 6.9.5 源码安装真机验证（Ubuntu 20.04，2026-12-11）

测试机：Ubuntu 20.04.6 LTS / glibc 2.31 / 4 核 / 5.8 GiB 内存；官方 1.4.7 二进制包因 glibc < 2.34 装不上。

```bash
sudo secops av install --from-source --dry-run
  → 13 步计划：磁盘 / 依赖 / rustup / 镜像下载 / 解压 / cmake / 编译 / 安装 /
    配置 / freshclam / 启动 clamd / EICAR / 清理
sudo secops av install --from-source
  → 磁盘检查通过（/var/tmp 可用 11 GiB）；编译依赖已齐
  → rustup 用 rsproxy.cn 装 stable（rustc 1.100.1）到 /opt/clamav/{rustup,cargo}
  → 源码包 43.9 MiB，SHA256 3f93bf28...c027 + gzip 校验通过
  → cmake Release 编译约 4 分钟，安装到 /opt/clamav（ClamAV 本体 132 MiB）
  → freshclam：main.cvd 84.9 MiB + daily.cvd 22.4 MiB
  → clamav-src-clamd.service active，clamd RSS 986 MB
  → EICAR 命中 Eicar-Test-Signature
  → from_source=true、engine=clamdscan(/opt/clamav/bin/clamdscan)、
    version="ClamAV 1.4.7/28207"、database_ready=true，exit=0

sudo secops av scan --path /tmp/eicardir --action quarantine -config /tmp/secops-config.json
  → hits=1、quarantined=1、engine=clamdscan；av list 能查到隔离记录
```

踩坑记录（实现里已处理）：

- rustup 必须带 `RUSTUP_HOME=/opt/clamav/rustup` 才能让 rustc 代理找到默认工具链，
  否则 `rustc --version` 会报 "could not choose a version of rustc"；
- freshclam 1.4 配置里必须写 `DatabaseMirror`，否则 exit 9：
  "No DatabaseMirror or PrivateMirror servers set"；
- 1.4.7 的 clamdscan 用 `--config-file` 指定含 `LocalSocket` 的配置（`--socket` 已取消）；
- clamd 常驻后 RSS 约 986 MB，2 GiB 以下内存的小机器做源码安装要谨慎。

## 6.10 防火墙安装与变更窗口真机验证（dev-122，2026-12-09）

### 6.10.1 `fw install`

```bash
secops fw install --dry-run              # 识别发行版，只打印将执行的命令
sudo secops fw install                   # 安装 nftables（已有则幂等跳过）
sudo secops fw install --distro alpine   # 覆盖发行版（debian|rhel|fedora|suse|arch|alpine）
```

- 发行版识别与 `av install` 共用 `internal/distro`，支持 debian/rhel/fedora/suse/arch/alpine；
  识别不了直接报错，不做猜测。
- **已有 nft 时幂等短路**：不升级、不重装、不碰包管理器（非 root 也能得到明确结果）。
- 只装 nftables，**不启用 nftables.service**：发行版默认的 `/etc/nftables.conf` 常带 `flush ruleset`，
  enable 时会清空现有表（包括别的防火墙工具的表）。规则持久化由 secopsd 的 `active.nft` + reconcile 负责。
- 安装后只做只读验证（`nft --version` + `nft list tables`），不加载任何规则。
- 必须 root（仅在真的需要装包时）；非 root 会提示 `sudo secops fw install`。

### 6.10.2 验证记录

`fw install`（dev-122，Ubuntu 24.04，已预装 nftables 1.0.9）：

```
fw install --dry-run  → distro=ubuntu/debian，计划为 apt-get update + apt-get install -y nftables；
                        already_installed=true（计划仅用于预览缺失场景）
sudo fw install       → already_installed=true，跳过包管理器；nft=/usr/sbin/nft，版本 1.0.9；
                        nft list tables 只读验证通过
```

`fw apply` 60 秒确认窗口（自定义表 `secops_fwtest`，allow 含本机/内网，策略 accept，不动 ufw 与默认策略）：

```
apply                → pending.created=10:53:18Z、deadline=10:54:18Z（正好 60s），表已建立
confirm <token>      → 确认成功、pending 清除、表保留
rollback <snapshot>  → 表被删除，nft list tables 回到操作前的 4 张 ip/ip6 表
apply（不确认）      → guard-watch 睡到 deadline 后自动回滚：
                       ELAPSED_SECONDS=61，表消失，pending 清除，审计出现 auto-guard 的 fw.rollback
```

本轮同时修掉一个真实缺陷：CLI/Web 手工回滚原先按配置的 `firewall.table` 删表，
策略文件里用了自定义表名时会删错表；现在以快照 `meta.json` 里的表名为准（`fw.SnapshotTable`）。

未验证：无 nft 机器的真实装包（dev-122 移除 nftables 会牵连现网 ufw）、
`systemd-run --on-active` 定时器变体（本次直接调用同一个 `guard-watch` 代码路径）、
Ubuntu 之外的发行版实装。

## 6.11 状态持久化：SQLite 与旧 state.json 升级（v0.3）

### 6.11.1 存储与语义

- 位置：`<root>/state.db`（`config.Paths.StatePath`）；WAL 模式、`busy_timeout=10s`、`synchronous=FULL`。
- 原子性：一次 `Save` 在单个事务里整体替换 feeds / geo / apply / meta；失败回滚，读者看不到半更新，
  等价于旧版临时文件 + rename 的"要么全有、要么全无"。
- 进程锁：`store.Lock(dir)` 仍是 `.state.lock`（O_EXCL + 30s 陈旧锁回收），语义未变。
- 对外 API 未变：`store.Load(path)` / `(*State).Save(path)` / `store.Lock(dir)`；CLI、Web、daemon
  调用点没有改读写方式。
- 审计 JSONL 哈希链、`report-state.json`、`av-scan-state.json`、`pending.json` 等其他存储均未改动。

### 6.11.2 从 state.json 升级

1. 新版本第一次 `Load` 发现 `state.db` 不存在、同目录 `state.json` 存在时，读取并校验旧 JSON；
2. 在一个事务里全量写入 `state.db`；
3. 成功后才把 `state.json` 改名为 `state.json.migrated`（保留备份，不删除）；
4. 若 JSON 损坏或写入失败：不覆盖、不删除旧文件，返回错误；下次 `Load` 会重试（数据库未初始化时）；
5. 数据库一旦初始化，后续读取只看 `state.db`，不会重复导入。

回退方式：停服务后移走 `state.db` 及 `state.db-wal/-shm`，把 `state.json.migrated` 改回 `state.json` 即可回到旧版。

已验证：单测覆盖完整字段迁移、迁移后二次读取、损坏 JSON 保留原文件且不建库；写入失败时事务回滚、
旧文件保留，下次读取会重试；
dev-122 上用真实 CLI 跑过一遍端到端升级（临时 root 放旧 `state.json` →
`secops intel list --root ...` 触发迁移 → 生成 0600 的 `state.db`、保留 `state.json.migrated`，
第二次读取结果一致）。
未验证：真实生产大状态（数十万条 entries）的升级耗时没有压测；建议先在预发执行一次
`secops intel list` 触发迁移并确认 `.migrated` 备份与条数一致。

### 6.11.3 新增依赖与构建影响

- 新增 `modernc.org/sqlite v1.34.5` 及其间接依赖，**纯 Go 实现、不依赖 cgo**，`CGO_ENABLED=0` 可编译。
- 首次构建需要访问 Go module proxy 拉取依赖（dev-122 使用 `GOPROXY=https://goproxy.cn,direct`）；
  `go.sum` 入库且模块缓存就绪后可离线构建。
- 二进制体积与编译时间会上升（SQLite 引擎静态链接进程序）；项目不再满足"零第三方依赖"，
  但仍满足"无 cgo、可交叉编译"。
- 已验证：dev-122（go1.22.2 linux/amd64）`make build`、`make arm64`（`GOOS=linux GOARCH=arm64
  CGO_ENABLED=0`）通过；额外用 `CGO_ENABLED=0 go build` 产出静态 amd64 二进制，
  纯 Go SQLite 在无 cgo 环境下运行并返回版本 3.46.0。
- 未验证：Windows / macOS 本机构建；本次验收只在 dev-122 Linux 上执行。

## 6.12 Web 登录认证（用户名密码 / 会话 / CSRF / 限流，2026-12-09）

### 6.12.1 为什么改

原来管理面只有一个长期 Bearer 令牌：无法区分是谁在操作、无法主动登出、令牌泄露即长期有效，
也不适合直接给浏览器用。本批把浏览器入口换成用户名密码登录；Bearer **保留但默认关闭**，
只作为脚本调用的可选开关，原有 API 能力不变。

Web 仍只监听 `127.0.0.1`，危险操作仍然走"apply + 60 秒确认 + 超时回滚"，本次没有动这两条边界。

### 6.12.2 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/v1/auth/session` | 当前登录状态、是否需要首次初始化、CSRF 令牌、Bearer 是否开启 |
| POST | `/api/v1/auth/setup` | 仅当账号库为空时创建第一个账号，成功后直接建立会话 |
| POST | `/api/v1/auth/login` | 用户名密码登录；失败 401，触发限流返回 429 + `Retry-After` |
| POST | `/api/v1/auth/logout` | 需会话 + CSRF；删除服务端会话并清 Cookie |

`/api/*` 的其它请求：带会话 Cookie 时必须通过 CSRF 校验（非 GET/HEAD/OPTIONS 校验
`X-CSRF-Token`）；Bearer 请求凭显式 `Authorization` 头鉴权，不参与 CSRF（浏览器无法跨域伪造该头）。

### 6.12.3 密码、会话与 CSRF

- **只存哈希**：`pbkdf2-sha256$600000$<salt>$<key>`，随机 16 字节 salt、32 字节 key；
  校验用常量时间比较；账号文件 `<root>/web/users.json` 权限 0600，原子写入（临时文件 + rename）。
- **会话**：服务端内存表，默认 480 分钟绝对过期；登录成功即新建会话 ID（避免会话固定）。
  Cookie 名 `secops_session`，`HttpOnly` + `SameSite=Strict` + `Path=/`；
  经 HTTPS 反代时把 `web.cookie_secure` 设为 true。
- **CSRF**：每个会话一个独立随机令牌，由 `/api/v1/auth/session` 返回；所有写操作必须带
  `X-CSRF-Token`。登录/初始化接口只接受 `application/json`，避免表单跨站提交。
- **限流**：同一用户名或同一来源 IP 在 15 分钟内失败 5 次即锁定，返回 429；
  成功登录只清用户名计数，IP 计数保留，防止换账号撞库。计数只在内存，进程重启清零。
- **审计**：登录相关事件（`web.setup` / `web.login` / `web.logout` / `web.login_limited`）
  由 `secops-web` 通过 unix socket 交给守护进程写入同一条 JSONL 哈希链，管理面本身仍不写
  `audit.jsonl`，审计链保持"只有守护进程一个写入者"。审计失败不影响登录，但会在 stderr 留痕。

### 6.12.4 首次部署与权限

1. `install.sh` 创建数据根 `<data>`（0750，属主 `root:secops`）与 `<data>/web`（0700，属主 `secops`），
   并让 `secops` 能穿过数据根目录；
2. `secops-web.service` 用 `StateDirectory=secops/web` + `StateDirectoryMode=0700`：由 systemd 创建账号目录，
   并在 `ProtectSystem=strict` 下隐式把它设为可写；不要改用 `ReadWritePaths`——目录缺失时 unit 会以
   226/NAMESPACE 直接起不来；
3. `secopsd.service` **不要**声明 `StateDirectory=secops`：systemd 会以 `root:root` 递归 chown 数据根并
   chmod 0750，覆盖 `install.sh` 设的 `root:secops`，导致 `secops-web` 穿不进数据根、初始化/登录写
   `users.json` 时报 `read-only file system` 或 `permission denied`；数据根的可写性由
   `ReadWritePaths=/var/lib/secops` 显式声明；
4. 浏览器打开 `http://127.0.0.1:8443/setup` 创建第一个账号；之后再访问 `/setup` 会跳回 `/login`；
5. 账号管理（改密、增删账号、角色）不在本批范围，留到下一批；其中"当前登录账号改密"已在 6.13 补上。

远程机器通过 SSH 隧道访问：`ssh -L 8443:127.0.0.1:8443 <你>@<服务器>`，不要在云安全组里放行 8443。

### 6.12.5 配置

```json
"web": {
  "listen": "127.0.0.1:8443",
  "users_file": "/var/lib/secops/web/users.json",
  "session_ttl_minutes": 480,
  "bearer_enabled": false,
  "cookie_secure": false,
  "token_file": "/etc/secops/web.token"
}
```

`bearer_enabled=false` 时管理面连令牌文件都不读，没有令牌也能正常登录；
设为 `true` 后需先 `secops token-init` 生成 `/etc/secops/web.token`（0640 root:secops）。

### 6.12.6 已验证 / 未验证（dev-122，2026-12-09）

单测（`go test ./internal/auth`）：PBKDF2 公开测试向量、哈希往返/错误密码、账号文件 0600 与无明文、
首次初始化只能一次、坏 JSON 拒绝启动、会话创建/过期/删除、限流锁定与窗口过期；
`internal/api` 另有一组测试校验登录审计动作白名单与哈希链写入（非白名单动作不写链）。

端到端（临时 root，`secops web` 前台起在 127.0.0.1:18443，curl 真跑）：

```
GET  /api/v1/auth/session            → setup_required=true
POST /api/v1/auth/setup              → 200，Set-Cookie，返回 csrf_token；账号文件 0600 且无明文
POST /api/v1/auth/setup（第二次）     → 409
GET  /  (未登录)                     → 302 /login；/login 返回登录页；/setup 已初始化后 302
POST /api/v1/auth/logout（无 CSRF）   → 403
POST /api/v1/auth/logout（带 CSRF）   → 200，随后访问 / 再次 302 /login
POST /api/v1/auth/login（正确）       → 200
POST /api/v1/fw/plan（无 CSRF）       → 403（在反代之前拦截）
POST /api/v1/fw/plan（带 CSRF）       → 502（守护进程未启动，证明已进入反代）
连续 5 次错误密码                    → 每次 401；第 6 次 → 429 + retry_after
Bearer 默认关闭                      → 带令牌仍 401
Bearer 打开后                        → 带令牌通过认证（无守护进程则 502）
```

2026-12-11 真机 systemd 复核（dev-122）：

- 旧 unit 缺 `ReadWritePaths`，且 `secopsd` 的 `StateDirectory=secops` 每次启动都把数据根改成
  `root:root 0750`；`/setup` 写账号报 `open /var/lib/secops/web/.web-users-*.tmp: read-only file system`；
- 按 6.12.4 修正两个 unit 后：`/setup` 200（`users.json` 落盘 0600 `secops:secops`）、登出/登录 200、
  `GET /api/v1/ai/settings` 200、带会话 `GET /` 200 且包含「AI 模型接入」区块。

未验证 / 已知限制：

- **systemd 常驻下的权限**：本条已于 2026-12-11 在真实 `secops-web.service`
  （`User=secops`、`ProtectSystem=strict`）下复核，见上；改密路径仍未单独覆盖；
- **会话/限流不跨重启**：进程重启后所有会话失效、失败计数清零；这是有意的取舍，不是持久化缺陷；
- **反向代理后的来源 IP**：限流按 `RemoteAddr` 计数，经 nginx 时所有客户端都记为 127.0.0.1；
  用户名维度仍生效，若要按真实客户端 IP 限流需要下一批加可信代理配置；
- **单账号**：本批新增"当前登录账号改密"（6.13）；增删账号、角色与权限仍不在范围；
- **没有 2FA、没有密码复杂度字典校验**：只有长度下限（10 位）与 PBKDF2 成本。

## 6.13 Web 配置入口：情报源 / 扫描计划 / 告警渠道 / GeoIP / 改密（2026-12-09）

### 6.13.1 目标与边界

Web 只监听 `127.0.0.1`，目的是让用户"在浏览器里把配置改完"，不必再 SSH 回 CLI。
本批新增：

- **情报源**：沿用 6.8 的注册/回填 key 流程，并给每个源加上启用/停用开关；
- **扫描计划**：全盘扫描开关与时间、全盘/增量扫描根、基础扫描根、排除目录、增量间隔；
- **告警渠道**：webhook URL、SMTP 主机/端口/用户名/密码/发件人/接收人，以及 `mail|webhook` 通道选择；
- **GeoIP**：总开关与数据源（`auto|maxmind|local`）；
- **账号改密**：只改当前登录账号的密码。

刻意不做：策略/黑白名单/端口规则的增删改（已在 6.14 补上），也不做增删账号与角色。

### 6.13.2 配置写在哪（不写 config.json）

| 文件 | 内容 | 权限 | 谁改 |
|---|---|---|---|
| `/etc/secops/config.json` | 出厂基线（含全部字段与注释） | 0640 root:secops | 人，手工编辑 |
| `<root>/intel-feeds.json` | 每个情报源的 `auth_key` / `enabled` | 0600 | Web / 管理 API |
| `<root>/maxmind.json` | MaxMind `account_id` / `license_key` | 0600 | Web / 管理 API |
| `<root>/runtime-settings.json` | 扫描计划、告警渠道（含 SMTP 密码）、GeoIP 开关与数据源 | 0600 | Web / 管理 API |
| `<root>/report-plan.json` | 日报/周报/月报计划 | 0640 | Web / CLI |

优先级均为"运行期文件 > config.json"；删掉运行期文件即回到基线。程序仍然不回写
`config.json`，因此不必把一个 0640 的基线文件改成高频写目标。`runtime-settings.json`
可能包含 SMTP 密码，所以固定 0600（不给组读），界面与接口只回 `has_password` / `has_webhook`。

### 6.13.3 接口

| 方法 | 路径 | 作用 |
|---|---|---|
| GET/POST | `/api/v1/settings/scan` | 查看/修改扫描计划 |
| GET/POST | `/api/v1/settings/alert` | 查看/修改告警渠道与 SMTP/webhook |
| POST | `/api/v1/settings/alert/test` | 连通测试：`{"kind":"mail"\|"webhook"}`，可用表单里未保存的值；webhook 另收 `webhook_format`/`webhook_keyword`/`webhook_secret`，返回 `format` 与按域名推荐的 `suggested_format`；10 秒冷却，失败分类（见 6.21） |
| GET/POST | `/api/v1/geo/settings` | 查看/修改 GeoIP 开关与数据源 |
| GET | `/api/v1/geo/status` | 库文件、凭据状态、已生成集合（新增 `enabled/source/download_allowed`） |
| POST | `/api/v1/intel/key` | 回填/更新情报源 key 或启停（已存在） |
| POST | `/api/v1/auth/password` | 当前登录账号改密（由 `secops-web` 直接处理，不反代） |

所有 `/api/v1/*` 写接口仍然走会话/Bearer 鉴权、非安全方法校验 `X-CSRF-Token`，
并经过 unix socket 的 `SO_PEERCRED` uid 白名单。改配置写审计：
`av.plan.update`、`notify.update`、`geo.settings.update`、`web.password`；
情报源仍为 `intel.key.set`。

### 6.13.4 校验与安全

- **扫描根/排除目录**：必须是 Linux 绝对路径（`/` 开头），拒绝换行与空字节，
  去重并限制数量（根 ≤64、排除 ≤256）；全盘时间沿用 `HH:MM` 或 `SUN 03:00` 语法，
  增量间隔限 1..1440 分钟。校验失败返回 400 + 明确原因。
- **告警渠道**：只接受 `mail|webhook`；webhook 只允许合法 `http(s)` URL；
  SMTP 主机/用户/发件人拒绝 CRLF 与空字节；接收人复用报告模块的邮箱校验（≤50 人）；
  端口 0..65535（0 = 默认 587）。配置不完整（例如选了 mail 但没填主机/接收人）
  会以 `warnings` 如实返回，而不是假装保存后就能发。
- **密钥不回显**：情报源 key 只显示尾 4 位；SMTP 密码只回 `has_password`；
  webhook 只回 `scheme://host/…`，查询串（常含 token）不回显。审计里也不写明文。
- **连通测试**（`POST /api/v1/settings/alert/test`）：允许用尚未保存的表单值真发真打，
  但同一通道 10 秒冷却（429 + `Retry-After`），避免连点刷对方 SMTP/群机器人；
  测试邮件带 `X-Secops-Test: 1` 与「测试」主题，webhook 载荷带 `test:true`；
  审计只记主机/端口/认证状态/耗时/错误分类，密码与 webhook 的路径/查询串不落盘。
- **GeoIP 开关**：关闭开关或选择 `local` 时，管理台禁止 MaxMind 在线下载；
  它**不会**自动改动已有策略里的 `geo` 规则，避免"改一个配置把线上封禁悄悄撤掉"。
- **改密**：要求当前密码正确、新密码 ≥10 字符；只存 PBKDF2 哈希；改密后同账号的其它会话
  立即失效（当前会话保留），改密事件写哈希链审计。

### 6.13.5 已验证 / 未验证

已验证（本地单测 + dev-122）：

- 运行期设置往返与 0600 权限、覆盖优先级、缺失文件不改变基线；
- 扫描计划非法相对路径/非法时间/越界间隔返回 400，合法修改落盘并写审计；
- 告警配置响应不含 SMTP 明文密码与 webhook 查询串，运行期文件持久化完整值；
- GeoIP 关闭/本地 CSV 时 `download_allowed=false`，下载接口明确拒绝；
- 改密：旧密码错误、弱新密码被拒绝，改密后旧密码失效、新密码可登录。

未验证：

- 真实 SMTP 投递与真实 webhook 端点的线上连通（仍沿用 6.7.8 的结论：只验证了"拒绝明文"路径）；
- 真实 MaxMind 账号整包下载（沙箱无可用凭据，沿用 6.8.7）；
- `secops-web.service` 下的改密写 `users.json`；首次初始化写 `users.json`（0600）与登录已在
  2026-12-11 dev-122 真实 unit 下验证，见 6.12.6；
- 守护进程写 `runtime-settings.json` 的 systemd 权限回归（守护进程以 root 运行，未单独复核）；
- 浏览器点击回归：本批做了内联 JS 语法检查与 curl API 验证，未做真实浏览器自动化点击。

## 6.14 Web 管理能力补齐：策略编辑 / 黑白名单 / 端口规则 / 审计查询（2026-12-09）

### 6.14.1 先盘点：CLI 有、Web 缺什么

| 能力 | 盘点前 | 本批 |
|---|---|---|
| 运行状态、待确认变更确认/回滚 | 已有 | 不动，只补充截止时间与回滚后果说明 |
| 报告计划/预览/立即发送 | 已有 | 不动（报告手动触发已经在 6.11 提供） |
| 策略事实源 | Web 的策略文本框是合成示例，不读 `policy/fw.json`，也不落盘 | 读取真实文件；保存/应用都写回 |
| 黑白名单 / geo 增删 | 只能整段改 JSON | 按条添加/移除，自动规范化为 CIDR |
| 端口规则增删 | 只能整段改 JSON | `allow_ports` / `deny_ports` 结构化增删 |
| 审计查询/导出/校验 | 只显示最近 30 条 | 动作/操作者/结果/关键字/时间过滤、分页、CSV/JSONL 导出、哈希链校验 |
| AV 手动扫描/隔离区、fail2ban、peers、geo 本地构建、`fw/av install` | CLI 有 | 本批不做（异步任务/系统装包/只读面板）；前四项在 6.15 补齐，`fw/av install` 仍留给装包批次 |

### 6.14.2 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/v1/fw/policy` | 真实 `fw.json` + overlay + 合并后的 effective、计数、告警、阻断冲突、待确认 |
| POST | `/api/v1/fw/policy` | `{policy, apply}`；`apply=false` 只写文件，`apply=true` 走快照→应用→60s 确认 |
| POST | `/api/v1/fw/policy/entries` | `{list:allow\|deny\|geo, add, remove, apply}`，按条增删 |
| POST | `/api/v1/fw/policy/ports` | `{kind:allow_ports\|deny_ports, add, remove, apply}`，按端口/协议/来源增删 |
| GET | `/api/v1/audit` | `action/actor/result/q/since/until/limit/offset` 查询，返回总数与分页 |
| GET | `/api/v1/audit/export` | `format=csv\|jsonl` + 同一组过滤条件；导出动作记审计 |
| GET | `/api/v1/audit/verify` | 校验 JSONL 哈希链，返回有效条数/首个断点 |

### 6.14.3 安全语义

- **没有旁路**：所有触碰内核的改动统一走 `policy.Apply`，即快照 → 原子应用 → `pending.json` →
  60 秒确认，超时由守卫进程/`guard-watch` 自动回滚；Web 不直接执行 `nft`。
- **只操作配置里的表**：Web 拒绝策略文件里出现与 `firewall.table` 不一致的 `table`，
  防止借编辑策略去建/删别的 nft 表；改表名仍走 CLI 并同步 `config.json`。
- **不把自己关在门外**：`deny_covers_allow` 冲突在保存和应用两个入口都直接 409；
  `allow_ports` 来源为空且全局 `allow` 为空时编译失败，避免把端口对所有人关死。
- **策略文件随回滚恢复**：应用成功后把旧 `fw.json` 备份进本次快照目录；
  手动/超时回滚恢复内核后，`policy.Rollback` 会一并恢复文件。其它来源（docker/建议）的快照
  没有该备份，行为保持不变。这样不会出现"内核已回退、文件还是新策略"的长期漂移。
- **审计**：策略保存/应用 `fw.policy.update`，黑白名单 `fw.allow.update` / `fw.deny.update` /
  `fw.geo.update`，端口 `fw.port.update`，回滚恢复文件 `fw.policy.restore`，
  审计导出 `audit.export`；写入失败也会在返回体里明确说明。
- **会话 / CSRF / 权限不变**：继续用登录会话 + `X-CSRF-Token`，经 unix socket 交给守护进程，
  `SO_PEERCRED` uid 白名单不变；审计查询/校验是只读，不写链。

### 6.14.4 页面变化

- **防火墙策略**：加载真实 `fw.json`；白名单/黑名单/geo 按条移除，输入框添加；
  端口白/黑名单按端口+协议+来源增删；完整 JSON 可"只保存"或"保存并应用"。
- **待确认变更**：同时显示快照、表、来源、本地到期时间、剩余秒数和回滚后果；
  明确写出"策略编辑会同时恢复 `fw.json`"。
- **审计日志**：动作/操作者/结果/关键字过滤，分页，哈希链校验，CSV/JSONL 导出。
  表格用 `textContent` 渲染，避免把审计字段当 HTML 执行。

### 6.14.5 已验证 / 未验证

已验证（本地单测 + dev-122 `make check`）：

- `internal/policy`：策略文件备份/恢复、文件原本不存在时回滚删除、无备份时回滚不误删、
  快照 ID 目录穿越拒绝、空策略拒绝；
- `internal/api`：策略读取/只保存、未知键（如 `_comment`）保留、0600 权限、
  黑名单覆盖白名单 409、非配置表名 400、黑白名单增删与 CIDR 规范化、
  端口规则增删/越界端口/重复规则、审计过滤/分页/CSV/JSONL/篡改检测；
- 内联 JS 通过 `node --check`；`make check` 在 dev-122 上执行（见 7 节）。

未验证 / 已知限制：

- **没有在真实 root + nft 环境从 Web 点“保存并应用”做端到端演练**：本批单测与 API 测试走
  `apply=false`，避免测试机规则被改；`apply=true` 复用 6.4/6.5 已验证的 `policy.Apply` 路径；
- **超时自动回滚时的文件恢复**只对"策略编辑"快照生效；docker/建议类 overlay 变更仍只回滚内核，
  这是既有语义，本批没有扩大改动面；
- 浏览器自动化点击回归仍未做；只做了内联 JS 语法检查与 API 级验证；
- 完整 JSON 保存会由 Go 重新序列化，未知键会保留，但字段顺序与缩进会变化，手写注释请放在
  `_comment` 字符串里（JSON 本身不支持注释）。

## 6.15 Web 管理能力补齐：AV 手动扫描/隔离区、fail2ban、peers、GeoIP 本地构建（2026-12-09）

### 6.15.1 本批范围

| 能力 | 补前 | 本批 |
|---|---|---|
| AV 手动扫描 | CLI `av scan` 有；Web 无入口，且扫描可能跑很久 | 新增"触发 + 状态轮询"入口；同类型扫描串行，不占住 HTTP 请求 |
| 隔离区管理 | CLI `av quarantine ls/restore/purge` 有；Web 无 | 列表、还原（目标存在时可确认后强制覆盖）、永久删除（必须显式 `PURGE`） |
| fail2ban | CLI `f2b ...` 有；Web 无 | 运行状态 + jail/封禁数只读展示；内置模板预览与启用/停用，写盘后 `-t` 校验失败自动回滚 |
| peers | CLI `peers` 有；Web 无 | 只读 SSH 来源面板，标注是否已在策略 `allow`；加白仍走原有 60 秒确认 |
| GeoIP 本地构建 | CLI `geo build` 有；Web 只有在线下载 | 选本机 CSV + 国家代码后台构建，结果写入 `state.Geo`；仍不联网 |
| `fw/av install` | CLI 有 | 仍不做：装包/改系统服务不适合放进同步请求，留给独立批次 |

### 6.15.2 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/v1/av/status` | 引擎可用性、处置动作、隔离条数、调度游标、运行中/最近任务 |
| POST | `/api/v1/av/scan` | `{path, action, dry_run}`；返回 202 + `job.id`，同类型扫描已在跑则 409 |
| GET | `/api/v1/av/scan/status?id=` | 轮询任务；缺省 `id` 返回最近一次 |
| GET | `/api/v1/av/quarantine` | 隔离记录（最多 500 条，按时间倒序） |
| POST | `/api/v1/av/quarantine/restore` | `{id}`；`{id, force:true, confirm:"RESTORE"}` 才允许覆盖 |
| POST | `/api/v1/av/quarantine/purge` | `{id, confirm:"PURGE"}`；永久删除不可恢复 |
| GET | `/api/v1/f2b/status` | 是否安装/运行、版本、jail 封禁数、内置模板与当前文件状态 |
| POST | `/api/v1/f2b/jail` | `{name, enabled, dry_run?, confirm?}`；`dry_run` 只渲染不落盘 |
| GET | `/api/v1/peers` | 厂商/控制台提示、SSH 来源、rescue IP、是否在 `allow` |
| POST | `/api/v1/geo/build` | `{csv_path?, countries?, province?, key?, skip_header?}`；返回 202 + `job.id` |
| GET | `/api/v1/geo/build/status?id=` | 轮询本地构建任务 |

### 6.15.3 安全语义

- **异步边界**：手动扫描与本地 CSV 构建都返回任务号，前端 1 秒轮询；
  扫描/构建各自串行，避免多个 `clamdscan` 或两次写 `state.Geo` 互相踩踏。
- **不绕过确认/回滚**：Web 仍不直接执行 `nft`；peers 的"加入白名单"调用既有
  `/api/v1/fw/policy/entries`，照旧快照 → 应用 → 60 秒确认。
- **隔离区两步确认**：还原有覆盖风险时要求 `force + confirm=RESTORE`；
  永久删除必须 `confirm=PURGE`；隔离记录 id 只允许字母数字与 `-_`，挡住路径穿越。
- **fail2ban 可回滚**：只写 `jail.d/<name>.local` 与自建 `filter.d`，不覆盖发行版 filter；
  写入前备份，`fail2ban-client -t` 失败自动恢复；`reload` 失败时保留已通过校验的文件并如实返回 warning。
- **审计**：`av.scan`、`av.restore`、`av.purge`、`f2b.jail.update`、`geo.build`；
  异步任务在完成/失败时写入，操作者仍取登录态会话。审计日志句柄增加了互斥锁，
  避免调度器与后台任务并发追加时破坏哈希链的 `seq/last_hash`。
- **登录态 / CSRF / 权限不变**：仍走登录会话 + `X-CSRF-Token` + unix socket `SO_PEERCRED`。

### 6.15.4 已验证 / 未验证

已验证（dev-122 干净 clone + `make check`，`gofmt`/`go vet`/`go test -race` 全绿）：

- `internal/api`：扫描路径校验（相对路径/不存在/隔离区自身/非法动作均 400）；
  隔离列表、还原往返、路径穿越 id 拒绝、缺少 `PURGE` 拒绝；
  fail2ban 模板列表、dry-run 渲染、未知模板/非法阈值/缺少 confirm 拒绝；
  peers 响应结构与 `in_allow` 网段/单 IP 匹配；
  GeoIP 本地构建任务（样例 CSV → `state.Geo.cn` 有前缀）、非法国家代码/缺失 CSV 拒绝；
- `internal/f2b`：模板/渲染/校验的既有单测继续通过；新增 `Apply` 的 dry-run 由 API 测试覆盖，不写盘；
- `internal/audit`：哈希链测试在加锁后继续通过。

未验证 / 已知限制：

- **dev-122 未安装 fail2ban**（`fail2ban-client` 不存在），因此只验证了状态页的"未安装"降级、
  参数校验与 dry-run；真实写 `/etc/fail2ban` + `fail2ban-client -t/reload` 未在真机执行；
- **AV 扫描只做了接口/单测**：dev-122 装有 `clamscan`/`clamdscan`，但未通过 Web
  对真实目录做端到端点击回归；扫描引擎执行路径复用 6.7 已验证的 `av.Execute`；
- **GeoIP 本地构建只用样例 CSV 验证**，未用完整 DB-IP/MaxMind 大文件压测耗时；
- 浏览器自动化点击仍未做：本批做内联 JS 语法检查（`node`）+ API 级测试。

---

## 6.16 AI 规则工厂（四种协议接入 + 严格 JSON + 干跑 + 人审，2026-12-11）

### 6.16.1 本批范围：已实现 / 仅在桩服务上验证

已实现（有代码 + 单测）：

- **模型接入**：`internal/llm` 是 OpenAI Chat Completions 兼容的最小客户端；同一套代码
  指向讯飞星火 MaaS 的 `/v2/chat/completions` 只需选 `ai.protocol=spark` 或改 `ai.base_url` / `ai.model`。
  除 Chat Completions 外，还实现了 OpenAI Responses、Anthropic Messages、Gemini 原生
  Generate Content 三种真实协议（请求路径、鉴权头、请求体与响应解析各不相同，见 6.16.6）。
- **Web 配置入口**：管理台新增「AI 模型接入」表单（协议 / Base URL / 上游 API Key / 模型列表 + 默认模型），
  保存到数据目录的 0600 运行期文件，不回写仓库内任何文件；Key 只回尾号。
- **测试连接**：用当前填写值发一次最小请求（单条“你好”、非流式、16 token），展示状态码、耗时与
  上游返回的模型名；401/403、404（含星火 `/v2` 排障提示）、429、超时、连接失败分别给出可操作提示。
  测试不写业务数据、不落库，也不把 key 写进日志与审计。
- **受控草案**：`internal/rulefactory` 只接受方案 §5.3.3 定义的单个 JSON 对象
  （`kind/name/log_source/log_path/failregex/ignoreregex/datepattern/jail/rationale/matched_samples`）。
  `json.Decoder.DisallowUnknownFields()` + 二次解码到 EOF，Markdown 代码块、前后解释、未知字段、
  多个对象都会被拒绝，不做任何"猜意图"修复。
- **硬校验**：字段长度/范围（复用 `f2b.Params.Validate`）、`log_path` 必须在 `/var/log/` 下、
  `failregex` 必须 `^` 锚定且**有且仅有一个 `<HOST>`**、除 `<HOST>` 外至少 4 个连续字面量
  （拒绝 `^<HOST>.*$` 这种"封一切"）、`datepattern` 必须含 `{DATE}`；嵌套重复量词
  `(a+)+`、被量词修饰的择一分支 `(a|aa)+`、反向引用 `\1..\9`、环视/命名组
  `(?= (?! (?<= (?<! (?P (?<` 一律拒绝；并用 Go `regexp` 做编译检查。
- **脱敏采样**：`internal/rulefactory.SanitizeLog` 先截断（≤300 行、每行 ≤500 字节），
  再掩码 JWT / 邮箱 / `Authorization` / `token=` 等凭据，最后用 `netip` 校验候选 token
  把真实 IPv4/IPv6 换成文档保留地址（时间戳不会被误判成 IPv6）。发送给模型的只有脱敏后的样本。
- **干跑闸门**：生成后必须用 `fail2ban-regex` 在真实日志上回放，命中 0 条直接拒绝；
  人工 `approve` 时会**再复核一次**干跑，日志已轮转/不可读则拒绝写入。
- **人工确认 + 影子期**：`approve` 只写 `jail.d`/`filter.d`，且 `banaction=dummy`
  （log-only，只记录不封禁）；观察命中后必须再执行 `promote` 才切到
  `banaction=nftables-multiport`。两条命令都要求显式 `--yes`。
- **绝不自动 apply**：生成只落草案文件（`<state>/ai-drafts/<id>.json`，0600）；
  代码路径中不存在 `policy.Apply` 调用。真正封禁由 fail2ban 自己的 nftables action 完成。
- **审计**：`ai.draft` / `ai.approve` / `ai.promote` 写哈希链审计，记录 provider host、
  模型名、耗时、采样行数与 sha256、干跑命中数、拒绝原因；**不记录 key，也不记录原始日志**。

桩服务 + 一次真实厂商调用（2026-12-11 补测）：

- 单测用 `httptest` 覆盖成功、格式错误、超时、429 限流、危险规则拒绝、干跑命中 0 条；
  仓库内没有、也不允许放真实 key。
- **真实调用已实测**：2026-12-11 用户在管理台用 `spark-x2.6` 点「测试连接」，
  返回正常，耗时 **6196 ms**（审计 `ai.test_connection` 只记模型/耗时/状态码，不含 key）。
- dev-122 在本轮之前**未安装 fail2ban**（`fail2ban-client`/`fail2ban-regex` 不存在）；
  2026-12-11 已通过管理台一键安装 Fail2Ban 1.0.2 并完成真实 `jail.d`/`filter.d` 写入、
  `fail2ban-client -t` 与 `reload`（见 6.17.4），但 AI 草案的 `approve`/`promote` 仍未在真机跑过。
- 未做"日志聚类"的自动模板抽取（当前由人指定日志文件）；浏览器点击回归仍未做，
  Web 侧只做了内联 JS 语法检查 + API 级测试。

### 6.16.2 配置与 key 放置

```json
"ai": {
  "enabled": false,
  "protocol": "openai",
  "base_url": "https://api.openai.com/v1",
  "models": ["gpt-4o-mini"],
  "model": "gpt-4o-mini",
  "key_file": "/etc/secops/ai.key",
  "key_env": "SECOPS_AI_KEY",
  "timeout_seconds": 30,
  "max_tokens": 1024
}
```

- 默认 **关闭**；未开启时 `secops ai ...` 直接拒绝，避免误把日志发往外部。
- **没有 `api_key` 字段**：key 来源优先级为 **管理台保存（数据目录 0600）> 环境变量
  （`key_env`）> 仓库外文件（`key_file`）**；文件建议 `chmod 600`，类 Unix 上权限含组/其他位
  会直接报错。key 缺失时给出可操作中文错误。
- `protocol` 决定 Base URL 默认值：`openai` → `https://api.openai.com/v1`，
  `spark` → `https://maas-api.cn-huabei-1.xf-yun.com/v2`（程序自动拼 `/chat/completions`），
  `custom` 必须自填。也兼容旧配置只写 `endpoint`：会反推 `base_url` 并按主机名识别协议。
- endpoint 允许 `https`，或**仅回环地址**的 `http`（本地桩服务）；明文公网 http 拒绝。

### 6.16.3 命令

```bash
# 1) 生成草案：采样 → 脱敏 → 模型 → 严格解析 → fail2ban-regex 干跑 → 落盘（pending）
secops ai draft --log-source nginx \
  --log /var/log/nginx/access.log \
  --dry-run-log /var/log/nginx/access.log \
  --lines 200 --hint "只匹配 wp-login 探测，4xx"

secops ai list                 # ID / 状态 / 规则名 / 干跑命中
secops ai show <id>            # 完整草案、filter、影子期 jail、nft 侧说明

# 2) 人工确认 → 写 fail2ban，但只 log-only（banaction=dummy）
secops ai approve <id> --yes

# 3) 观察后再人工确认 → 正式封禁（banaction=nftables-multiport）
secops ai promote <id> --yes
```

草案状态：`pending` → `shadow` → `live`；解析/校验/干跑失败为 `rejected`（保留记录便于追溯）。

### 6.16.4 已验证 / 未验证

已验证（`go test ./internal/llm ./internal/rulefactory ./internal/f2b ./internal/config ./internal/api`）：

- `internal/llm`：成功解析 `choices[0].message.content` 与 usage、Authorization 头、
  429 限流可判别、客户端超时、非法 JSON、空 choices、缺 key、非回环明文 http 拒绝；
  `Probe` 只发一条“你好”、非流式、16 token，并回传状态码与上游模型名；
  另外四种协议的路径/鉴权/请求体/响应解析各有单测（见 6.16.6）；
- `internal/rulefactory`：严格 JSON（未知字段/Markdown/多对象拒绝）、危险正则 7 类、
  jail 越界、`log_path` 越界、`datepattern` 缺 `{DATE}`、脱敏（IP/邮箱/令牌/行数上限）、
  生成成功落盘 + 审计、干跑命中 0 条拒绝、模型 429/超时落 rejected 记录；
- `internal/f2b`：`ApplyOptions.FilterText` 把 AI filter 与 jail 一起落盘并参与回滚
  （用 shell 桩 `fail2ban-client -t` 验证）；
- `internal/api`：AI 配置保存/读取（0600、只回尾号、审计不含 key）、协议/Base URL/模型校验、
  测试连接的 200/401/403/404/429/空响应/超时/连接失败分支，且测试连接不写运行期文件、
  审计不含 key。

未验证：真实厂商调用已补测一次（`spark-x2.6`，6196 ms，正常）；**草案 `approve`/`promote`
的真机写盘、长期影子期命中率、浏览器点击回归**仍未验证（Web 侧做了内联 JS 语法检查 +
API 级测试）。另：危险正则用静态规则 + Go `regexp` 编译检查（RE2 线性时间），
不依赖上游是否遵守 JSON 约束。
**未做方案里"Python re 子进程 5 秒编译超时"**；对 fail2ban 所用 Python re 的 ReDoS 特性
只能靠静态拒绝 + 干跑 + 影子期兜底。以上均不影响本批"不依赖真实调用"的交付边界。

### 6.16.5 Web 配置入口与「测试连接」

管理台「AI 模型接入」只放四项（默认模型是模型卡里的可选子项）：

| 表单项 | 行为 |
|------|------|
| 上游协议 | `openai`（默认）/`openai-responses`/`anthropic`/`gemini`；历史值 `spark`/`custom` 会以"历史值"选项保留，不会被静默改掉。切换协议自动带出该协议默认 Base URL，仍可改 |
| Base URL | 可留空；留空按协议取默认。都填到"版本层"（OpenAI/Anthropic `/v1`、Gemini `/v1beta`、星火 `/v2`），程序按协议自动拼 `/chat/completions`、`/responses`、`/messages`、`/models/<默认模型>:generateContent` |
| 上游 API Key | 密码框；保存后只回尾号（`****1234`），留空=不改；写入数据目录 0600 运行期文件，不写仓库、不回写 `config.json` |
| 模型列表 | 英文逗号或每行一个；默认模型留空取第一项，必须属于列表；Gemini 的模型名会进请求路径，必须是账号下真实存在的模型 |
| 测试连接 | 用当前填写值（未保存也生效）按所选协议发一次最小请求，显示 HTTP 状态码、耗时、实际请求路径与上游返回的模型名 |

`POST /api/v1/ai/settings` / `POST /api/v1/ai/test` 走既有登录会话 + CSRF + unix socket
`SO_PEERCRED` 链路；配置变更写 `ai.settings.update` 审计（协议 / base_url 主机名 / 模型 /
默认模型 / has_key），测试写 `ai.test` 审计（同上 + 请求路径 / 状态码 / 耗时 / 错误分类），**两者都不记 key**。

### 6.16.6 四种协议的请求格式与适配

`ai.protocol` 决定"打哪个路径、带哪个鉴权头、请求体长什么样、响应从哪取正文"，不是换名字：

| 协议 | 默认 Base URL | 请求路径 | 鉴权 | 请求体要点 | 响应取正文 |
|------|---------------|----------|------|------------|------------|
| `openai`（Chat Completions） | `https://api.openai.com/v1` | `POST /chat/completions` | `Authorization: Bearer` | `messages[]`（system 是其中一条） | `choices[0].message.content` |
| `openai-responses` | `https://api.openai.com/v1` | `POST /responses` | `Authorization: Bearer` | `input[]`，内容用 `{type:"input_text"}`；输出上限走 `max_output_tokens` | 拼 `output[].content[].output_text` |
| `anthropic` | `https://api.anthropic.com/v1` | `POST /messages` | `x-api-key` + `anthropic-version: 2023-06-01` | `system` 是顶层字段，`messages` 里只有 user；`max_tokens` 必填 | `content[].text` |
| `gemini` | `https://generativelanguage.googleapis.com/v1beta` | `POST /models/<model>:generateContent` | `?key=`（不发 Bearer） | `contents[]` + `systemInstruction` + `generationConfig.maxOutputTokens` | `candidates[].content.parts[].text` |

实现要点：

- 归一化：`spark`/`custom`/空值都归到 Chat 兼容族，旧配置不改也能继续用；`ai.endpoint` 只在
  Chat 族里被尊重（保留自定义路径），其余协议一律由 `base_url` + 模型推导，切换协议不会沿用旧路径。
- 安全：Gemini 的 `?key=` 只在真正发请求时拼上，错误信息与审计只出现 host/path；响应体上限 4 MiB；
  http 只允许回环（本地桩服务/单测），其余必须 https。
- 闸门不变：四种协议拿到的正文都走同一套严格 JSON 解析 → 危险正则/越界字段拒绝 →
  `fail2ban-regex` 干跑 → 落 `pending` 草案，仍由人 `approve`/`promote`，**绝不自动 apply**。
- 测试连接的最小请求给 64 token；若上游仍只返回 `reasoning_content`、正文为空（推理模型常见），
  判定为**连通**并回 `empty_content: true`，界面写明"通了但没回正文"；规则生成（Complete）
  仍要求非空正文，不会把空草案当成功。
- 缺字段/多余字段、上游 200 但 body 里带 `error`、空候选、HTTP 401/403/404/429、超时、连接失败
  都有对应分类；404 的提示按协议说清"Base URL 该填到哪一层"。

测试连接的错误分类：

| 上游表现 | 分类 | 界面提示 |
|---|---|---|
| HTTP 401/403 | `auth` | API Key 无效、过期，或没有该模型/接口权限 |
| HTTP 404 | `base_url` | Base URL 路径可能不对；星火需要以 `/v2` 结尾，OpenAI 兼容通常是 `/v1` |
| HTTP 429 | `rate_limit` | 额度用尽或请求过快，稍后再试 |
| 请求超时 | `timeout` | 检查网络/代理或调大 `ai.timeout_seconds`（测试最多等 20 秒） |
| 连接失败 | `network` | 检查网络/DNS/代理与 Base URL 主机 |
| 200 但空内容 | `response` | 已连通但模型返回空；检查模型名与账号开通状态 |

验证状态：以上分支均由 `internal/api` 的 httptest 桩覆盖（含 401/403/404/429/超时/连接失败/
空响应/成功）；**真实调用已补测**：2026-12-11 管理台用 `spark-x2.6` 测试连接返回正常、
耗时 6196 ms（审计只记模型/耗时/状态码，不含 key）。OpenAI 端点仍待有 key 的环境确认。

---

## 6.17 fail2ban 一键安装与模板表格布局（2026-12-11）

### 6.17.1 为什么需要安装入口

面板此前只在标题旁给一句「未安装 · 未找到 fail2ban-client」，用户没有任何可点的动作；
11 个模板全部是「不可用」状态，且失败原因只有一句提示。本轮补上安装入口，并把「装完能不能用」
拆成可复查的四个条件，而不是"命令返回 0 就算装好"。

### 6.17.2 安装入口（`POST /api/v1/f2b/install`）

- **异步任务**：包管理器可能跑几分钟，HTTP 只负责启动并返回 `job.id`；前端轮询
  `GET /api/v1/f2b/install/status?id=…`，页面刷新后仍会接着显示进度（任务在内存表里，重启丢失）。
- **确认字段**：非演练必须带 `confirm=true`；`dry_run=true` 只返回按发行版生成的命令计划，不执行。
- **幂等短路**：`fail2ban-client` 已存在时直接返回 `already=true`（含版本/服务状态），
  不重复跑包管理器，避免与 `unattended-upgrades` 抢锁。
- **按家族装包**：debian → `apt-get update` + `apt-get install -y fail2ban`；
  rhel → 先 `dnf install -y epel-release`（忽略失败）再装；fedora/suse/arch → `dnf/zypper/pacman`；
  alpine → `apk add` + OpenRC `rc-update`/`rc-service`。装完统一 `systemctl enable --now fail2ban`。
- **装后自检四项**：`fail2ban-client` 是否可用、`fail2ban-client --version`、服务是否真正 active、
  `fail2ban-client -t` 配置自检；再检查发行版自带 `filter.d/sshd.conf` 是否就位，
  并列出 3 个自建 filter 的待写入项（按设计只在启用对应模板时写入）。
  任一项不满足都不报"完成"：提示会标黄并说明模板仍不可用。
- **失败分类**（不再是一行原始报错）：源不可达/网络不通、权限不足、包管理器被占用、
  软件源里没有该包（RHEL 系未启用 EPEL）、包冲突/依赖不满足、命令不存在、
  以及「包管理器沙箱降权失败」。
- **安全边界**：只装包 + 启动发行版服务，**不写任何 jail、不自动启用模板、不改防火墙规则**；
  审计写 `f2b.install`（家族、发行版、版本、服务/自检结果、错误），**不记录任何 IP**。
- **为什么不直接给 secopsd 扩权**：`secopsd.service` 的 `CapabilityBoundingSet` 刻意不含
  `CAP_SETUID/CAP_SETGID`。apt 默认把 https 方法降权到 `_apt`，在该能力集下会
  `setgroups 65534 failed` → `Method gave invalid 400 URI Failure message` → 安装必失败
  （dev-122 首次点击即复现）。安装命令本身已是 root，因此 debian 家族统一加
  `-o APT::Sandbox::User=root`；已用与 unit 相同能力集的 transient unit 验证：
  默认沙箱 `rc=100`，加该选项后 `rc=0`。该参数现已抽到 `internal/pkgmgr`
  （`AptUpdate`/`AptInstall`/`AptRemove`），AV / nftables 装包同样复用，见 6.18.8。

### 6.17.3 模板表格被裁切

- 宽表统一放进 `.tablewrap`（`overflow-x: auto`），窗口窄时横向滚动而不是被裁掉；
  `main > section { min-width: 0 }` 修正 grid 子项默认 `min-width: auto` 导致的整块溢出。
- 模板表与 jail 表加 `.f2btable`：`min-width: 1120px`、单元格 `white-space: nowrap`，
  按钮不换行、不压缩。
- **「操作」列 sticky 固定在右缘**：`position: sticky; right: 0` + 不透明背景 + 左阴影。
  表格变宽后（新增说明列，实际自然宽约 1161px）仅靠横向滚动时按钮会被推到可视区外，
  sticky 后无论内容滚到哪里，「预览/启用」都贴在容器右缘，且不会盖住「状态」列（边界对齐、无重叠）。
- 新增「说明」列：11 个模板各一句用途说明，必须具体到**看哪份日志、命中什么行为、封多久**，
  例如 sshd「auth.log 里同一 IP 10 分钟内 5 次认证失败 → 只封 22 端口 1 小时」、
  nginx-secops-trap「secops-trap.log 里蜜罐禁区被访问 → 命中 1 次即封 30 天」。
  说明来自 `f2b.Params.Desc`（与模板同源，CLI/API/界面一致），单测强制非空、必须包含对应日志
  文件名、且禁止「安全防护」这类空话；该列允许换行（`white-space: normal`），不撑宽表格。
- dev-122 实测（960px 视口）：容器 `clientWidth 863 / scrollWidth 1161`，底部出现横向滚动条；
  不滚动表格时操作列 right≈866 紧贴容器右缘，按钮完整可见；滚动后左侧列可看，
  状态列 right 与操作列 left 精确对齐（730.5px），无遮挡。

### 6.17.4 dev-122 真机验证（2026-12-11）

- 17:33 从管理台点「一键安装」：29 秒完成，`Fail2Ban v1.0.2`，服务 active，
  `fail2ban-client -t` 通过，自带 `sshd.conf` 就位，自建 filter 待写入 3 个；
  审计 `f2b.install result:ok`（family=debian / service_active=true / config_tested=true）。
- 模板从「待用」变为可用：点「启用」后 `nginx-secops-scan` / `nginx-limit-req` /
  `nginx-secops-badbot` 均写入 `jail.d`+`filter.d`、`-t` 通过、`reload` 成功（审计 `f2b.jail.update`）。
- 回滚路径也验证到：`sshd-ddos` 因 Ubuntu 1.0.2 未自带该 filter，`-t` 报
  `Found no accessible config files for 'filter.d/sshd-ddos'`，文件被自动恢复，审计记 error。
- 验证后已把三个测试 jail 停用（`enabled=false` 留在 jail.d），只保留包自带的 `sshd`。
- 同一批次在 dev-122 页面上确认：模板表「说明」列 11 条全部有具体文案
  （如 sshd「auth.log 里同一 IP 10 分钟内 5 次认证失败 → 只封 22 端口 1 小时」），
  与 `/api/v1/f2b/status` 返回的 `desc` 一致；操作列 sticky 在 960px 视口下按钮完整可见。
- 未验证：rhel/fedora/suse/arch/alpine 的装包只有单测计划覆盖，没有对应发行版实机；
  900px 以下的真实窗口截图未逐档抓取（靠 `overflow-x` 行为 + 960px 实测）。

---

## 6.18 AV 手动扫描链路修复与 ClamAV 一键安装（2026-12-11）

### 6.18.1 用户看到的问题

debian 系可以只装 `clamav`（CLI）而不装/不启动 `clamav-daemon`：`clamdscan` 二进制在，
但 `/var/run/clamav/clamd.ctl` 不存在。旧逻辑只看二进制就选 `clamdscan`，于是每次扫描
都抛**一整屏重复的**：

```
exit status 2: ERROR: Could not connect to clamd on LocalSocket /var/run/clamav/clamd.ctl: No such file or directory
```

用户既不知道"到底是没装还是没启动"，也看不出下一步该干什么。

### 6.18.2 扫描前体检（三态）

`internal/av/health.go` 的 `Status()` 只读探测（不启动服务、不改文件）：

| 状态 | 判定 | 界面表现 |
|------|------|----------|
| `not_installed` | 找不到 `clamscan` / `clamdscan` | 「未安装 ClamAV」+ 安装按钮，「开始扫描」禁用；API 直接 400 |
| `clamd_down` | 有 `clamdscan` 但所有候选 socket 都不存在 | 「已安装（版本），但 clamd 未运行」+ 说明会自动启动/降级 |
| `ready` | socket 存在（或只有 `clamscan`） | 「可用：clamdscan · 版本 · 病毒库已就绪」 |

socket 候选：先读源码版 `/opt/clamav/etc/clamd.conf`、`/etc/clamav/clamd.conf`、
`/etc/clamd.conf`、`/etc/clamd.d/scan.conf` 的 `LocalSocket`，再补
`/var/run/clamav/clamd.ctl`、`/run/clamd.scan/clamd.sock` 等各家族默认路径。

### 6.18.3 clamd 未运行时：先拉起，再降级

`SelectEngine(autoStart, wait)`（手动扫描与定时扫描共用）：
1. socket 可用 → `clamdscan`；
2. socket 不存在 → 依次 `systemctl start`（`clamav-src-clamd` / `clamav-daemon` /
   `clamd@scan` / `clamd`；Alpine 用 `rc-service clamd start`），等 socket 最多 20–30 秒；
3. 起不来 → 降级 `clamscan`，`EngineNote` 写明原因，例如：
   「clamd 未运行（socket 不存在）；尝试启动 clamav-daemon 失败：单元 clamav-daemon 被
   systemd 条件跳过（ConditionResult=no）；常见原因是缺 `/var/lib/clamav/main.cvd`
   （ClamAV 1.4+ 已不再分发 main 库）；已降级用 clamscan（每次扫描重新加载签名，明显更慢）」。
4. `systemctl start` 在"条件不满足"时也返回 0，所以额外读 `ConditionResult` 补出真实原因。

### 6.18.4 错误展示：一条主因 + 可展开细节

- `summarizeEngineOutput` 把 `Could not connect to clamd on LocalSocket <path>` 压成一句带路径的
  中文原因；其它 stderr 按行去重、最多 6 行、仍受 4096 字节上限。
- `ScanRoots`/`ScanFiles` 多批错误合并去重；`ScanReport.Errors` 去重；审计 `av.scan`
  额外记录 `engine_note`（不记文件内容）。
- 界面：扫描卡片只显示第一条「原因」，其余收进 `<details>展开其余 N 条细节`。

### 6.18.5 一键安装（`POST /api/v1/av/install`）

- 异步任务 + `confirm=true`；`dry_run` 只返回计划与推荐路径；已可用时幂等短路；
  审计 `av.install`（family / path / reason / version / engine / database_ready / error），
  不含路径与文件内容，**不改防火墙**。
- **路径自动选择**（复用 CLI 口径）：
  - glibc < 2.34 → 源码构建（官方 1.4.x 包要求 2.34）；
  - 源里/已装版本 < 1.4.x（0.103/1.0.x 已 EOL，病毒库更新 403/429）→ 源码构建；
  - 否则包管理器。探测 `apt-cache policy` / `dnf info` / `zypper info` / `pacman -Si` 时强制
    `LC_ALL=C`（中文 locale 会把 `Candidate:` 本地化，导致误判"探测不到源版本"）。
- 阶段进度：`job.progress` 回显 检查磁盘 → 安装编译依赖 → Rust 工具链 → 下载源码 → 解压 →
  cmake 配置 → 编译（约 4 分钟）→ 安装 → 生成 clamd/freshclam 配置 → 下载病毒库 →
  启动 clamd → EICAR 自检；失败时错误文本以阶段名开头。
- 前端「扫描组件」卡片先展示本次路径（包管理器 / 源码构建 + 原因 + 耗时预期），
  再让用户点；源码构建约「编译 4 分钟 + 首次病毒库十几分钟」，轮询上限 40 分钟。

### 6.18.6 发现并修掉的第二个坑：`--fdpass` 在 secopsd 沙箱里失效

dev-122 实测 `clamdscan` 起来后，通过管理台扫描仍报
`/tmp/.../eicar.txt: Not a regular file ERROR`，而同一命令在 SSH 里手跑正常。
用与 `secopsd` 相同属性的 transient unit 二分定位到 `ProtectSystem=strict`：
fd 跨 mount namespace 传给 clamd 后被判成非普通文件（`--stream` 与去掉 `--fdpass` 都正常）。
处理：`runEngine` 检测到 `Not a regular file` / `Permission denied` 且参数里有 `--fdpass` 时，
把 `--fdpass` 换成 `--stream` 重试一次（客户端读文件、内容流给 clamd），正常环境仍走 fdpass。

### 6.18.7 dev-122 真机验证（2026-12-11）

| 场景 | 结果 |
|------|------|
| 未安装（临时改名 clamscan/clamdscan，随后恢复） | `state=not_installed`，`/av/status` 明说「未安装 ClamAV…请先安装」；`POST /av/scan` 返回 **400** 同一句，不创建任务 |
| clamd 未运行（`systemctl mask clamav-daemon`） | 状态 `clamd_down`；扫描 `engine=clamscan`，`engine_note` 写明"启动失败：Unit … is masked"，EICAR 命中 1 条并隔离，`errors=None` |
| clamd 起不来（unmask，但单元条件缺 main.cvd） | `engine_note` 给出「被 systemd 条件跳过（ConditionResult=no）；常见原因是缺 main.cvd」，仍成功降级命中 |
| clamd 可用（手工 `clamd --config-file=…` 起在 `/var/run/clamav/clamd.ctl`） | 状态 `ready`；扫描 `engine=clamdscan`，EICAR 命中并隔离，**32 ms**（首次因 fdpass 报错，回退 `--stream` 后成功） |
| 界面（浏览器） | 三态文案与推荐路径均正确：`ready` 时按钮「已安装可用」禁用、开始扫描可用；`clamd_down` 时显示降级说明、点扫描后消息「扫描完成（引擎 clamscan）：…已降级…」、结果表「引擎 / 引擎说明」两行完整 |
| 安装路径推荐 | dev-122 源版本 1.5.5（>1.4）→ `rec.path=package`，理由「按发行版包管理器安装，病毒库能正常更新」 |

- 验证用的 EICAR 全部经 API `purge` 清空（隔离区回到 0 条），临时 Web 实例/隧道/脚本已清理；
  `clamav-daemon` 已恢复为验证前的 unmasked+inactive，手工起的 clamd 已停止并删除 `/run/clamav`。
- 未验证：Web 端"点安装"真机跑一遍（包安装要下载病毒库、源码构建约 15 分钟）；其他发行版
  家族装包；`clamd` 跨文件系统/网络盘的 `--stream` 性能。

### 6.18.8 两个线上问题：apt 沙箱降权失败、已装却仍让重装（2026-12-11）

**问题 1：一键安装 3 秒失败 `apt-get update 失败: exit status 100`**

stderr 反复出现 `E: Method gave invalid 400 URI Failure message: Failed to setgroups`、
`E: Method http has died unexpectedly!`、`E: 子进程 http 返回了一个错误号 (112)`。
根因与 6.17 fail2ban 那次相同：`secopsd.service` 的 `CapabilityBoundingSet` 刻意不含
`CAP_SETUID/CAP_SETGID`，apt 把下载方法降权到 `_apt` 时必然 `setgroups` 失败；
fail2ban 当时在命令里补了 `-o APT::Sandbox::User=root`，AV 的装包路径漏了。

这次不再逐处补参数，而是抽成共用安装器 `internal/pkgmgr`：
`AptUpdate()` / `AptInstall(pkgs...)` / `AptRemove(pkgs...)` 统一带
`-o APT::Sandbox::User=root`；AV 包安装、AV 源码构建的编译依赖、fail2ban、nftables
四处装包全部改走它，单测对三处安装计划强制断言「每条 apt-get 必带该参数」，
以后再漏会直接挂。其它家族（dnf/zypper/pacman/apk）没有这种降权沙箱，不需要额外参数。

dev-122 实测（用与 `secopsd` 完全相同的 `CapabilityBoundingSet`/`AmbientCapabilities`
跑 transient unit）：不带参数 `apt-get update` 复现 `Failed to setgroups` + `http has died`；
带参数 `rc=0`，实际下载 5,251 kB 软件包索引。

**问题 2：已安装却仍显示「一键安装 ClamAV」**

卡片显示「已安装 ClamAV（ClamAV 1.5.4），但 clamd 未运行」，主按钮却是「一键安装」，
点下去会重新装包（几百 MB 病毒库白下载，还可能打断 freshclam）。现在按状态分派主操作：

| 引擎状态 | 版本 | 主按钮 |
|----------|------|--------|
| `not_installed` | - | 「一键安装 ClamAV」/「源码构建 ClamAV 1.4.x」（按推荐路径） |
| `clamd_down` | ≥ 1.4.x | **「启动 clamd」**（起服务 + 等 socket + 复查） |
| `clamd_down` | < 1.4.x | 安装/升级（版本不达标才需要装） |
| `ready` | ≥ 1.4.x | 「已安装可用」禁用；`ready` 但版本不达标且推荐源码构建时给「源码构建 1.4.x（替换当前版本）」 |

- `EngineStatus` 新增 `recommended`（版本是否达到上游推荐 1.4.x），前端据此判断
  「该启动还是该安装」，不再靠版本字符串自己猜。
- 新端点 `POST /api/v1/av/clamd/start`（`confirm=true`）：先按发行版服务单元启动
  （`clamav-src-clamd` / `clamav-daemon` / `clamd@scan` / `clamd`），单元被 systemd 启动
  条件跳过时再用 `clamd` 二进制兜底：补建 socket 目录并 chown `clamav:clamav`
  （`/run` 是 tmpfs，重启后目录不存在），用 transient unit `secops-clamd` 驻留；
  配置没写 `Foreground yes` 时用 `Type=forking`，避免主进程退出时 systemd 把子进程一起收掉。
  审计 `av.clamd.start`（state / version / socket / 过程说明）。
- `POST /api/v1/av/install` 的幂等短路扩展：已装且版本达标时，即使 `clamd_down` 也直接返回
  `already=true` 并提示改用「启动 clamd」，不再重装。

dev-122 实测（2026-12-11）：
- 停掉 clamd、删掉 `/run/clamav` 后界面显示「已安装 ClamAV（ClamAV 1.5.4），但 clamd 未运行」，
  提示「已安装 ClamAV（版本达标），无需重复安装」，主按钮为「启动 clamd」；
- 浏览器点「启动 clamd」→「启动中…」→ 约 5 秒后变为「可用：clamdscan · ClamAV 1.5.4」，
  「开始扫描」恢复可点；服务单元被条件跳过（缺 `main.cvd`）时走兜底，界面如实回显原因；
- 随后扫描 EICAR：`engine=clamdscan`、`hits=1`、无错误；审计 `av.clamd.start result:ok`；
- 停 clamd 时再调 `/av/install`：返回 `already=true` +「请调用 POST /api/v1/av/clamd/start」，
  不再触发装包。
- 验证后已停掉兜底 clamd、删除 `/run/clamav` 与临时 Web 实例/脚本，隔离区 0 条；
  `make check`（dev-122）`CHECK_EXIT=0`。

---

## 6.19 第二引擎（YARA webshell）· LMD 签名联动 · inotify 实时监控（2026-12-11）

### 6.19.1 扫描链路

一次扫描现在是 **ClamAV → YARA**（YARA 可用时），命中合并进同一份报告：

- 每条命中带 `engine`（`clamdscan`/`clamscan`/`yara`），YARA 命中的 `signature` 就是规则名；
  处置/隔离/告警/审计**全部复用原有链路**（`HandleHits` + `av.detect` 审计），没有第二套。
- 同一文件被 ClamAV 与 YARA 同时命中时**只处置一次**，后续命中在报告里标注
  「同一文件已被前一条命中处置」，不会因为文件已被搬走而报假错误。
- YARA 失败（规则编译不过、进程异常）**不影响 ClamAV 结论**：原因写进 `errors`，扫描整体仍算成功。
- 引擎可用性用 `engine_note` 说清：`off` / 未安装（auto 跳过）/ 已启用（版本 + 规则文件数）/
  编译失败（文件 + 行号）。

### 6.19.2 YARA

- 探测 `yara`（经典 CLI）与 `yr`（yara-x），**都没有就按 `scan_yara=auto` 跳过**，不报错。
- 内置规则 [webshell.yar](file:///d:/gitee/secops/secops-suite/secops/internal/av/yara_rules/webshell.yar)：
  8 条，全部要求「执行入口 + 外部输入」同时出现，避免单关键词误报——
  PHP 一句话（eval/assert + `$_POST`）、命令执行（system/shell_exec + 输入）、上传落盘
  （move_uploaded_file + `$_FILES` + 可执行后缀）、编码马（base64_decode/gzinflate + eval + 长 base64）、
  JSP Runtime.exec、ASPX Process.Start、中国菜刀特征、反弹 shell（socket + /bin/sh）。
- 自定义规则目录 `av.yara_rules_dirs`：目录里的 `*.yar`/`*.yara` 逐个加载；**编译失败会报出
  具体文件与行号**（例如 `bad.yar 第 12 行：syntax error, unexpected identifier`），
  不会只说"yara 失败了"。
- 性能取舍：经典 yara 一次只接受一个目标，所以对文件清单**按目录归并**——同目录多个文件
  只起一次进程（递归扫目录后按文件集合过滤），避免增量扫描时成百上千次 fork。

### 6.19.3 LMD 2.x 签名

`secops av lmd-update`（CLI）与 Web「更新 LMD 签名」按钮走同一个函数：

1. `maldet --update-sigs` 更新特征库；
2. 校验签名目录里确有 `.ndb/.hdb/.ldb` 文件；
3. 链接进 ClamAV 病毒库目录（`/var/lib/clamav`，或源码安装的 `/opt/clamav/share/clamav`）：
   maldet 已把同名文件放进去的**视为已加载**（同名同大小），否则建 `lmd_<name>` 软链；
4. 重载 clamd：先 `clamdscan --reload`（带 `--config-file`），失败再
   `systemctl reload-or-restart clamav-daemon|clamd@scan|clamd`；两条路都失败时返回
   `error_kind=reload` 并给出手动重启命令。

失败按原因分类：`not_installed`（没有 maldet）、`network`（解析/连接失败）、`verify`
（签名校验失败或更新后目录为空）、`link`（链接失败）、`reload`（重载失败）、`unknown`。
审计只写结论与原因，**不写 maldet 原始输出**（里面可能有镜像 URL）。

### 6.19.4 实时监控（inotify）

- 依赖 `inotify-tools` 的 `inotifywait -m -r -e close_write,create,moved_to`；
  缺依赖时状态与审计都写明「需要安装 inotify-tools」，不会静默不监控。
- 节流：同一文件的事件在 `realtime_debounce_ms`（默认 1.5s）内合并；待检队列上限
  `realtime_max_queue`（默认 512），超限**丢弃并计数**；每轮最多送检 64 个文件。
- 进程异常退出自动重启；连续 5 次失败后放慢到 30 秒一次，并把 stderr 原文（例如
  `upper limit on inotify watches`）写进状态与审计，不吞掉真实原因。
- 送检走 `Execute`（`mode=realtime`），因此隔离/告警/审计与定时扫描完全一致；
  命中文件立即隔离，不留到下一轮全盘。

### 6.19.5 状态与入口

- 管理台「扫描引擎（ClamAV / YARA / LMD）」卡片：三行分别显示状态、版本、规则/签名数量、
  最近更新时间、已链接数量与原因说明；`compile_error` 红字展示；底部一行是实时监控
  （目录数、队列、已送检、命中、丢弃，目录列表可展开）。
- `GET /api/v1/av/status` 新增 `engines`（`clamav`/`yara`/`lmd`/`summary`）与 `realtime`；
  `POST /api/v1/av/lmd/update`（`confirm=true`）+ `GET /api/v1/av/lmd/status` 走既有
  会话/CSRF/unix socket 链路，写 `av.lmd.update` 审计。
- CLI：`secops av engines`（三引擎 + 实时配置）、`secops av lmd-update [--timeout-seconds]`。
  实时监控的**运行计数只在 secopsd 里**，CLI 会提示去管理台看，不假装本地有数据。
- 管理台可在「扫描与防护 → 实时监控」直接开关与编辑监控目录，热生效、不用重启；
  见 [6.41](#641-管理台实时监控开关热启停目录校验与真机证据2026-12-15)。

### 6.19.6 dev-122 真机验证（2026-12-11）

环境：Ubuntu 24.04，ClamAV 1.5.4（clamd 手工启动），`yara 4.5.0`，`inotify-tools 3.22.6`，
`maldet 1.6.6`（51,464 条签名）。

| 场景 | 证据 |
|------|------|
| 只用 ClamAV（`scan_yara=off`/YARA 缺失） | `engine_note` 说明跳过原因；EICAR 命中 `{HEX}test.test.eicar…` |
| ClamAV + YARA | `/tmp/avtest/eicar.txt` 命中 ClamAV；`shell.php` 同时命中 `SECOPS_Webshell_PHP_Eval_Request` 与 `SECOPS_Webshell_ChinaChopper`（两条都是 YARA） |
| LMD 签名加载 | `av lmd-update` → `linked=2`（`rfxn.hdb`/`rfxn.ndb` 已在病毒库目录，直接计入已加载）；clamd 重启前后签名总数 **341,154 → 392,620（+51,466）**，与 maldet 的 51,464 条吻合，证明确实被 clamd 加载 |
| 重载路径 | clamd 对 `--reload` 回 `COMMAND UNAVAILABLE`，自动回退 `systemctl reload-or-restart clamav-daemon` → `reloaded=true`；两条都失败时错误里分别列出两次尝试与手动重启命令 |
| inotify 实时监控 | 投放 `rt2.php`（base64 编码马）→ 12s 内 `scanned=1 hits=1`、quarantine 记录引擎 `yara`、签名 `SECOPS_Webshell_PHP_Eval_Request`、`errors=0`；另一条 `rt-shell.php` 由 `clamdscan` 命中 |
| 同文件多命中 | 旧行为会因文件已被搬走报假错误；现在只处置一次，其余命中标注「已被前一条命中处置」 |
| 管理台 | 浏览器确认卡片渲染：ClamAV「可用 · clamdscan · 1.5.4」、YARA「yara 4.5.0 · 内置 8 条规则」、LMD「1.6.6 · 2 个签名文件 / 47,759 条 · 已链接 2 个进 ClamAV」、实时监控「监控 1 个目录 · 队列 0 · 已送检 0 · 命中 0 · 丢弃 0」 |

- 验证后清理：测试 webshell 全部 `purge`（隔离区回到 0），临时管理台（18443）与隧道已停，
  `av.realtime_enabled` 已恢复 `false`，手工 clamd 已停、`/var/run/clamav` 与测试文件已删。
- 未验证：maldet 2.x（官方 current 包实际是 1.6.6）；`yr`（yara-x）分支只有协议适配，
  没有真机二进制；实时监控在大规模目录（数十万文件）下的 inotify watch 上限与内存占用；
  更新失败分类中的 `network`/`verify` 分支只有单测，没有在真机上制造对应故障。

## 6.20 管理台信息架构重排（2026-12-11）

**问题**：原管理台在单页平铺 17 个区块，运行状态、待确认变更、配置项与只读记录混在一起，
首屏没有优先级，配置项和状态信息争抢注意力。

**调整**（只改 `web/index.html` 的信息架构与前端交互，后端接口与字段不变）：

- **三层页签**：`概览` / `配置` / `记录`。`概览` 默认打开，只放状态摘要和需要用户决策的项；
  `配置` 默认全部收起，展开后仍是原有表单；`记录` 放运行报告、审计、本地恶意 IP、SSH 来源等只读面板。
- **首屏**：`待确认变更` 变成常驻紧凑条（无变更时只显示一行，有变更时显示倒计时和唯一主操作）；
  `需要处理` 汇总扫描引擎、fail2ban、告警渠道、扫描计划、地理库的未就绪状态，每项只给一个
  「去处理/去配置」按钮，直接切到对应页签并展开分组；`容器暴露面建议` 仍在首屏。
- **配置分组**：`防火墙与网络`（策略、端口、docker 治理）、`扫描与防护`（扫描计划、手动扫描与隔离区、
  扫描引擎、fail2ban）、`通知与情报`（告警渠道、情报源、AI 模型接入）、`地理与账号`（GeoLite2、改密）。
  分组标题行显示一行状态提示（如「clamd 未运行」），不展开也能看到是否需要处理。
- **交互**：状态与动作一一对应（如 ClamAV 已安装但 clamd 停时主按钮为「启动 clamd」；无待确认变更时
  隐藏确认/回滚按钮）；扫描建议、刷新、查询、校验、导出等按钮统一 busy 态；长任务（安装、签名更新、
  Geo 构建、手动扫描）保留进度轮询并在原位置回显结果；窄窗口改为单列，宽表格在 `.tablewrap` 内
  横向滚动，操作列固定右侧。
- **保留**：AI 四协议表单、Geo 国家勾选、fail2ban 模板表与说明列、扫描引擎三态卡、扫描记录、
  审计过滤/导出/哈希链校验等全部控件与字段均未删改。

**验证**：dev-122 真实后端 + 临时账号（`verify.temp`，验证后已停临时实例并删除账号文件）：
概览/配置/记录三页签切换正常，四个配置分组均可展开收起，AI 协议 4 项、Geo 16 个国家勾选、
fail2ban 11 个模板、ClamAV/YARA/LMD 三态卡均在；1280 与 760 宽均无页面级横向滚动，
宽表格只在自身容器内滚动；浏览器 console 无 JS 报错。`make check` 在 dev-122 通过（gofmt/vet/test -race）。

---

## 6.21 告警渠道连通测试 + 报告接收人继承告警配置（2026-12-12）

### 6.21.1 用户看到的问题

告警渠道填完只能靠"等下一次病毒命中"来验证，配错了没人知道；报告接收人又要把告警收件人
重新抄一遍，改名单时容易漏掉其中一处。

### 6.21.2 测试邮件 / 测试 Webhook

入口在管理台「配置 → 通知与情报 → 告警渠道」，两个按钮：

- **用表单里当前的值测试**（含还没保存的），没填的项回落到已保存配置；密码留空 = 用已保存密码。
- **邮件**：真发一封主题带「测试」、带 `X-Secops-Test: 1` 的信，回显服务器问候语、
  STARTTLS 与认证状态、最终 SMTP 响应（如 `Ok: queued as …`）和耗时。
- **webhook**：真发一次 POST，载荷 `{"kind":"test","test":true,…}` 并带 `X-Secops-Test: 1`，
  回显 HTTP 状态码与响应片段（压成一行、截 240 字节）。
- **失败分类**：`config`（缺主机/收件人/发件人）、`dns`、`connect_refused`、`timeout`、
  `tls`（证书/握手，含自签与主机名不匹配）、`auth`（535 等）、`recipient_rejected`（邮箱不存在/拒收）、
  `sender_rejected`、`plaintext_refused`（25 端口或服务器不支持 STARTTLS）、`http`（非 2xx）、
  `network`、`smtp`，每类给可操作提示。
- **防刷屏**：同一通道 10 秒冷却，超频返回 429 + `Retry-After`。
- **审计**：每次真实探测写 `notify.test`，只记目标主机/端口、是否 STARTTLS/认证、耗时、状态与错误分类；
  **不记密码**，webhook 只记 `scheme://host/…`（路径与查询串常含 token）。

实现：`internal/report/probe.go` 用 `net/textproto` 手动走 SMTP 会话，是为了回显"服务器到底说了什么"——
`net/smtp` 会把中间响应吞掉。加密规则与真实投递一致：465 隐式 TLS、587 强制 STARTTLS、
25 端口必须显式 `report.allow_plain_smtp`。接口为 `POST /api/v1/settings/alert/test`（`internal/api/alertprobe.go`）。

### 6.21.3 报告接收人继承

- `report-plan.json` 里某类报告的 `recipients` 留空 = **继承 `notify.to`**（告警渠道收件人）；
  显式填写则覆盖，日报/周报/月报各自独立。
- **接收人输入框直接预填继承来的地址**（不是只留灰字提示）：用户没改过时随告警渠道刷新；
  改过就以改的为准。保存时若内容仍等于继承名单，则继续按"留空"存，之后告警收件人变了还能跟上。
- **默认通道跟随告警渠道**：告警渠道配了 SMTP，新计划的默认通道就是「落盘 + 邮件」；
  上一版留下的 v1 计划（只有落盘、没填接收人）在首次读取时一次性升级到 v2 并补 mail。
  已经保存过通道选择的计划（v2）不再被自动改动。
- `GET /api/v1/reports` 与 `POST /api/v1/reports/plan` 返回
  `effective: {recipients, inherited, mail_enabled, reason}`。接收人**与通道无关**都会解析出来，
  所以「实际发送给」永远显示真实地址；是否真的外发由 `mail_enabled` 表示，
  没勾邮件时显示「· 当前未勾「邮件」通道，只落盘不会外发」。
- **渠道与告警配置不一致时给提示而不是静默不发**：接收人有名单但没勾邮件（只落盘）、
  缺 `smtp_host`、两边都没接收人、缺发件人、25 端口未放行、缺 webhook URL 都会进 `warnings`。
  启用 mail 但接收人留空不再拦保存（否则"先填报告、后配 SMTP"的正常顺序会被卡住），
  真发不出去时由 `warnings` 和投递错误说明原因。

### 6.21.4 已验证（dev-122，2026-12-12）

`make check` 全绿（gofmt / vet / `go test -race`）。用一个临时 web 实例
（`--listen 127.0.0.1:18443 --users-file /tmp/webverify/users.json`，连同一个 secopsd，
验证后已停实例并删除账号文件）实测：

- **测试邮件**：沿用已保存的 `smtp.exmail.qq.com:587`（STARTTLS + 已认证）真发一封到
  `lijian@xunmuiot.com`，2391 ms，回显问候语 `smtp.qq.com Esmtp QQ QMail Server` 与
  `Ok: queued as`；审计 `notify.test` 只有主机/耗时/`authed=true`，无密码。
- **测试 webhook**：本地桩 `http://127.0.0.1:19090/hook?token=…`，2 ms，HTTP 200；
  界面与审计里只剩 `http://127.0.0.1:19090/…`，桩确认收到 `test:true` 与 `X-Secops-Test: 1`。
- **冷却**：紧接着再测邮件返回 HTTP 429「请 8 秒后再试」。
- **失败分类**：未监听的 `127.0.0.1:19091` → `connect_refused` + 中文提示。
- **继承**：日报勾 mail、接收人留空 → `effective.recipients=["lijian@xunmuiot.com"]`、
  `inherited=true`、无 warnings；显式填 `only-me@example.com` → `inherited=false`；
  dry-run 运行时返回 `recipients=["lijian@xunmuiot.com"]`、`recipients_inherited=true`；
  恢复为只落盘后 effective 为空。

单测（不依赖外网）：假 SMTP 覆盖成功 / 认证失败 / 收件人被拒 / 连接被拒 / 25 端口明文拒绝，
httptest 覆盖 webhook 2xx 与 502 的分类、错误片段与目标脱敏；继承判定覆盖显式优先、
留空继承、没勾邮件也解析名单、两边都空与 warnings 文案。

### 6.21.5 接收人预填与通道默认（2026-12-12 追加修复）

**现象**：0a72d1c 上线后，dev-122 的管理台上三张报告卡片接收人为空、
「实际发送给」显示（无）、「邮件」也没勾，而告警渠道明明配了 SMTP 和 `lijian@xunmuiot.com`。

**根因**（`secops report status` 与 `report-plan.json` 实测）：
`plan.version=1`、三张卡片 `channels=["file"]`。旧代码只在勾了 mail 时才解析继承名单，
于是：
1. 没勾 mail → `effective.recipients=[]`、`reason="没有邮件通道，不需要接收人"` → 界面只能显示（无）；
2. 接收人留空 → 输入框没有内容可显示，只剩灰字提示；
3. 通道默认值固定在 v1 的 `["file"]`，配好 SMTP 也不会自动勾邮件。
后端逻辑本身没算错，是"默认值 + 展示"设计没跟上。

**修复**：
- `EffectiveRecipients` 与通道解耦：只要留空且 `notify.to` 非空就解析出名单，
  另加 `mail_enabled` 表示是否真会外发；`warnings` 对"有名单但没勾邮件"明确提示只落盘。
- 计划格式升到 v2：`Ensure()` 读取时把 v1 的"只有落盘、未填接收人"计划补上 mail 并回写一次；
  新机器在 SMTP 可用时默认通道就是 `["file","mail"]`。用户显式保存过的 v2 计划不再被改。
- 前端把继承名单**直接预填**进接收人输入框；用户没动过就随告警渠道刷新（告警保存后自动重载），
  动过则保留；保存时若仍等于继承名单就按留空提交，避免把名单固化。
- 「实际发送给」展示真实地址，并注明来源与是否外发；「立即发送」的确认框同样列出实际名单，
  没勾邮件时额外提示这次只落盘。

**dev-122 实测**：
- `sudo secops report status`：`plan.version=2`，三类报告 `channels=["file","mail"]`，
  `effective.recipients=["lijian@xunmuiot.com"]`、`inherited=true`、`mail_enabled=true`。
- 浏览器（临时实例 + 临时账号，验证后已停并删除账号文件）：登录后「记录 → 运行报告」三张卡片
  接收人输入框均为 `lijian@xunmuiot.com`，「邮件」已勾选，灰字显示
  「实际发送给：lijian@xunmuiot.com（继承告警渠道接收人）」。
- `make check` 全绿（gofmt / vet / `go test -race`）。

### 6.21.6 Webhook 格式兼容（群机器人）

**怎么拿到 URL**（都在群设置里，不是 secops 生成的）：

| 平台 | 路径 | 备注 |
|---|---|---|
| 企业微信群机器人 | 群聊右上角 → 群机器人 → 添加机器人 → 复制 Webhook 地址 | 形如 `https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…`；可设"自定义关键词" |
| 钉钉群机器人 | 群设置 → 智能群助手 → 添加机器人 → 自定义 → 复制 Webhook | 形如 `https://oapi.dingtalk.com/robot/send?access_token=…`；安全设置选"关键词"或"加签" |
| 飞书自定义机器人 | 群设置 → 群机器人 → 添加机器人 → 自定义机器人 → 复制 Webhook 地址 | 形如 `https://open.feishu.cn/open-apis/bot/v2/hook/…`；可开签名校验 |
| Slack | api.slack.com/apps → Incoming Webhooks → Add New Webhook | 形如 `https://hooks.slack.com/services/…` |
| 自建端点 | 你自己的 HTTP 服务 | 接收 secops 的通用 JSON，见下 |

**格式怎么选**：管理台「通知与情报 → 告警渠道」的「Webhook 格式」下拉框。

- `通用 JSON（自建端点）`：`{"kind":"daily","window":…,"subject":"…","markdown":"…","sent_at":"…"}`
  （测试时多一个 `"test":true`），与旧版本完全一致，已有自建端点不用改。
  响应体里的 `errcode`/`errno`/`code` 非 0、`ok`/`success` 为 false、`error` 非空时，
  同样判为拒收——地址填成群机器人却选通用格式时不会再误报"连通"。
- **格式会按 URL 域名自动预选**：`qyapi.weixin.qq.com` → 企业微信、`oapi.dingtalk.com` → 钉钉、
  `open.feishu.cn`/`open.larksuite.com` → 飞书、`hooks.slack.com` → Slack。
  手选了与域名不符的格式时，点「测试 Webhook」先弹提示确认，不直接报错；
  已保存的地址与格式不一致时在告警卡片顶部给出改选建议。
- `企业微信群机器人`：`{"msgtype":"text","text":{"content":"…"}}`。
- `钉钉群机器人`：`{"msgtype":"text","text":{"content":"…"}}`。
  - 关键词模式：正文必须含安全设置里的词，**默认 `secops`**（报告标题自带）；不会命中时程序自动把关键词补在正文最前面。
  - 加签模式：把 `SEC…` 密钥填进「钉钉加签密钥」，程序按
    `sign = base64(HMAC-SHA256(secret, timestamp+"\n"+secret))` 自动追加 `timestamp`/`sign`。
- `飞书自定义机器人`：`{"msg_type":"text","content":{"text":"…"}}`。
- `Slack Incoming Webhook`：`{"text":"…"}`。

**同一套组装逻辑同时用于真实告警投递与「测试 Webhook」**：测试也按所选格式发，
并回显格式、HTTP 状态与响应片段；群机器人常见的「HTTP 200 + errcode 拒收」
（关键词不命中、加签错误、频率超限）会被解析成失败，不再显示"已连通"。
钉钉加签密钥与 SMTP 密码同级：只写 0600 的 `runtime-settings.json`，
接口只回 `has_webhook_secret`，审计只记 `webhook_secret_set`。

**dev-122 实测**（本地桩逐个格式，验证后已停实例、删脚本，并把告警设置恢复原样：
`channels=["mail"]`、webhook 清空、格式回 `generic`）：

- 企业微信收到 `msgtype=text`、`text.content` 带标题与测试标识；
  飞书收到 `msg_type=text`、`content.text`；Slack 只有 `text`；通用格式带 `test:true`。
- 钉钉关键词：关键词填 `巡检` 时正文被补上 `巡检`、桩返回 `errcode=0`；
  桩要求 `巡检` 而正文没有时，返回 `errcode=310000 keywords not in content`，
  界面/接口如实报「钉钉群机器人 拒收」。
- 钉钉加签：桩收到 `access_token` + `timestamp` + `sign`；清空密钥后桩返回
  `errcode=310000 sign not match`，同样报失败。
- 设置接口回 `webhook_format`/`webhook_keyword`/`has_webhook_secret`，
  不出现密钥明文；审计里 `grep SECtestsecret` 为 0 条。
- `make check` 全绿；单测逐格式断言字段名（`msgtype`/`msg_type`/`text`/`content.text`）、
  关键词补全、加签算法与平台 errcode 解析。

### 6.21.7 通用格式也识别平台错误 + 按域名预选（2026-12-12 追加）

**现场**：真实企业微信群机器人地址配好了，但格式仍是「通用 JSON」。测试显示
「连通 · HTTP 200 · 5324 ms · 响应 {"errcode":40058,"errmsg":"Warning: wrong json format…"}」——
HTTP 200 掩盖了平台拒收。

**修复**：
- `WebhookAPIError` 对通用格式也解析 `errcode`/`errno`/`code` 非 0、`ok`/`success` 为 false、
  `error` 非空；只有响应里没有任何错误字段（或不是 JSON）时才按 HTTP 状态判连通。
  真实告警投递（`SendWebhook`）与「测试 Webhook」共用该判断，平台拒收不再当成功。
- `SuggestWebhookFormat` 按域名推荐格式：企业微信 / 钉钉 / 飞书（含 `open.larksuite.com`）/ Slack；
  探测结果与 `GET /api/v1/settings/alert` 都回 `suggested_format`，
  前端在 URL 填完后自动预选，手选与域名不符时点测试先弹确认提示，
  已保存地址与格式不一致时在卡片顶部提示改选。
- 单测：通用格式 errcode 非 0 / errno / code / ok=false / success=false / error 对象判失败，
  `code=0`、`ok=true`、无错误字段、非 JSON、空响应判成功；四种域名识别与未知域名；
  通用格式被 errcode 拒收时探测与 `SendWebhook` 都返回错误。

**dev-122 用真实企业微信地址复测**（临时实例 + 临时账号，验证后已停实例、删账号文件）：

- `generic`：HTTP 200 + `errcode=40058` → 接口返回 `ok:false`、`error_kind:"http"`、
  `suggested_format:"wecom"`，错误里带平台原文，不再显示「连通」。
- `wecom`：同一地址返回 `errcode=0`，203 ms，真发出一条测试消息。
- 已把该地址的保存格式从 `generic` 改为 `wecom`（域名与格式一致，避免继续失败）。
- `make check` 全绿（gofmt / vet / `go test -race`）。

### 6.21.8 「立即发送」没反应与 SMTP 握手挂起（2026-12-12 追加）

**现象**：日报卡片点「立即发送」没有反应。

**根因（API 与浏览器实测）**：
1. 同一窗口已经发过，`report.Run` 按幂等返回 `skipped`；前端把"未发送：这一期已发过"写进卡片后，
   紧接着 `loadReports()` 刷新又把它覆盖成"最近一次"，于是看起来什么都没发生。
2. 手工发送没有禁用按钮、没有进行中提示；而 SMTP 走 TLS 1.3 时，
   QQ 企业邮（`smtp.exmail.qq.com`）对 Go 的 ClientHello 不响应，请求会卡到内核超时（实测 2 分钟）。
3. 卡片只显示"最近一次"，没有说明报告未启用、或告警渠道已配 SMTP/webhook 但报告没勾对应通道。

**修复**：
- 「立即发送」改为 `force:true`：手工点击就是要真发，不再被"这一期已发过"或 `report.enabled=false` 挡住；
  确认框明确写"同一期已发过也会重发、这是真外发"。
- 点击后按钮立即置灰显示「发送中…」，结束后恢复；结果按通道回显，例如
  `已发往：落盘 ✓（已归档，未外发） / 邮件 ✓（1 个接收人） / webhook ✗ errcode=… `，
  并且**在刷新之后**再写一次，不会被"最近一次"覆盖。三类报告共用同一逻辑。
- `Status` 新增 `hints`：未启用、告警渠道已配 SMTP 但没勾「邮件」、已配 webhook 但没勾「webhook」，
  都直接显示在卡片上（未启用时不再沉默）。
- SMTP 兼容与超时：STARTTLS/465 显式锁 **TLS 1.2**（1.3 握手会挂住部分服务器），
  Dial 20s、整段会话 90s 封顶；不再出现 2 分钟无响应。

**dev-122 实测**（临时实例 + 临时账号，验证后已停实例、删账号文件、计划恢复为 `["file","mail"]`）：

- 浏览器：日报点「立即发送」→ confirm → 卡片底部显示「已发往：落盘 ✓（已归档，未外发） 窗口 2026-12-11」，
  刷新后仍保留；卡片上能看到未启用、没勾邮件、没勾 webhook 三条提示。
- `daily` 勾 `file+mail+webhook`：`webhook:"ok"`（真实企业微信群机器人）、`file:"ok"`，
  邮件当时因 TLS 1.3 握手失败为 `partial`；定位后锁 TLS 1.2。
- 修 TLS 后：邮件探测 `ok:true`、`authed:true`、`Ok: queued as`、2087 ms；
  `daily` 勾 `file+mail` 投递 `result:"ok"`、`mail:"ok（1 个接收人）"`、耗时 2.4 s，邮件与落盘均成功。
- 周报、月报分别以 `file` 通道跑通（`result:"ok"`）。
- `make check` 全绿（gofmt / vet / `go test -race`）。

---

## 6.22 管理台顶栏与待确认卡片排版修复（2026-12-12）

**问题**：约 900px 首屏下，顶栏 `后端：nft / 管理器 ufw` 的 `ufw` 被挤到第二行；
`待确认变更` 的 `状态` 与值之间出现 130px 空白，窄窗口下看起来像值另起一行。

**根因**：
- `#backend` 误用了 `.kv`（`display:grid; grid-template-columns:130px minmax(0,1fr)`）。
  纯文本被放进 130px 的首列，文本在列内换行，`ufw` 就掉到第二行。
- `#readiness-count` / `#sugcount` / `#dkcount` 同样误用 `.kv`，短文本暂时没露馅，但同属隐患。
- `#pending` 使用通用 `.kv` 的 130px 标签列，标签与值之间空出 130px，视觉上像被拆成两行。

**修复**：
- 新增 `.meta`（`color:var(--muted); white-space:nowrap`），顶栏后端与三个计数改为 `.meta`；
  窄窗口由 header 的 `flex-wrap` 整体换行，不在词中间断。
- `#pending` 标签列改为 `max-content`，值列 `minmax(0,1fr)`，`状态` 与值紧邻同一行。
- 扫描引擎内部的 `96px 1fr` 改为 `96px minmax(0,1fr)`，长文本不撑破卡片。
- 全局排查：已无“只有文本子节点却带 `.kv`”的元素；宽表格仍在 `.tablewrap` 内滚动。

**验证**（dev-122 临时实例 + 临时账号，验证后已停实例、删账号文件）：
- 1280 / 960 / 760 三档截图：顶栏后端一行、`状态` 与值同一行，无单字掉行；
  `document.body.scrollWidth` 均小于视口，无页面级横向滚动；浏览器 console 无 JS 报错。
- `make check` 全绿（gofmt / vet / `go test -race`）。

---

## 6.23 概览计数器明细不再被定时刷新重置（2026-12-12）

**问题**：概览「运行状态 → 计数器」点开后约 1 秒自动收起。

**根因**：`loadStatus` 每 2 秒执行一次，`kv()` 重建 `#status` 的 `innerHTML`，
其中的 `<details>` 节点被替换，`open` 状态随之丢失。

**修复**：
- 计数器明细拆成稳定的 `#status-counters` 节点，`loadStatus` 只更新 summary 与 `<pre>` 文本；
  JSON 未变化时不写 DOM，变化时先记录 `scrollTop` 再恢复，展开态与阅读位置都不动。
- `kv()` 仅在生成的 HTML 变化时才写 `innerHTML`，减少无意义重绘。
- 动态明细统一加 `data-key`，重绘前 `captureOpenDetails`、重绘后 `restoreOpenDetails`，
  覆盖扫描任务的「展开其余 N 条细节」和实时监控的「监控目录」。
- 配置分组 `<details>` 为静态节点，验证跨刷新保持展开。

**验证**（dev-122 临时实例 + 临时账号，验证后已停实例、删账号文件）：
- 点开计数器后等待 5.6 秒（≥2 个刷新周期）：仍展开、节点未替换、`pre.scrollTop` 保持 60；
  手动写入过期文本后，下一轮刷新恢复为后端 JSON，证明内容仍在更新。
- 配置分组展开后等待 5.2 秒仍保持展开；概览/配置/记录三页签切换正常。
- 1280 / 960 截图：明细展开布局正常，无页面级横向滚动；console 无 error/assert。
- `make check` 全绿（gofmt / vet / `go test -race`）。

---

## 6.24 漏扫/爬虫识别加固 A 批：指纹、名单、ignoreip、影子期（2026-12-14）

### 6.24.1 先修掉的坑

- `nginx-secops-scan` 的注释列了 `.sql/.bak/.old/.swp/.zip/.tar.gz`，正则里**一个都没有**；
  `/.git/` 只匹配 `config`，扫描器最常探的 `HEAD`、`index`、`logs/` 全部漏掉。
- `nginx-secops-badbot` 的 UA 正则大小写敏感，且把 `python-requests`、`Go-http-client`
  也纳入真封——监控探针常用这两个 UA，真封起来先死的是自己的探针。
- nginx 的 `$secops_badbot` map 与 fail2ban filter 各维护一份，map 缺 `Go-http-client`，
  两边必然漂移。
- 所有模板都没有 `ignoreip`，等于沿用 fail2ban 默认的 `127.0.0.1/8`：内网探针、跳板机、网关
  都在封禁射程内。
- 部署文档把 `action_mwl` 当成"影子期只记录不封"，**它照样真封**（只是多写 log、发邮件）。
- `deploy/fail2ban/filter.d/*.conf` 与 `internal/f2b.Filters()` 是两份硬编码，没有任何约束；
  dryrun 在装机那份上做，管理台写的却是另一份。
- 文档没提两个"封了也不知道封了谁/为什么没生效"的坑：CDN 回源 IP、iptables legacy 后端。

### 6.24.2 本次改动

**指纹（A1/A2）**
- 扩展名指纹补全：`.sql/.bak/.old/.swp/.zip/.tar.gz`，仍只匹配 4xx/5xx——正常 200 的
  `.zip` 下载、404 的 `report.pdf` 都不会命中。
- `.git` 从 `config` 扩到 `config|HEAD|index|logs/`。

**UA 名单（A3）**
- `failregex` 加 `(?i)`，`Nuclei`/`Xray`/`WPScan` 等大小写变体一并命中。
- 名单与 `deploy/nginx/secops-anti-scan.conf` 的 `$secops_badbot` map 对齐，map 补
  `Go-http-client`；`python-requests`/`Go-http-client` 只留在 map 做观测，**不进封禁规则**。
  两边名单由单测强制一致（方向、大小写都校验）。

**ignoreip（A4）**
- `f2b.Params` 新增 `IgnoreIP`，jail 模板渲染 `ignoreip = ...`；默认
  `127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10`
  （回环 + 私网），渲染时为空也回落到默认值。
- 校验逐个 token 必须是 IP 或 CIDR，挡住把 `;`、换行带进 jail 配置的注入写法。
- CLI `f2b render --ignoreip`、API `ignoreip`、管理台启用 `nginx-secops-badbot` 时强制弹窗填写；
  该模板**不预填**默认值，空着启用直接 400，避免"显式确认"形同虚设。

**影子期（A5）**
- 新增 `--shadow`（CLI）/`shadow`（API）/「影子期」勾选（管理台），落盘为
  `banaction = dummy`——这才是只记录不封；部署文档同步改正，并写明观察 24h 后再换回
  `nftables-multiport`。

**一致性（A6）**
- 新单测逐字节比对 `deploy/fail2ban/filter.d/*.conf` 与 `Filters()`，并检查没有只存在于
  一边的文件。

**real_ip 与 iptables 后端（A7/A8）**
- `f2b.DetectRealIP` 扫描 `/etc/nginx/{nginx.conf,conf.d,sites-enabled}`，判断
  `set_real_ip_from`/`real_ip_header` 是否成对配置；管理台 fail2ban 区在"有 nginx 但没配"
  时显示黄条：站点前面有 CDN 时，fail2ban 看到的是回源 IP，一按阈值封的是整个 CDN。
- `fw.Probe` 新增 `iptables_kind`（legacy/nft），legacy 时给出"`nftables-multiport` 的规则在
  nft 表 `f2b-*`，`iptables -L -n` 看不到、要用 `nft list ruleset`，且与 `inet secops` 互不覆盖"
  的警告；legacy 且没有 `nft` 命令时升级为"该 banaction 会静默失效"。
- 顺手修 CLI：Go 的 `flag` 遇到第一个位置参数就停止解析，文档里
  `f2b render <模板名> --out F` 实际一直报用法错误；现在模板名放在 flag 前后都能用。

### 6.24.3 已验证（dev-122，2026-12-14）

- `make check` 全绿（gofmt / vet / `go test -race ./...`）。
- `fail2ban-regex`（dev-122 为 Fail2Ban v1.0.2）在按 `log_format secops` 手写的样本上回放：
  - scan：9 行命中 6（`/.env`、`/.git/HEAD`、`/.git/logs/HEAD`、`db.sql`、`site.tar.gz`、
    `index.php.swp`），3 行不命中（200 的 API、404 的 `report.pdf`、200 的 `data.zip`）；
  - badbot：4 行命中 1（`Nuclei/v3.0`），`python-requests`、`Go-http-client`、正常 200 均不命中；
  - trap：2 行命中 1。
- `secops f2b render`：默认 ignoreip 正确；`--shadow` 输出 `banaction = dummy`；
  `--ignoreip '127.0.0.1/8 ::1 10.8.0.0/16'` 原样落盘；非法值 `1.2.3.4; rm -rf /` 退出码 1。
- `secops f2b filter --all --dir` 与 `deploy/fail2ban/filter.d` 逐字节一致；
  `deploy/install.sh` 铺到 `/etc/fail2ban/filter.d` 后再 diff 仍一致。
- 管理台（临时实例 + 临时账号，验证后实例与账号已删除）：
  - `/api/v1/f2b/status` 返回 `real_ip: {checked:true, configured:false, ...}` 并带 CDN 警告；
  - badbot `dry_run` 不带 ignoreip → 400，错误信息直接给出建议值；
  - 带 `ignoreip` + `shadow` 的预览为 `banaction = dummy` + 自定义 ignoreip。
- 真机 apply：影子期启用 `nginx-secops-scan` → `fail2ban-client -t` OK、`reload` 成功、
  `Jail list` 出现该 jail；停用后从 `Jail list` 消失。测试临时创建的
  `/var/log/nginx/access.secops.log` 与临时实例均已还原。

**未验证 / 边界**：未在真实 CDN 后面跑过；`real_ip` 只做"有没有这两条指令"的静态检测，
不校验网段是否写对；legacy 分支只按 `iptables --version` 文本判断（dev-122 为
`iptables v1.8.10 (nf_tables)`，未触发该警告）。B 批（unban、dryrun 闸门、fail2ban.log 命中展示）
与 C 批（access log 流式聚合、rDNS 正反查）另开章节。

---

## 6.25 漏扫/爬虫识别加固 B 批：启用闸门、解封、命中回放（2026-12-14）

### 6.25.1 问题

- 模板「启用」以前只写文件 + reload，不管规则在真实日志上有没有命中：命中 0 条的规则
  上线后永远不封，却让人以为已经在防护。
- 封禁只能看不能解：误封探针/爬虫要上服务器手敲 `fail2ban-client`。
- `fail2ban.log` 里谁被什么时候封过没人能看见，管理台只有"当前封禁"列表。
- 安装自检只说"服务在跑、`-t` 通过"，不确认封禁规则最终落到哪个表。
- 11 个模板里只有 3 条自建规则显式写了 `nftables-multiport`，其余走发行版默认，
  可能出现"一半规则在 nft、一半在 iptables"。

### 6.25.2 改动

**启用前闸门（B9）**
- 启用（`enabled=true`）前用 `fail2ban-regex` 回放日志末尾 2 MiB（`f2b.DryRunTail`，
  避免整份大日志把管理台卡几分钟）：命中 0 条 → 400 拒绝；回放失败（日志不存在/无权限）
  也拒绝，并写审计（`stage=dryrun`）。
- 预览（`dry_run`）同时返回 `regex: {matched, missed}`，页面预览框第一行显示回放命中数。
- 回放用的自建 filter 先写 `/tmp` 临时文件、返回前删除，不落 `/etc/fail2ban`。

**解封（B10）**
- `POST /api/v1/f2b/unban {jail, ip, confirm}` → `fail2ban-client set <jail> unbanip <ip>`；
  jail 名与 IP 都严格校验（挡命令行注入），审计写 `f2b.unban`。
- CLI `secops f2b unban <jail> <ip> --yes`；不带 `--yes` 只打印将执行的命令。
- 管理台「运行状态」里每个封禁 IP 变成「IP 解封」按钮，点击后自动刷新。

**nft 表自检（B11）**
- 11 个模板全部显式 `banaction = nftables-multiport`；安装结果新增 `f2b_nft_tables`
  （`nft list tables` 里的 `f2b-*`），页面安装摘要显示个数。
- 空列表只说明"还没有发生封禁"，安装结果里写成提示而不是失败。
- 与 `inet secops` 的关系：fail2ban 用 `table inet f2b-table`，secops 用自己的 `inet secops`，
  互不 flush、互不覆盖。

**最近命中（B12）**
- `f2b.RecentBans`：读 `fail2ban.log` 末尾 1 MiB，解析 `NOTICE [jail] Ban <ip>`
  （含 `Restore Ban`），返回时间/jail/IP；IPv4 脱敏为 `a.b.c.x`，IPv6 只留前两段。
- 页面新增「最近命中（IP 已脱敏）」表格；日志读不到只显示错误文案，不影响其他状态。
- 新配置项 `f2b.log_path`（默认 `/var/log/fail2ban.log`）。

### 6.25.3 已验证（dev-122，2026-12-14）

- `make check` 全绿（gofmt / vet / `go test -race ./...`）。
- 启用闸门：日志不存在时启用 `nginx-secops-scan` → 400 + 「启用前回放失败…no such file」；
  写入 3 行样本（2 条命中）后预览返回 `matched=2, missed=1`，再启用 → `-t` 通过、reload 成功、
  `Jail list` 出现；停用后消失。
- 解封：手工 `fail2ban-client set sshd banip 203.0.113.250` 后调 API → 200，
  `Banned IP list` 变空；CLI 不带 `--yes` 只打印命令。
- 最近命中：真实 `fail2ban.log` 解析出 `{"time":"2026-12-14 15:10:22","jail":"sshd","ip":"203.0.113.x"}`；
  `nft list tables` 检测到 `table inet f2b-table`。
- 浏览器（临时实例 + 临时账号 + 本地隧道，验证后已停实例、删账号）：影子期勾选框可见；
  「最近命中」两行均为 `203.0.113.x`；sshd 行的「203.0.113.251 解封」点击后封禁数 1→0、
  按钮变「（无）」，无 JS 报错。
- 期间发现并修复：`fail2ban.log` 前缀会用空格把模块名补齐（`fail2ban.actions        [3472]:`），
  原正则写死单空格导致一条都解析不到；改为 `\s+` 并补了带真实空格的样本单测。

**未验证 / 边界**：解封只对 `fail2ban-client` 可用的环境生效；`Restore Ban` 在服务重启后可能
重复计入「最近命中」（按日志行计、不去重）；未在 firewalld 环境验证 nft 表自检。

---

## 6.26 漏扫/爬虫识别 C 批 MVP：access log 聚合 + rDNS 正反查（2026-12-14）

目标：把"疑似扫描/机器节奏"从 access log 里挖出来，并回答"这个自称爬虫的 IP 到底是不是"。
本批**只产出事件与结论，不写防火墙、不调用 fail2ban**——封禁仍由 B 批的 jail 决定。

### 6.26.1 C13：流式聚合器（`internal/scanwatch`）

```bash
secops scanwatch --log /var/log/nginx/access.secops.log --state /var/lib/secops/sw.offset.json
secops scanwatch --log /var/log/nginx/access.secops.log --state ... --follow   # 常驻，5s 轮询
```

判定规则：
- **疑似扫描**：5 分钟滑窗内同一 IP 请求总量 >30，且 4xx+5xx 占比 >80%；
  事件带 2xx/3xx/4xx/5xx 计数与占比，便于人工复核（扫描器通常是 30 秒内几十个 404）。
- **机器节奏**：相邻请求间隔的变异系数 CV ≤0.25（样本 ≥8）；同时输出分桶香农熵。
  CV=0 表示完全等间隔，人不会这样点页面；但健康检查/监控探测也会命中，所以同样只产出事件。
- 同 IP 同类型事件有 30 分钟静默期，避免刷屏；状态表上限 5 万 IP，超出淘汰最久未活动的。

可靠性：
- offset 持久化到 JSON 状态文件（原子写），重启不重复读；
- 日志轮转两种都处理：文件变小（copytruncate）与 inode 变化（rename + 新建）都从头读；
- 只取完整行，末尾半行留到下一轮拼接；单轮最多读 8 MiB，异常超长行直接丢弃；
- 解析失败的行（多行日志、错误行）静默跳过，不中断。

### 6.26.2 C14：rDNS 正反查（`internal/rdns`）

```bash
secops rdns 66.249.66.1 --ua "Googlebot/2.1"
secops scanwatch --log ... --follow --rdns     # 事件附带 rdns 结论与 trust
```

算法：PTR 反查 → 必须命中官方后缀白名单（`.googlebot.com.`、`.google.com.`、
`search.msn.com.`、`*.baidu.com.`）→ 再正查该 PTR，结果必须包含原 IP，才算 `verified`。
近似域名（如 `evilgooglebot.com.`）不会因为字符串包含 `googlebot` 而通过。

- 超时 2 秒；正向缓存 1 小时，失败/不匹配负缓存 5 分钟；缓存上限 4096 条。
- 信任等级：`verified` / `mismatch`（UA 声称是爬虫但对不上）/ `unknown`。
- **mismatch 只降权，不直接封禁**：UA 可伪造，善意爬虫也会触发阈值，策略留给上层。

### 6.26.3 已验证（2026-12-14）

- 单测（新增 `internal/scanwatch`、`internal/rdns`）：
  - 阈值边界：31 条 404 触发、恰好 30 条不触发、4xx 占比低不触发；
  - 滑窗修剪（10 分钟前的旧请求不会累计）、同类型事件静默期；
  - 节奏：固定 500ms 间隔触发、人类式不规则间隔不触发；
  - Tailer：增量读取、半行拼接、offset 持久化、truncate 与 rename 轮转；
  - rDNS：真实 Googlebot 形态验证通过、伪造 PTR、近似域名不通过、超时降级、负缓存、UA 声明识别。
- dev-122：40 行 1 秒间隔样本 → 先 `rhythm` 后 `scan`（总量到 31 时）；
  同一命令再跑一次无输出（offset 生效）；追加 35 行后再次产出 `scan`；
  `--rdns` 对 TEST-NET 地址反查失败时输出 `trust=unknown` 且退出码 0。
- 本地真实 DNS：`66.249.66.1` + Googlebot UA → `verified`（PTR `crawl-66-249-66-1.googlebot.com.`，
  正查含原 IP）；`8.8.8.8` + Googlebot UA → `mismatch`；`8.8.8.8` + 普通 UA → `unknown`。
- `make check` 全绿。

### 6.26.4 MVP 边界（明确不做/未做）

- 聚合状态在内存：`--follow` 常驻时滑窗才连续；一次性运行只覆盖本次读到的日志段
  （offset 持久化保证"不重复读"，不保证"跨进程窗口"）。
- 尚未接入 daemon、告警通道与管理台页面；事件只写 stdout（每行一个 JSON）。
  需要常驻时先用 systemd/supervisor 跑 `--follow`，输出接日志采集。
  （**6.27 已接入**：随 secopsd 常驻、审计 + 告警通道 + 管理台面板，并补上跨进程窗口与 `.gz`。）
- 只支持 nginx `log_format secops` 或 combined 单行格式；`*.gz` 归档日志不读。
- rDNS 需要出站 DNS：dev-122 出站 DNS 受限，实测降级为 `unknown`（不阻塞、不报错）；
  真实爬虫验证路径由本地真实 DNS 与单测覆盖。
- CDN/反代未还原真实 IP 时，这里聚合同样看到回源地址（与 6.24 的 `real_ip` 警告同一前提）。
- mismatch 目前只标注，不参与阈值调整；"是否据此放宽/收紧"留给后续批次。

---

## 6.27 漏扫/爬虫识别 C 批转常驻：scanwatch 进 secopsd（2026-12-14）

目标：把 6.26 的 CLI MVP 接成**随 secopsd 启动的常驻机制**。红线不变：
只读日志、只产出可疑事件与审计/告警，**不写防火墙、不调 fail2ban、不接管默认策略**。

### 6.27.1 配置：`config.json` 默认值 + 运行期覆盖

`config.json` 新增 `scanwatch` 段（出厂默认值，老配置文件缺失时按零值补齐）：

| 字段 | 默认 | 说明 |
|---|---|---|
| `enabled` | `false` | 常驻采集开关。默认关：被扫是常态，先让人确认日志路径再开 |
| `logs` | `["/var/log/nginx/access.secops.log"]` | 日志源，可多个（最多 8 个，必须绝对路径、去重） |
| `log_format` | `secops` | 只作声明（`secops`/`combined`），两种共用同一解析器 |
| `poll_seconds` | `10` | 增量读取间隔（1..120） |
| `window_seconds` | `300` | 滑窗长度（30..3600） |
| `min_requests` | `30` | 窗口内请求总量下限（严格大于） |
| `error_ratio` | `0.8` | 4xx+5xx 占比下限（严格大于，(0.05, 1]） |
| `rhythm_cv` | `0.25` | 请求间隔变异系数上限（(0, 1]） |
| `cooldown_minutes` | `30` | 同 IP 同类事件静默期（1..1440） |
| `rdns` | `false` | 事件 IP 做正反查（只标注 trust） |
| `read_gzip` | `false` | 顺带读取已轮转的 `<log>.N.gz` |

管理台保存只写数据目录的 `runtime-settings.json`（0600），不改 `config.json`；
daemon 每轮从内存配置取参数，**保存后最多一个轮询间隔生效**，不需要重启。
阈值/日志源变化时，watcher 用内存快照重建——改配置不会清空当前窗口统计。

### 6.27.2 常驻与跨进程状态

`secopsd` 启动即拉起 `scanwatch.Watch`（未启用时 10 秒空转，等管理台打开开关）。

数据目录下四个文件（都含原始 IP，固定 0600）：

| 文件 | 写入方 | 内容 |
|---|---|---|
| `scanwatch-state.json` | daemon | 滑窗快照（每 IP 样本 + 静默期时间戳），有事件立刻写，否则每 60 秒 |
| `scanwatch-events.json` | daemon | 近期事件环形缓冲（最近 300 条 + 累计计数） |
| `scanwatch-ignored.json` | 管理台/CLI | 忽略名单，daemon 每轮重读，点完立刻生效 |
| `scanwatch-status.json` | daemon | 每个日志源的 offset/大小/行数/错误、在册 IP 数、累计解析与跳过行数 |

- **offset 续读**：每个日志源一份 `scanwatch-offset-<sha1>.json`，多日志源互不干扰；
  truncate（文件变小）与 rename（inode 变化）都从头读，只取完整行。
- **跨进程窗口**：重启后 `Restore` 快照，窗口内的请求量与静默期都续上，
  不会因为升级/重启把正在扫描的 IP 归零重报。
- **`.gz`**：`read_gzip=true` 时扫描 `<log>.N.gz`（只认 `<log>.` + 数字开头 + `.gz`），
  用"大小+mtime"标记已读版本，每轮最多 3 个文件、每个最多解压 8 MiB；
  读失败或半写不标记，下一轮重试，不阻塞主日志。

### 6.27.3 事件 → 审计 + 告警 + 抑制

每条事件写审计 `scanwatch.detect`，**Target 与 IP 一律脱敏到网段**（`203.0.113.0/24`），
detail 含类型、2xx/3xx/4xx/5xx 计数、4xx 占比、窗口起止、CV/样本数、UA（截断 120 字）、trust。

告警沿用既有通道（`av.AlertChannels` 选 webhook/mail，`report.Deliver` 发送）：
一轮事件合成一条，主题 `[secops] 可疑扫描告警：<host> 检出 N 个来源`，正文含
"只通报、未写防火墙、加白要走 60 秒确认"的说明与逐条表格。审计 `scanwatch.alert` 记录结果：
**发送失败只记 error 审计，不重试、不影响采集**；没有配置通道时记 `skip` 并说明原因。

抑制：同 IP 同类型 30 分钟静默期（跨重启保留）；忽略名单只影响本机告警，不改任何策略。

### 6.27.4 管理台与 CLI

- **概览 → 需要处理**：新增「近期可疑 IP（scanwatch）」，每行显示时间、类型
  （疑似扫描/机器节奏）、请求量、4xx/5xx 占比、CV、rDNS 三态（verified/mismatch/unknown/未开启），
  右侧「忽略 / 恢复」与「加白名单」。**加白名单走既有 `/api/v1/fw/policy/entries`，
  照旧进入 60 秒确认窗口，页面不直接执行 nft。**
- **配置 → 扫描与防护 → 可疑扫描**：采集（开关/多日志路径/`.gz`/rDNS/轮询）与阈值两组表单、
  保存按钮、运行态（每个日志源 offset、读了多少行、错误）、忽略名单列表；
  另有三条"开了却没效果"的提示：没有告警通道、daemon 未在采集、日志路径不存在。
- **CLI**（与 daemon 共用上述落盘文件，不另存一份状态）：
  ```bash
  sudo secops scanwatch status          # 配置 + 运行态 + 各源进度 + 事件总数/忽略数
  sudo secops scanwatch list -n 20      # 最近事件（含脱敏 IP、CV、trust、ignored）
  sudo secops scanwatch list --all      # 连已忽略的一起看
  ```
  手工回放仍是 `secops scanwatch --log ... [--follow]`（行为与 6.26 一致）。

### 6.27.5 已验证（dev-122，2026-12-14）

- `make check` 全绿（新增 `TestStateSnapshotRestore`、`TestCooldownSurvivesRestart`、
  `TestTailerRotatedGzip`、`TestEventStoreRingAndIgnore`、`TestOffsetPathDistinct`、
  `TestScanWatchDefaults/Validation`、`TestRuntimeSettingsScanWatchApply`）。
- 端到端（真 secopsd + 合成 access log，TEST-NET-3 地址）：
  - 35 行 1 秒间隔、6 条 200 + 29 条 404：第 9 行产出 `rhythm`（CV=0），
    第 31 行产出 `scan`（31 条里 25 条 4xx，占比 80.6%）；三个 IP 各 2 条，共 6 条事件；
  - 审计出现 6 条 `scanwatch.detect`（Target=`203.0.113.0/24`）与 2 条 `scanwatch.alert ok`；
    本地 webhook 桩收到 2 条告警（Markdown 表格、IP 脱敏、含"未写防火墙"提示）；
  - `secops scanwatch status/list` 显示的 offset（4269 字节）与事件列表和面板一致；
  - **重启续读**：追加 3 行 → `systemctl restart secopsd` → offset 直接到文件末尾、
    只解析这 3 行，`tracked_ips=3`（窗口恢复）、事件仍为 6 条（静默期跨重启生效）；
  - **多日志源**：第二个日志源 35 行 → 单独产出 `rhythm`+`scan`，两个 offset 文件互不影响；
  - **`.gz`**：写入 `access.secops.log.1.gz`（35 行）→ 产出 `rhythm`+`scan` 且只消费一次；
  - **忽略名单**：POST 忽略后事件标记 `ignored=true`，取消后恢复；
  - **管理台**：浏览器登录实测「需要处理 → 近期可疑 IP」列出 6 条待处理
    （如 `疑似扫描 · 203.0.113.88 · 请求 31 · 4xx/5xx 87%`），每条有「忽略/加白名单」；
    配置页「可疑扫描」显示"采集中"、日志路径与开关均正确回填。
- 验证后已还原：临时管理台账号、`runtime-settings.json`、测试日志、`scanwatch-*.json`
  全部清理，开关回到 `false`；未对任何策略/防火墙表做改动。

### 6.27.6 未验证 / 边界（如实记录）

- **规模未压测**：`.gz` 只验证了 35 行小文件；真实 nginx 每天数百 MB、轮转多个
  `access.log.N.gz` 的积压场景未验证（每轮 3 文件 / 8 MiB 的上限就是为防积压卡轮询）。
- **多日志源只测了 2 个合成文件**，未在"多个站点 + 不同轮转策略"下长期运行。
- **rDNS 真实爬虫未复测**：dev-122 出站 DNS 受限，仍只有 6.26 的本地真实 DNS 结论；
  面板上的 `rDNS 未开启` 即本批未打开 `rdns`。
- 只支持 nginx 单行文本格式（`secops`/`combined`）；Apache、JSON 行、多行日志不支持。
- 窗口快照上限沿用 5 万 IP；在此量级下 `scanwatch-state.json` 的大小与写盘耗时未实测。
- "加白名单"按钮复用的既有策略接口未在本批重新点击验证（避免动线上表），
  仅验证按钮存在与调用路径未改（`policyEntry('allow', ...)`，仍走 60 秒确认）。
- CDN/反代未还原真实 IP 时，聚合同样看到回源地址（与 6.24 `real_ip` 警告同一前提）。
- CLI 读取的状态文件是 0600，非 root 用户会拿不到事件/运行态（提示读失败，不静默为空）。

---

## 6.28 日志聚类采样：不再"取前 200 行裸样本"（2026-12-14）

目标：旧实现把日志前 N 行直接塞进 prompt，真实 access log 里同一条扫描会刷满预算，
模型看不到低频但关键的形态（比如同一 IP 换了路径、换状态码）。

### 6.28.1 流水线：脱敏 → 模板化 → 归并 → topN → 代表行

顺序不可换（先脱敏再聚类），任何进入模板/代表行的内容都已不含真实 IP、邮箱、令牌。

- **脱敏**（`internal/rulefactory/sanitize.go`）：每行先截断 500 字节；JWT → `<JWT>`、
  邮箱 → `user@example.com`、`Authorization:` → `<MASKED>`、
  `token/api_key/secret/password/session =` 值 → `<MASKED>`、UUID → `<UUID>`、
  ≥32 位长 token → `<TOKEN>`；IP 用 `netip` 校验后替换成文档保留地址
  （`198.51.100.7`、`203.0.113.7`、`2001:db8::7` 等），`1.2.3.4:443` 保留端口。
- **模板化**（`internal/rulefactory/cluster.go`）：nginx/apache 时间戳、ISO8601、syslog 时间、
  UUID、URL、**文件系统绝对路径**（只认 `/var /usr /etc /home ...` 这类根，
  刻意不吃 `/wp-login.php` 这类请求路径——那是规则的关键信号）、十六进制、base64、
  >40 字符 token、纯数字 → 占位符。
- **归并**：同模板成簇，按频次降序（同频按首次出现顺序，结果可复现）；
  簇统计含 `count`、来源分布（多日志源时 `name×次数`）、首次/最近时间、
  不同 IP 数与最高频占比（**只记占比，不记地址**，仍能看出"单 IP 刷 vs 多 IP 分散"）。
- **取用**：默认 top 40 簇（上限 100），每簇 1..3 条"字段最完整"代表行
  （字段数优先、行长次之）；代表行总数默认 200、上限 300，每行 ≤500 字节；
  预算不够放整簇时只放能放下的部分，不浪费剩余行。
- **多源合并**：多个日志文件一起聚类，每簇标注来源与出现次数；一次最多 8 个来源。

### 6.28.2 prompt 与审计

- prompt 头部写事实：`共 N 行，M 个簇，以下按频次取 top K（代表行 X 条）`，
  并列出参与聚类的来源与建议日志路径；簇块给 `出现次数 · 来源 · 首次/最近 · 来源 IP 数（最高频占%）`。
- 审计 `ai.draft` 记 `total_lines / sample_lines / clusters / clusters_picked / sample_sha256`
  （样本正文哈希），**不记原始行**；草案 JSON 也只存簇模板与计数。
- CLI 与 Web 共用同一套采样：`secops ai draft --lines 200 --top 40`、Web 表单的
  `max_lines` / `top_clusters`。

### 6.28.3 已验证（2026-12-14）

- 单测：`TestTemplateLine`、`TestBuildSampleGroupsByTemplate`、`TestBuildSampleBudgetAndTopN`、
  `TestBuildSampleMultiSource`、`TestBuildSampleMasksBeforeClustering`、`TestDescribeSampleHeader`。
- dev-122 真机（34 行合成 access log：24 条 `203.0.113.9` 的 404 探测 + 10 条 `198.51.100.20` 的 200）：
  聚类 `共 34 行 / 8 簇 / 取 top 8 簇`，代表行 24 条；prompt 里只见脱敏地址
  （`198.51.100.7` 等），真实 `203.0.113.9` 不出现在 prompt 与审计中。

### 6.28.4 边界（如实记录）

- 模板化是启发式：路径只认常见系统根目录，hex/base64/token 的判定按长度与字符集，
  极端格式（JSON 行、多行堆栈）会被并成一簇或少见形态被截掉。
- 预算按"行数 + 每行字节"控制，不按 token 计；长 UA 的 200 行仍可能吃掉较多 token。
- 簇的"首次/最近"依赖能解析出时间戳；无法解析时间的日志只统计次数与来源。

---

## 6.29 管理台草案入口：选日志源 → 异步生成 → 双确认（2026-12-14）

目标：把 AI 规则工厂从"只能在服务器上敲 CLI"接到管理台，同时保持"生成只落草案、
两次人工确认、永不自动 apply"。

### 6.29.1 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/v1/ai/drafts` | 列表（轻量字段：状态/规则名/命中数/模型/token/聚类统计）；带 `?id=` 返回单条完整记录 |
| `POST` | `/api/v1/ai/drafts` | 异步生成，`202` 返回 job；body：`log_sources[]`（≤8）、`hint`（≤2000）、`max_lines`、`top_clusters`、`dry_run_log` |
| `GET` | `/api/v1/ai/drafts/status?id=` | 异步任务状态（不带 id 返回最近一个） |
| `POST` | `/api/v1/ai/drafts/approve` | `{"id":..., "confirm":true}`，写 filter.d/jail.d，`banaction=dummy` |
| `POST` | `/api/v1/ai/drafts/promote` | `{"id":..., "confirm":true}`，切 `nftables-multiport`，**发布前再干跑复核** |

### 6.29.2 安全边界

- 全部路由走 `s.auth`（unix socket + `SO_PEERCRED` uid 白名单），不监听网络端口。
- 日志路径只接受 `/var/log/` 下规范化绝对路径；每个文件只读末尾（总量 4 MiB 按来源均分，
  单文件至少 64 KiB），截断事实写进记录 warning；**干跑仍在完整日志上由 fail2ban-regex 执行**。
- 同一时刻只允许一个生成任务（409）；模型/Key 未配置时直接 400。
- 审计：`ai.draft`（生成/拒绝）、`ai.approve`、`ai.promote`，只记来源名、模型、耗时、
  聚类统计、样本哈希与拒绝原因；**不记 key、不记原始日志行**。
- 与 6.16 的纪律一致：不调用 `secops fw apply`，不直接执行 nft。

### 6.29.3 界面

- 配置 →「AI 模型接入」下方新增「AI 规则草案（生成 → 干跑 → 通过 → 发布）」：
  选日志源（从 scanwatch 的日志路径里列，也可手填 `/var/log/...`）、可选提示、预算两项、
  「生成草案」按钮带进行中态与轮询。
- 详情：状态、模型/耗时/token、采样与聚类统计、干跑 `matched/missed` 与样本、
  filter/jail 文本、风险提示（"不会自动生效"）、两个按钮（通过/发布）。
- 两次确认都是浏览器 `confirm()` + 服务端 `confirm=true` 双保险。

### 6.29.4 已验证 / 未验证

- 已验证：单测 `TestAIDraftValidation`、`TestAIDraftGenerateAsyncAndList`、
  `TestAIDraftConfirmGuards`、`TestAIDraftStatusAndPathValidation`、`TestReadLogTail`
  （异步任务、列表/详情、confirm 缺失拒绝、日志路径校验、末尾读取截断）。
- 未验证：本批真机链路用 CLI 走同一条 `rulefactory.Generate/Approve/Promote`
  （见 6.30），**没有在浏览器里重新点一遍生成/通过/发布**；页面交互沿用上一轮实现。

---

## 6.30 真机端到端：spark-x2.6 生成 → 影子期 → 发布 → 清理（dev-122，2026-12-14）

线索：用已保存的星火 `spark-x2.6`（OpenAI 兼容，`https://maas-api.cn-huabei-1.xf-yun.com/v2`，
key 存 `runtime-settings.json` 0600）把整条链路跑完，并确认 dummy 不封、promote 才封。

### 6.30.1 生成

测试日志 `/var/log/nginx/access.secops-ai.log`（combined 格式，24 条 `203.0.113.9` 对
`/wp-login.php`、`/wp-admin/`、`/.env`、`/phpmyadmin/`、`/xmlrpc.php` 的 404 探测，
10 条 `198.51.100.20` 的正常 200）：

```text
草案 ID : 20261214T134948Z-85ecd11b
状态    : pending
规则名  : secops-ai-nginx-probe
模型    : spark-x2.6 @ maas-api.cn-huabei-1.xf-yun.com
采样    : 24 行（sha256 …）
聚类    : 共 34 行 / 8 簇 / 取 top 8 簇
干跑    : matched=24 missed=10 passed=true
耗时    21126 ms，tokens 4853
```

第二次（日志已追加到 50 行）同样 `pending`：`共 50 行 / 18 簇`、`matched=33 missed=17`、
34401 ms、8846 tokens。

### 6.30.2 approve（dummy 影子期）

```text
状态    : shadow
已安装  : /etc/fail2ban/filter.d/secops-ai-nginx-probe.conf（254 B）
已安装  : /etc/fail2ban/jail.d/secops-ai-nginx-probe.local（412 B）
jail    : backend = polling · banaction = dummy · maxretry=3 findtime=600 bantime=1800 port=http,https
fail2ban-client -t → OK: configuration test is successful
```

追加 3 条 `203.0.113.9` 探测后：

```text
Currently failed: 4   Total failed: 7
Currently banned: 5   Banned IP list: 203.0.113.9 203.0.113.10 203.0.113.11 203.0.113.12 203.0.113.13
nft list table inet f2b-table → Error: No such file or directory   # 影子期没有任何 nft 对象
```

即：fail2ban 自己记账"已封"，但系统里没有新增任何封禁规则。

### 6.30.3 promote（真正封禁）

```text
状态    : live
jail    : backend = polling · banaction = nftables-multiport
get secops-ai-nginx-probe actions → nftables-multiport
```

```nft
table inet f2b-table {
	set addr-set-secops-ai-nginx-probe {
		type ipv4_addr
		elements = { 203.0.113.9, 203.0.113.10, 203.0.113.11,
			     203.0.113.12, 203.0.113.13, 203.0.113.14 }
	}
	chain f2b-chain {
		type filter hook input priority filter - 1; policy accept;
		tcp dport { 80, 443 } ip saddr @addr-set-secops-ai-nginx-probe reject with icmp port-unreachable
	}
}
```

追加 3 条 `203.0.113.14` 探测 → `Ban 203.0.113.14`，该地址即时出现在上面的集合里。

### 6.30.4 本轮排查中修掉的 4 个问题

1. **CLI 参数顺序**：`secops ai approve <id> --yes` 报"多余参数: [--yes]"——
   Go `flag` 遇到位置参数即停止解析，而提示语正是这个顺序。改为先分离 flags 再解析
   （`splitFlags`），两种顺序都能用。
2. **jail 读不到文件日志**：Debian 的 `jail.d/defaults-debian.conf` 把全局 `backend = systemd`，
   jail 里的 `logpath` 完全不生效（日志行只从 journal 读，而 nginx access log 不在 journal），
   表现为"规则匹配 0 条、永不封禁"。AI 工厂渲染的 jail 现在显式写 `backend = polling`
   （`f2b.Params.Backend`，取值白名单校验；内置模板留空保持原行为）。
3. **`fail2ban-client reload` 后 jail 没有 action**：切换 `dummy → nftables-multiport` 后
   `get <jail> actions` 为空、`Ban` 只记账不落 nft（**静默失效**，最危险的一种）。
   实测 `systemctl restart fail2ban` 才恢复正常；现改为 `f2b.Apply` 在需要 reload 时优先
   `fail2ban-client restart <jail>`（只重启本 jail，并把当前封禁恢复到 nft），
   新建 jail（尚未运行时 restart 会报 UnknownJail）才回退为整体 `reload`。
4. **模型输出的可复现模板**：spark 反复给出不合规的 `datepattern`（缺 `{DATE}`），
   另外两个真机约束只有试过才知道：`datepattern` 里写 `%d/%b/%Y` 会让 `fail2ban-regex`
   以 `InterpolationSyntaxError` 崩溃（`%` 需转义），failregex 里 `-{1,2}` 会让整条规则
   被静默丢弃（`Failregex: 0 total`）。固定用 `datepattern = {DATE}` +
   `^<HOST> - - \[\] "…"`（官方 nginx-botsearch 同款）后，34/34 行都能解析出时间、24 条命中。
   调 prompt 的建议是：把"可复现取值"当 hint 传给模型，而不是放宽校验。

### 6.30.5 清理与还原（验证后立刻做）

- `fail2ban-client stop secops-ai-nginx-probe` → 删除 `filter.d/jail.d` 两个文件 →
  `systemctl restart fail2ban`：jail 列表回到 3 个（`nginx-botsearch / nginx-http-auth / sshd`），
  `inet f2b-table` 自动消失。
- 删除测试日志 `/var/log/nginx/access.secops-ai.log`、`/tmp/ai-e2e`、
  `/var/lib/secops/ai-drafts/*`（16 条测试草案）。
- `config.json` 的 `ai` 段还原为出厂默认（`enabled=false`、`models=[]`、`model=""`、
  `timeout_seconds=30`、`max_tokens=1024`）；`runtime-settings.json` 里已保存的星火
  协议/Base URL/key/模型保留，用户重新打开开关即可再用。
- 全程未调用 `secops fw apply`，`inet secops` 表内容未变（对比 nft dump 只有 docker 计数器变化）；
  未动 ufw、未接管默认策略。

### 6.30.6 未验证 / 边界（如实记录）

- **实际丢包未从外部源验证**：只拿到 nft 集合与 `reject` 规则证据，没有从 `203.0.113.0/24`
  实际发包；也没有验证 80/443 之外的端口（`port=http,https` 决定只封这两个）。
- **长期影子期未跑**：影子期只跑了两次合成追加（分钟级），命中率/误封率与 30 分钟量级
  的真实流量未观察。
- 只验证了 nginx 单行 combined 日志；sshd/mysql/postfix 等日志源的规则质量未测。
- promote 的 `restart <jail>` 会让该 jail 短暂重建（实测毫秒级），但重启瞬间的日志行是否会漏计未测。
- 环境问题（非本批代码）：`/var/lib/secops/web/users.json` 曾被 root 运行的 CLI 建成
  root:root 0600，导致 `secops-web` 以 `secops` 用户启动时报 permission denied——
  本轮手工 `chown secops:secops` 修复，**写账号时应落成服务用户属主**这一处代码待修。

---

## 6.31 管理台账号文件属主错配：按目录落主 + 启动自检（2026-12-14）

### 6.31.1 根因（dev-122 实际故障）

- `secops-web` 以 `User=secops`（uid 997）运行，账号库默认在
  `/var/lib/secops/web/users.json`；`/var/lib/secops` 由 install.sh 建为 `root:secops 0750`。
- root 运行的 CLI / 手工 `secops web` 走 `auth.Store.save` 时用 `os.CreateTemp` + `rename`，
  **属主跟随调用者 uid**，于是文件变成 `root:root 0600`。
- 之后 `secops-web` 启动 `os.ReadFile` 直接 `permission denied`，而 unit 是
  `Restart=always`：每 3 秒重启一次，journal 被同一行错误刷满。
- `StateDirectory=secops/web` 只负责目录本身（`0700`）；实测**不会**把已存在的
  root 属主文件改回来，所以问题会一直存在。

### 6.31.2 修复

1. **写文件按目录属主落盘**（新增 `internal/own`）
   - `own.WriteFileAtomic`：目录内写临时文件 → `chmod` → `chown` 到**所在目录属主** →
     `fsync` → `rename`；chown 是尽力而为，非 root 且无权限时保留默认属主。
   - `auth.Store.save` 改用它，所以 root 写账号文件也会落成 `secops:secops 0600`，
     不再是 `root:root`。目录不存在时仍按既有模型 `MkdirAll(0700)`。
   - 非 Linux 平台没有属主概念，`own.Owner` 返回 -1，相关检查自动跳过（只校权限位）。
2. **启动自检 + 可执行提示**（`auth.EnsureUsersFile`，`cmdWeb` 在 `OpenStore` 之前调用）
   - 以 **root** 启动：无条件把文件 `chown` 到目录属主并收回 `0600`（幂等），
     有改动时 stderr 打一行：
     `已纠正账号文件属主/权限：… → 997:993 0600（跟随目录 …）`。
   - 以 **非 root** 启动且文件属主不是自己：**不绕过**，直接报错并给出可直接粘贴的命令：
     `sudo chown 997:993 …/users.json && sudo chmod 600 …/users.json`；
     进程退出码 1，由 systemd 判失败。
   - 目录不存在：非 root 给 `sudo install -d -m 0700 -o secops -g secops …`；
     目录不可访问给 `sudo chown -R secops:secops … && sudo chmod 700 …`；
     目录属主是 `root:root` 而进程是 root 时无法判断该给哪个服务用户，也直接报错给命令。
3. **不无限重启**（`deploy/systemd/secops-web.service`）
   - `Restart=always` → `Restart=on-failure`，并加 `StartLimitIntervalSec=60` /
     `StartLimitBurst=3`：连续失败 3 次后 unit 停在 `failed`，journal 保留最后一条
     修复命令，不再每 3 秒刷一次。
4. **同类文件排查结论**（本批只改 users.json，其余不需要改）
   | 文件 | 写入方 | 读取方 | 结论 |
   |---|---|---|---|
   | `web/users.json` | root CLI / secops web | secops web | **跨用户写**，本批修复 |
   | `/etc/secops/web.token` | root `token-init` | secops web | 已是 `root:secops 0640`，组读可行 |
   | `runtime-settings.json` | root daemon（经 API 保存） | root daemon | 单写者，无错配 |
   | `audit.jsonl` / `state.db` / `pending.json` | root daemon/CLI | root daemon/CLI | 单写者，无错配（web 只反代 API） |
   | `scanwatch-*.json`、`intel-feeds.json`、`report-*.json` | root daemon | root daemon | 单写者，无错配 |

### 6.31.3 已验证（dev-122，2026-12-14）

- **root 跑 CLI 初始化**：`sudo secops web --listen 127.0.0.1:18443` 后 `POST /api/v1/auth/setup`
  → 落盘 `-rw------- 997 993 … users.json`（secops:secops 0600），不再是 `0 0`。
- **启动 + 登录**：`systemctl start secops-web` → `active`；`POST /api/v1/auth/login` 返回
  `http=200`（带 csrf_token），`/healthz` 200。
- **root 自动纠正**：手工把文件改回 `root:root 0644`，再以 root 启动一次，stderr 输出
  `已纠正账号文件属主/权限：/var/lib/secops/web/users.json → 997:993 0600（跟随目录 /var/lib/secops/web）`，
  `ls -ln` 确认已变回 `997 993 0600`。
- **不能纠正时提示清晰**：把文件改回 `root:root` 后用 systemd（secops 用户）启动，journal：
  `错误: 账号文件自检失败: 账号文件 … 属主是 uid 0，当前进程 uid 997 无法读写；修复：sudo chown 997:993 … && sudo chmod 600 …`；
  连续 3 次后出现 `Start request repeated too quickly` → `failed`，**不再无限重启**。
- **目录属主被改坏**：`chown -R root:root /var/lib/secops/web` 后启动，
  systemd `StateDirectory` 会把目录属主纠正回 secops，服务正常起来（所以真正需要防的是文件级错配）。
- 验证后已还原现网 `users.json`（`997:993 0600`）、目录 `700 secops:secops`，服务 `active`。
- `make check` 全绿（新增 `TestWriteFileAtomic`、`TestWriteFileAtomicReplaces`、
  `TestChownToDirOwnerSameOwner`、`TestOwnerOfCurrentDir`、
  `TestEnsureUsersFileMissingDir/MissingFileDirWritable/NonRootOwnerMismatch/NonRootFixesMode/
  RootCorrectsOwner/RootChownFails`、`TestStoreSaveMode`）。

### 6.31.4 未验证 / 边界（如实记录）

- 属主纠正需要 root；非 root 进程只能报错退出，不会尝试 setuid/chown 绕过。
- 非 Linux 平台没有属主语义，自检只校 `0600`；Windows 上相关用例跳过。
- 只在 Debian 12（systemd 252）上验证了 `StateDirectory` 与文件属主的关系；
  RHEL/SUSE 的 systemd 版本行为未测。
- 账号文件的并发写（多个 root CLI 同时改密）仍沿用进程内互斥 + rename，跨进程未加锁；
  web 侧写入是单实例，暂不受影响。
- 目录属主本身是 `root:root` 且不由 systemd 托管时无法自动纠正，启动会直接失败并给命令；
  这是有意为之（宁可起不来，也不带着读不到账号库的状态空跑）。

---

## 6.32 管理台防火墙行改为按操作系统展示（2026-12-15）

旧问题是状态面板固定写死一行 `ufw / firewalld`，在 Ubuntu 上也列出根本没装的
firewalld，并且把"没安装"和"装了没启动"合并成"未启用"——这两种情况该做的动作
完全不同（前者要装，后者要 start/enable）。

### 6.32.1 展示规则

| 发行版家族（`internal/distro.FamilyOf`） | 展示项 |
|---|---|
| `debian`（Ubuntu/Debian/Kali…） | `ufw` |
| `rhel` / `fedora` / `suse` | `firewalld` |
| 其它 / 识别失败 | 按"在跑的优先，其次已安装的"退化成其中一个；都没装则不显示 |

每一项显示真实三态，不再合并：

| `state` | 文案 | 前端样式 |
|---|---|---|
| `missing` | 未安装 | 默认 |
| `stopped` | 已安装未运行 | `warn` |
| `running` | 运行中 | `ok` |

- 探测方式：安装 = `exec.LookPath`（`ufw` / `firewall-cmd`）；
  运行 = `systemctl is-active ufw|firewalld`。
- **冲突不隐藏**：在 debian 系上如果 `firewalld` 真在跑（或 rhel 系上 `ufw` 在跑），
  额外渲染一行「防火墙冲突」提示"两套规则可能互相覆盖"，而不是静默只显示默认那个。

### 6.32.2 接口与前端

- `/api/v1/status` 的 `backend` 新增（`internal/fw.Backend`）：
  `distro_id` / `distro_name` / `family`、`ufw` 与 `firewalld`（各含
  `installed` / `running` / `state`）、`primary`（本次该展示哪个）、
  `firewall_conflict`（有冲突时的提示）。原先的 `ufw_active` / `firewalld_active`
  布尔字段被三态结构取代。
- 前端 `web/index.html` 的 `loadStatus()` 只做渲染：新增「发行版」行、
  按 `backend.primary` 渲染单个防火墙行、`backend.firewall_conflict` 非空时
  追加一行黄色提示；没有前端判断家族的逻辑。
- distro 识别复用已有 `internal/distro`（与 `av install` / `fw install` 同一份
  `FamilyOf`），避免同一台机器上"安装器认为的发行版"和"面板显示的发行版"不一致。

### 6.32.3 已验证（dev-122，Ubuntu 24.04，ufw active、firewalld 未装）

`sudo curl --unix-socket /run/secops/api.sock http://localhost/api/v1/status`：

```text
distro_id = ubuntu
distro_name = Ubuntu
family = debian
primary = ufw
firewall_conflict = None
manager = ufw
ufw = {'installed': True, 'running': True, 'state': 'running'}
firewalld = {'installed': False, 'running': False, 'state': 'missing'}
```

浏览器（登录后 `#status` 面板）实际渲染：

```text
防火墙后端  nft
管理器      ufw
发行版      Ubuntu（家族 debian）
ufw         运行中
告警        检测到 ufw active：本工具不碰 ufw 的表，只建自己的表（优先级更高）
```

- **不再出现 firewalld 行**（本机未安装）。
- 1280 与 960 两个宽度分别截图核对：`document.scrollWidth - clientWidth = 0`、
  `#status` 自身 `scrollWidth - clientWidth = 0`、所有值单元格 `overflow = 0`，
  行数 14；网格列 1280 下 `130px / 1041px`、960 下 `130px / 721px`，长文本
  （容器网桥列表）正常换行，没有塌行或横向滚动。
- 单测 `TestFirewallState`、`TestPlanFirewallDisplay` 覆盖：三态归一、
  debian→ufw（即使装了 firewalld 但没跑）、rhel/fedora/suse→firewalld、
  冲突提示、未知家族退化、两个都没装时不展示。

### 6.32.4 未验证 / 边界（如实记录）

- 只在 Ubuntu 24.04 真机验证了 debian/ufw 分支；rhel/fedora/suse 的 firewalld
  分支只有单测，没有 RHEL 系真机。
- 「已安装」按可执行文件判断（`ufw` / `firewall-cmd`）；非 systemd 系统
  （容器、Alpine/WSL）上 `systemctl` 不可用，运行态会显示"已安装未运行"，
  需要人工确认。
- 冲突提示只覆盖 ufw 与 firewalld 这一对；nftables 裸规则、iptables-legacy
  与它们的并存仍靠「告警」notes 展示。
- 面板每次刷新都读一次 `/etc/os-release` 并执行两次 `systemctl is-active`，
  开销可忽略；未做缓存。

---

## 6.33 端口封禁覆盖容器发布端口（DNAT → forward）（2026-12-15）

### 6.33.1 问题

`deny_ports` 之前只渲染进 `ingress_port_guard`（hook **input**）。容器用
`-p 6379:6379` 发布后，外部报文在 nat PREROUTING 被 DNAT 到容器 IP，随后走
**forward** 链，永远不会经过 input —— dev-122 上那条 6379 的 drop 规则
`packets 0` 恒为 0，而 `WeKnora-redis` 实际是发布在 `0.0.0.0:6379` 上的。
5778、5432 同理。

### 6.33.2 改法（仍然只走 policy.Apply：快照 → 应用 → 60s 确认 → 超时回滚）

- 新增开关 `docker.deny_forward_ports`（**默认 false**，base 策略与 overlay 都支持；
  overlay 用指针，可显式开/关）：
  - `false`：行为与之前完全一致，只封宿主 input，不改既有部署的容器连通性；
  - `true` 且 docker 规则生效（`docker.enabled`，可由 overlay `enable_docker` 打开）
    且 `deny_ports` 非空：`deny_ports` 会同时进入 `fwd_in`。
- 渲染（`internal/fw/render.go`，`fwd_in` 链内，顺序固定）：
  1. 已有 `ct established/related accept`；
  2. 情报/手工/geo 黑名单 drop（容器横向流量同样受约束）；
  3. **显式豁免**：`iifname { 网桥列表 } accept` —— 同宿主容器互访、网桥来源流量
     直接放行，不依赖"规则碰巧不匹配"；
  4. 端口封禁：`oifname { 网桥列表 } tcp dport 6379 counter drop comment "…"`。
- 为什么这样不会误伤：
  - 同宿主容器互访：`iifname` 是网桥 → 命中第 3 条 accept；
  - 宿主本机访问容器（`127.0.0.1:6379` 或直连容器 IP）走 nat OUTPUT / 本机路由，
    **不经过 forward**；
  - 容器出向仍由独立的 `fwd_out` 链治理，`fwd_in` 的 accept 不会跳过它。
- 可见性：
  - `fw.Ruleset.Counts()` 新增 `port_deny_forward`，策略接口随之返回；
  - 策略面板在 `deny_ports` 非空时显示「端口封禁覆盖：仅宿主直连 / 宿主直连 + 容器转发
    （N 个端口）」，前者黄色警示；
  - 开启时 `policy.Compile` 的 warnings 里写清"已覆盖容器转发、容器互访被显式放行"。

### 6.33.3 顺手修的展示 bug

`renderPolicyPorts()` 原来对两类列表都打印 `← 全局 allow`，导致 `deny_ports` 的
6379 被读成"全局放行"。现在：
- `deny_ports`：`6379/tcp ← 所有来源（禁止）  # redis 绝不外露`；
- `allow_ports` 带 cidrs：`← 白名单 203.0.113.7/32 …`；
- `allow_ports` 不带 cidrs：`← 沿用全局白名单（列具体 CIDR）`，allow 为空时提示会被拒绝。

### 6.33.4 验证（dev-122，2026-12-15，Ubuntu 24.04）

用一个非 docker 网桥的 netns 充当"外部来源"（veth `10.99.34.2` → 宿主
`10.99.34.1:6379`，进入后同样被 Docker 的 DNAT 规则改写，走 forward）：

| 场景 | 开启前 | 开启后 | 回滚后 |
|---|---|---|---|
| 外部来源 → 6379 | `exit=0`（可连） | `exit=124`（3s 超时） | `exit=0` |
| 外部来源 → 8080（非封禁端口） | `exit=0` | `exit=0` | — |
| 宿主 `127.0.0.1:6379` | `exit=0` | `exit=0` | `exit=0` |
| 容器内 `redis-cli -h 172.25.0.6` | — | `NOAUTH Authentication required.`（TCP 通） | — |
| WeKnora 前端 `127.0.0.1:81` | `200` | `200` | `200` |
| WeKnora 容器数 | 5 | 5 | 5 |

- 开启后 `nft list chain inet secops fwd_in`：
  `iifname { … } accept` 在 `oifname { … } tcp dport 6379 counter drop` 之前，
  6379 规则计数从 `packets 0` 变为 **`packets 3 bytes 180`**（就是 netns 的三次连接），
  证明命中的是转发路径而不是 input。
- 回滚：去掉 `deny_forward_ports` → `secops fw apply` → `secops fw confirm`，
  `fwd_in` 里 6379 规则消失，外部来源恢复 `exit=0`；`pending.json` 已清空，
  netns/veth 与临时文件全部删除，`secopsd`/`secops-web` 仍 active。
- 全程未直写 nft，未改 Docker 的 `DOCKER-USER`，未重启容器。

### 6.33.5 未验证 / 边界（如实记录）

- **没有用真实公网源验证**：dev-122 的云安全组只放行了个别端口，外网探测打不到 6379，
  所以用 netns + DNAT 的等价路径取证；真实公网链路上还有云安全组这一层。
- 只验证了 TCP 6379；UDP 与 IPv6 只有渲染单测，未做真机连通性验证。
- 网桥名来自 `docker.ifaces` / overlay `extra_ifaces`；容器网桥重建（`br-xxxx` 变化）
  后需要更新配置再 apply，否则新网桥不在豁免/封禁集合里。
- `--network host` 的容器不经过 forward，本机制不覆盖（仍由宿主 input 规则约束）。
- 开启后外部来源到该端口的连接是**静默超时**（drop 而非 reject），排障时需看 nft 计数。

---

## 6.34 GeoIP 多库（Country / City / ASN）与按国家/ASN 的条目级封禁（2026-12-15）

### 6.34.1 为什么拆三份库

GeoLite2 的 Country 与 City 都是"网段 + 地点"十列，但 **只有 City 有省/市字段**；ASN 库则是"网段 + 自治域号"四列，结构完全不同。把三份合成一份会逼着下游每行判类型，也没法在缺库时指出"到底缺哪份"。现在按 `kind=country|city|asn` 各自下载、各自安装、各自记录元数据：

```
<state>/geo/geolite2-country.csv     + geolite2-country.csv.meta.json
<state>/geo/geolite2-city.csv        + geolite2-city.csv.meta.json
<state>/geo/geolite2-asn.csv         + geolite2-asn.csv.meta.json
```

元数据含 `edition / build_date / blocks / size_bytes / installed_at`，`/api/v1/geo/status` 的 `libraries[]` 直接回显"装没装、哪天的数据、多少条"，与 Country 的状态口径一致。

下载接口接受 `{"kind":"city"}`（缺省 country），MaxMind edition 分别对应 `GeoLite2-Country-CSV / GeoLite2-City-CSV / GeoLite2-ASN-CSV`。转换后：

- country：十列，省/市为空（库里本来没有）；
- city：十列，`state_prov` / `city_name` 取自 Locations 的 `subdivision_1_name` / `city_name`，坐标取自 Blocks；
- asn：四列 `first_ip,last_ip,asn,as_name`。

**明确报错而不是空集合**：压缩包缺 `Locations-en.csv` / `Blocks-*.csv`、ASN 列缺失、筛选结果为 0 条、引用的国家/ASN 在 state 里没有集合，都会返回可直接照做的错误（例如"省/市字段只有 City 库才有，Country 库请改用国家筛选"、"先装 GeoLite2-ASN-CSV 并生成 ASN 13335"）。旧配置、旧 `state.geo` 键（小写国家码）与已生成的集合都不受影响。

### 6.34.2 条目级来源条件（禁止侧）

旧字段 `allow / manual_deny / geo` 仍然只接受 CIDR，语义不变。新增：

```json
"deny_entries": [
  {"asns": [13335], "note": "禁止 Cloudflare ASN"},
  {"countries": ["RU"], "cidrs": ["198.51.100.0/24"], "note": "国家 + 手工网段"}
]
```

一条条目里 `cidrs / countries / asns` 是 **OR**，编译时从 state 展开：

- 国家键沿用旧版小写国家码（`cn`），City 库构建出的集合也用同一键，因此"按国家"不区分数据来自哪份库；
- ASN 键为 `asn:<号>`（如 `asn:13335`）。

展开结果落到不同 nft 集合，命中计数可以分开看：

| 集合 | 来源 | 规则位置 |
|------|------|----------|
| `geo4/geo6` | `geo` 旧列表 + `deny_entries` 的 CIDR/国家 | `ingress_deny`、`fwd_in`、`fwd_out` 的 drop |
| `deny_asn4/deny_asn6` | `deny_entries` 的 ASN | 同上，单独一行 counter drop |

`deny_ports` 的优先级不变（-300 端口守卫链先于一切）；`deny_entries` 只作用于来源地址，不改变端口维度语义。

### 6.34.3 dev-122 实库验证（2026-12-15，Ubuntu 24.04）

用 MaxMind 免费账号真实下载并构建：

- ASN 库：`build_date=20261214`，1,063,852 条网段，74 MB；
- City 库：`build_date=20261211`，5,678,228 条网段，566 MB；
- 生成集合：`cn` 19,780 条前缀；`asn:13335` 2,863 条；`asn:4134` 15,390 条。

策略（经管理台 `POST /api/v1/fw/policy`，走 60 秒确认窗口）：

```json
"allow_entries": [{"countries": ["CN"], "note": "允许中国（永不封）"}],
"deny_entries":  [{"asns": [13335], "note": "禁止 Cloudflare ASN"}]
```

应用后的计数（`counts`）：`allow_geo4=7977`、`allow_geo6=11803`、`deny_asn4=1129`、`deny_asn6=1734`，`allow4/allow6` 仍是原来的 1+1（条目不再重复并入 allow，避免了同一批前缀被渲染两次）。

netns + veth 冒充外部来源（宿主 veth 10.99.99.1/24）：

- 源 `1.1.1.1`（AS13335）ping 宿主：`ip saddr @deny_asn4 counter packets 3 bytes 252 drop`，连通性 100% 丢包，证明命中的是 ASN 封禁规则；
- 源 `1.0.1.1`（从 `state.geo['cn']` 里取的真实 CN 前缀）：`ip saddr @allow_geo4 counter packets 1 bytes 84 accept`，证明按国家允许的 accept 计数会增长。

清理：`secops fw rollback <apply 前快照>` 回到验证前内核与 `fw.json`（`allow_entries` 消失、`geo: []`），删除 netns/veth 与临时文件；WeKnora 5 个容器与 redis/postgres 仍 Up，未重启任何容器。

### 6.34.4 未验证 / 边界（如实记录）

- 没有用真实公网源验证：netns 来源地址是手工加在 veth 上的，云安全组这一层未参与；
- 只对 IPv4 做了流量取证；IPv6 的 `deny_asn6/allow_geo6` 仅有渲染与计数单测；
- City 库的省/市字段是库商推断，准确率低于国家级；按市生成可能漏/误，界面未做地理精度提示之外的保障；
- MaxMind 免费账号有每日下载次数限制，三份库不要反复点；
- ASN 库每条目展开后的 set 体积不小（CN 约 7,977 条、ASN 4134 约 1.5 万条），大量国家/ASN 同时引用会拉长 `nft -f` 应用时间，尚未做大集合压测。

---

## 6.35 允许侧语义：白名单（永不封）与 allow_only 是两件事（2026-12-15）

### 6.35.1 两种"允许"必须分开

- **白名单 `allow` / `allow_entries`**：这些来源 **永不封**。渲染在 `ingress_allow`（priority **-200**）里 accept，先于任何 drop（-100），因此即使同一地址命中情报/手工/geo/ASN 黑名单，白名单也赢。
- **`allow_only`**：严格白名单模式，白名单之外一律丢弃，是"默认拒绝"而不是"白名单不封"。它不改变白名单优先级，只是把兜底动作从 accept 改成 drop。

管理台把两者拆成不同卡片并写明区别；`allow_entries` 支持 `cidrs/countries/asns`，与 `deny_entries` 同一套条目结构。编译与渲染关系：

| 来源 | nft 集合 | 规则 |
|------|----------|------|
| `allow`（旧 CIDR） | `allow4/6` | `ingress_allow` accept |
| `allow_entries` 国家/城市 | `allow_geo4/6` | `ingress_allow` counter accept；`fwd_in/fwd_out` 也先 accept |
| `allow_entries` ASN | `allow_asn4/6` | 同上 |
| `allow_entries` 裸 CIDR | `allow_geo4/6` | 同上（与 deny_entries 的 CIDR 区分，便于看计数） |

`allow_only` 的兜底规则同时排除三组白名单集合：

```
ip saddr != @allow4 ip saddr != @allow_geo4 ip saddr != @allow_asn4 counter drop
```

容器 forward 侧同样先 accept 白名单（`oifname ... saddr @allow_geo4/allow_asn4 accept`），出向黑名单也不封白名单目的地址；否则"白名单"在容器流量上名不副实。

### 6.35.2 冲突时谁赢

- 旧字段 `allow` 与 `manual_deny` 重叠：保持原有行为——`deny_covers_allow` 视作阻断级冲突，拒绝应用（防失联）。
- 新的条目级白名单与任何黑名单（含 ASN）重叠：**不阻断**，因为内核里 accept 在 -200 先执行，白名单实际获胜。编译返回 warning 说明"重叠 N 处、白名单优先，要真正禁止请从 allow_entries 移除"，界面原样展示，避免用户误以为封禁生效。

### 6.35.3 验证

- 单测：`internal/policy` 覆盖按国家封禁展开、按 ASN 白名单、缺库报错、空条目拒绝、`allow_only` 下仅靠条目也能通过；`internal/fw` 断言 `allow_geo4` accept 出现在 `geo4` drop 之前、`allow_only` 兜底同时排除三组集合。
- dev-122 流量：CN 来源 `1.0.1.1` 命中 `allow_geo4` 的 accept 计数（packets 1）；AS13335 来源 `1.1.1.1` 被 `deny_asn4` 丢弃（packets 3），两者同时存在时白名单来源不受影响。
- `make check` 在 dev-122 全绿（gofmt / vet / `go test -race ./...`）。

### 6.35.4 未验证 / 边界（如实记录）

- 未在真机上开启 `allow_only` 做连通性验证（开了就可能切断远端 SSH），只做了渲染与编译单测；生产开启前务必保留应急通道。
- 容器 forward 的白名单 accept 与出向豁免只有渲染单测，没有容器真实流量取证。
- IPv6 的 `allow_geo6/allow_asn6` accept 计数未做流量验证。
- 白名单/黑名单重叠的 warning 只按前缀祖先关系计算，不做"同一条目"去重后的更细解释。

---

## 6.36 策略面板合并：白名单 / 禁止条目 单一数据路径（2026-12-15）

### 6.36.1 合并后的界面

策略面板从六张卡（`allow`、`manual_deny`、`geo`、`allow_entries`、`deny_entries`、`allow_only`）收敛为四张：

| 卡片 | 数据字段 | 说明 |
|------|----------|------|
| 白名单 | `allow_entries` | 条目结构（CIDR / 国家 / ASN / 备注），永不封、优先级最高 |
| 禁止条目 | `deny_entries` | 同一套条目结构，按 CIDR / 国家 / ASN 封禁 |
| geo 集合 | `geo` | **只读查看 / 清理**：GeoIP 构建产物，不再提供手工填 CIDR 的入口 |
| 只允许模式 | `allow_only` | 独立开关，含义是"默认拒绝"，不是白名单增强 |

`allow` 与 `manual_deny` 两张旧卡不再出现；它们的 CIDR 在读取时自动折算成条目（备注写"旧 allow / 旧 manual_deny 自动迁移"），用户无需手工迁移。

### 6.36.2 兼容规则（老配置行为不变）

1. **读取**：`GET /api/v1/fw/policy` 会把旧字段折算进 `base_spec.allow_entries / deny_entries`，编辑器与卡片都只看到条目；响应 `warnings` 说明迁移了几条。
2. **保存**：`POST /api/v1/fw/policy` 与条目接口都会先把旧字段折算成条目，再把 `allow` / `manual_deny` 写成 `[]` 后落盘。因此写盘后只有一条数据路径，不会"删了条目旧 CIDR 还在生效"。
3. **编译兜底**：`policy.CompileWithGeo` 在同时遇到旧字段与新条目时，**忽略旧字段**并返回 warning（`已忽略旧 allow / manual_deny`），避免手改 JSON 造成双路径。
4. **端口白名单回退**：`allow_ports` 省略 `cidrs` 时的"回退全局白名单"现在使用 `旧 allow + allow_entries 展开后的前缀`，迁移清空旧字段后语义不变（dev-122 上仍提示"回退为全局白名单（2 条）"）。
5. **冲突语义**：合并后所有白名单来源（含迁移来的）都在 accept 链 -200，黑名单在 -100，重叠时白名单赢并给出 warning；旧版"black 覆盖 white 直接 409"随之取消——这种配置在旧版也从未真正生效（accept 本来就先执行），现在行为与文档一致。

### 6.36.3 dev-122 真实验证（2026-12-15）

用 netns + veth 冒充外部来源，宿主为来源网段加回程路由，用 ping 的真实通断判断（不是只看接口返回）：

| 阶段 | 禁止来源 `198.51.100.5` | 白名单来源 `203.0.113.7` |
|------|------------------------|--------------------------|
| 迁移前（旧 `allow4/manual4`） | 100% 丢包 | 100% 通 |
| 管理台保存旧策略（自动迁移） | 100% 丢包（`geo4` packets 3） | 100% 通（`allow_geo4` packets 1） |
| 删除禁止条目 `198.51.100.0/24` 后 | **100% 通**（`geo4` 元素消失、计数 0） | 100% 通 |
| 恢复原策略（再次自动迁移） | 100% 丢包（`geo4` packets 3） | 100% 通 |

迁移后 `nft` 里 `allow4/manual4` 为空、`allow_geo4/geo4` 有元素，`counts` 从 `allow4=1, manual4=1` 变为 `allow_geo4=1, geo4=1`，通断结论完全一致。

**界面核对**（真实浏览器，经 SSH 隧道访问管理台）：配置页只剩上述四张卡；旧 `allow/manual_deny` 卡与"白名单条目"卡已消失；geo 卡没有任何输入框（DOM 检查 `inputs=0`）；1280 与 960 宽度下卡片均无溢出、无横向滚动，960 宽度下两列布局（426px/卡）正常。

### 6.36.4 未验证 / 边界

- 浏览器核对使用的是临时管理员账号（验证后已从 `users.json` 恢复，账号数回到 1），未用真实账号复核；
- 只验证了 IPv4 条目迁移；IPv6 迁移走同一段代码，但未单独做流量取证；
- 大批量旧 CIDR（数千条）一次迁移会生成同样数量的条目，界面只渲染前 500 条（完整内容见 JSON 编辑器），尚未做超大规模配置的性能验证；
- `allow_ports` 显式写了 `cidrs` 的规则不受迁移影响；只有省略 `cidrs` 的回退路径依赖条目，已在单测与 dev-122 上覆盖。

---

## 6.37 「添加并应用」像没点：根因与反馈改造（2026-12-15）

### 6.37.1 逐环取证（真实页面 + 网络日志）

在 dev-122 管理台按用户描述复现（白名单 CN+ASN 4134、禁止 US+ASN 4134）：

1. **条件提交了吗**：提交了。`POST /api/v1/fw/policy/entries` 在网络面板可见；白名单请求返回 `200`，禁止 US 请求返回 `400`。
2. **校验丢弃了吗**：是（仅禁止 US）。原因不是格式，而是 state 里没有 US 的国家集合：`deny_entries[2] 引用国家 US，但状态库里没有该国家的集合……`。白名单 CN+ASN 4134 两个集合都已生成，所以编译成功。
3. **写文件/列表渲染了吗**：成功路径写了，且 `GET /api/v1/fw/policy` 返回后列表立刻出现「国家 CN + ASN 4134」。
4. **确认窗口提示了吗**：内核已应用、pending 已生成，但确认入口只在「概览」页；策略卡附近只有 kv 里一行小字，用户看不到，所以主观感受是"点了没反应"。

**根因（三处叠加，均在反馈层，不在策略引擎）**：

- 添加动作先弹浏览器 `confirm()`，被拦截/误关时函数直接 `return false`，没有忙碌态、没有任何提示；
- 失败信息只写到页面底部的 `#planmsg`，与卡片相隔几屏，等于静默吞掉；
- 60 秒确认只在概览页有入口，策略卡没有倒计时与确认按钮，应用成功也像没成功。

### 6.37.2 改造内容

- 添加不再依赖浏览器 `confirm()`；按钮进入「提交中…」禁用态，卡片下方新增 `aria-live` 消息区（`#ae-msg` / `#de-msg` / `#geo-msg`）。
- 成功：列表立即重渲染并显示「已添加：…；已应用，需在 N 秒内点上方「确认生效」，否则自动回滚」。
- 失败：在对应卡片旁原样展示后端原因（含条目序号与不合法项，如国家 US 缺集合），输入框保留，改完可直接重试。
- 策略卡顶部新增待确认横幅：快照 ID + **每秒倒计时** + 「确认生效」「立即回滚」按钮；确认/回滚后横幅消失，概览页的确认/回滚也会同步刷新策略卡。
- 写盘成功但列表刷新失败时不再报「添加失败」，而是提示已保存并给出「重新加载」入口，避免重复提交。
- 前端补了国家码两位字母、ASN 正整数的显式校验；后端原有的条目序号级错误保持原样。
- geo 卡文案改为「**此卡只读**：只能查看或逐条清理，要按国家/ASN 生效请到白名单/禁止条目」。

### 6.37.3 验证证据（真实页面，同一会话）

| 步骤 | 结果 |
|------|------|
| 禁止条目填 ASN 13335 → 添加 | 无浏览器弹窗；按钮短暂禁用；列表出现「ASN 13335 # 测试 ASN 封禁」；横幅显示「剩余 50 秒」 |
| 点横幅「确认生效」 | 横幅隐藏，提示「已确认生效：内核规则与策略文件都已保留」 |
| 内核 | `deny_asn4` 中 `1.1.1.0/24` 命中 4 条重叠前缀；netns 源 `1.1.1.1` ping：100% 丢包，`deny_asn4 packets 3` |
| 移除该条（确认对话框接受） | 列表立即移除；`deny_asn4` 元素计数 0；同一来源 ping：3/3 通，计数归零 |
| 删除后故意拖到窗口过期再点确认 | 返回 409 `确认窗口已过期…`，内核与策略自动回滚到删除前，证明倒计时/回滚真实生效 |
| 禁止条目填 US + 4134 → 添加 | 卡片旁红字：`添加失败：策略校验失败: deny_entries[2] 引用国家 US，但状态库里没有该国家的集合…`；输入保留 |
| 960px 宽度 | 卡片无溢出、无横向滚动；页面 `scrollWidth == innerWidth` |

验证结束后已移除测试条目（白名单 CN/ASN 4134、禁止 ASN 13335），恢复为迁移后的基线策略，netns/veth 与临时文件清理，`pending` 为空，WeKnora 容器未重启。

### 6.37.4 未验证 / 边界

- 仅验证了 IPv4 的 ASN 封禁通断；IPv6 走同一渲染路径但未做流量取证。
- 确认倒计时基于浏览器本地时间；时钟漂移很大时显示会偏，最终以服务端过期判断为准（已实测过期返回 409）。
- 条目列表最多渲染 500 条，超出部分只在 JSON 编辑器可见（与迁移前的限制一致）。
- 浏览器核对仍使用临时管理员账号（验证后已恢复 `users.json`，账号数回到 1）。

---

## 6.38 条目类型化输入 + 集合仓库（2026-12-15）

### 6.38.1 原来的问题

上一轮把反馈闭环补齐了，但输入方式仍是三个裸文本框：国家要手打两位码、ASN 要手打数字。用户不知道：

1. 自己打的国家码/ASN 在库里到底有没有；
2. 生成了哪些集合、每个集合多少条、被哪条策略引用；
3. 集合能不能删、删了会影响谁——geo 卡当时只有只读回显。

结果就是"填了 US 点添加，红字说缺集合"，只能再跑到地理卡里猜着生成。

### 6.38.2 改法

**后端**（`internal/api/geo_collections.go`、`internal/api/geo_catalog.go`、`internal/api/policy.go`）：

- `GET /api/v1/geo/collections[?q=]`：返回三块数据
  - `collections[]`：`key / kind / label / name / entries / built_at / source / library_present / rebuildable / refs[]`；
    `refs` 是扫 `allow_entries`、`deny_entries` 得到的"白名单/禁止第 N 条"引用。
  - `countries[]`：国家码 + 国家名（来自已装 Country/City CSV）+ 是否已生成 + 条数；
  - `asns[]`：默认只回"已生成 + `geo.asns` + 策略引用"的小集合；带 `q` 时才扫整份 ASN 库按编号/机构名搜，最多 40 条。
- `POST /api/v1/geo/collections`：
  - `{action:"delete",key,confirm}`：只删 `state.geo` 里的集合，不碰内核；被条目引用且未带 `confirm` 时返回 **409 + `refs[]`**；
  - `{action:"rebuild",key}`：按当前 Country/City/ASN 库后台重建（复用 `launchGeoBuild`），返回任务 ID 与引用范围；自定义集合键拒绝并说明原因。
- 国家/ASN 候选直接从已装 CSV 读（`country_code/country_name`、`asn/as_name`），按文件大小 + 修改时间缓存，库一换自动失效；不内置会与库版本脱节的国家表。
- `POST /api/v1/fw/policy/entries` 新增条目时先查 `GeoIndex`，按条目序号逐项校验：
  `第 N 条：国家 JP 还没有集合——先在『地理与集合』卡片里生成该国家` / `ASN 64500` 同理。

**前端**（`web/index.html`）：

- 白名单/禁止条目两张卡都改为「先选类型（IP 段 / 国家 / ASN）→ 再填值」：
  - IP 段仍是 CIDR 文本框（支持 v4/v6、逗号/空格多个）；
  - 国家/ASN 换成可搜索多选：`CN · China · 19780 条`、`AS4134 · Chinanet · 15390 条`；未生成的项**不隐藏**，置灰显示「未生成」并带「生成」按钮，生成成功后自动勾选；
  - ASN 搜索走后端 `?q=`，可输入 `13335` 或机构名片段；
  - 客户端在提交前检查"选了但未生成"，服务端仍保留逐项校验作为兜底。
- 条目列表带条数：`国家 CN（19780 条）`、`ASN 13335（2863 条）`；缺集合时显示 `（缺集合）/（未生成）/（库里没有）`。
- 地理卡拆成「库 + 集合仓库」：
  - 上半：Country/City/ASN 三份库各自显示版本日期、网段数、大小，并各自带「下载/重下」按钮（凭据保存与下载拆开，避免选错库）；
  - 下半：集合清单显示条数、生成时间、被哪些条目引用；「重建/删除」前用 `confirm()` 列出受影响的条目（无引用则明确说"当前没有策略条目引用该集合"）。
- 条目增删后会刷新集合仓库，避免"刚加的引用不显示"。

不改策略引擎：仍写 `allow_entries / deny_entries`，白名单仍在 accept 链（-200）优先；快照 → 60 秒确认 → 超时回滚、待确认横幅与倒计时沿用上一轮实现。

### 6.38.3 单测

`internal/api/geo_collections_test.go`：

- 集合清单：条数、生成时间、refs（allow/deny 分别命中）、国家名来自库、未生成国家仍在清单里；
- ASN 候选：默认小集合、按编号/机构名搜索命中未生成的 ASN；
- 删除：被引用时 409 且回 `refs`；`confirm=true` 后从状态库消失；
- 重建：按库重新生成 `cn`，旧数据被替换；
- 自定义键拒绝一键重建；
- 条目接口：缺集合的国家/ASN 返回 400 并点名，生成集合后同一请求成功写入 `allow_entries`。

### 6.38.4 dev-122 真实验证（2026-12-15）

真实页面（SSH 隧道，960/961px 宽）+ netns 真实连通性：

| 步骤 | 结果 |
|------|------|
| 白名单卡选「国家」→ 搜索 `CN` | 下拉显示 `CN · China · 211 条`（当时库里是旧的 CN 集合）；面板 400px、页面 `scrollWidth == clientWidth`（溢出 0） |
| 勾选 CN → 添加并应用 | 列表出现「国家 CN（211 条）」；顶部横幅「剩余 54 秒」；`allow_geo4/6` 计数上升 |
| 点「确认生效」 | 横幅消失，提示「已确认生效」；`pending` 为空 |
| 集合仓库「重建 CN」 | 确认框列出「白名单第 3 条：国家 CN」；完成后提示「19780 个前缀」；清单 `CN China [cn] · 19780 条` |
| 完整策略「保存并应用」→ 确认 | `counts.allow_geo4=7978 / allow_geo6=11804`（合计 19780+2 条 IPv6 白名单），无编译错误 |
| netns：CN 源 `1.0.0.1` ping 宿主 | 2/2 通（放行） |
| netns：禁止集合源 `198.51.100.9` ping 宿主 | 0/2 通（`geo4` counter 2 packets drop） |
| 禁止卡选「ASN」→ 搜 `13335` → 添加并应用 → 确认 | 列表出现「ASN 13335（2863 条）」；`deny_asn4` 生效 |
| netns：AS13335 源 `104.16.0.5` ping 宿主 | 0/2 通（`deny_asn4` counter 4 packets drop） |
| 删除集合 JP（未生成→就地「生成」后 18307 条→删除） | 生成后面板显示「JP · Japan 18307 条 / 已生成，已自动勾选」；删除确认框写「当前没有策略条目引用该集合」；删除后清单不再有 JP |
| 删除 CN 的确认框 | 写明「以下 1 条策略条目会缺集合（应用时会被拒绝）：· 白名单第 3 条：国家 CN」 |
| 移除测试条目（CN 白名单、ASN 13335 禁止） | 各自经二次确认窗口后恢复基线：`allow_entries` 2 条 CIDR、`deny_entries` 1 条 CIDR，`pending=null` |
| 浏览器控制台 | 无 error/warn |

`make check` 在 dev-122 全绿（fmt + vet + 全部单测，含新增 5 组用例）。

### 6.38.5 未验证 / 边界

- 重建 CN 把集合从旧的 211 条换成按 Country 库的 19780 条（验证完成后策略已恢复基线，但集合数据保留为新结果）；重建前不会提示"条数会变化"，只提示引用范围。
- ASN 搜索每次输入都扫一遍 ASN 库（约 106 万行，命中上限 40 条），未做更细的分页/游标；超大库上首次搜索会有可感知延迟（目录已按文件签名缓存）。
- 只对 IPv4 做了 netns 流量取证；IPv6 走同一套渲染与集合路径，未单独压测。
- 删除/重建的引用扫描只覆盖 `allow_entries / deny_entries`；旧 `geo` 前缀列表不使用集合键，因此不会出现在引用里。
- 浏览器核对仍使用临时管理员账号（验证后已恢复 `users.json`，账号数回到 1），netns/veth 与临时脚本已清理。

---

## 6.39 修正：地理库与集合仓库放回策略区第三列（2026-12-15）

### 6.39.1 现象与定位

用户截图：配置页「白名单 / 禁止条目 / geo 集合」三列中，第三列仍是上一版的只读文案（「此卡只读…」），没有三库状态和集合清单。

逐项排查后确认**不是部署或缓存**：

| 检查 | 结果 |
|------|------|
| 线上页面与仓库文件 | `sha256sum /usr/share/secops/web/index.html` 与 `web/index.html` 完全一致 |
| 新结构是否存在 | 线上文件里 `georepo-*`、`集合仓库` 都存在；旧文案是第三列卡片自带的旧标记 |
| 接口 | 页面内 `GET /api/v1/geo/collections` 返回 200，6 个集合 / 312148 条前缀 |
| 缓存 | `/` 响应头 `Cache-Control: no-store`，且 `index.html` 随构建安装，不存在旧 HTML 缓存 |

**根因**：6.38 把集合清单渲染在「地理与账号」分组的 `#geocollections` 卡片里，而策略区第三列那张 `geo 集合` 卡原样保留；用户看的三列并排位置一直没有被替换。是渲染位置放错，不是数据或接口问题。

### 6.39.2 改法

- 策略区第三列改为「地理库与集合仓库」：
  - `#georepo-libs`：Country/City/ASN 三行，显示版本日期、网段数、大小，各带「下载/重下」；
  - `#georepo-colls`：集合清单（条数、生成时间、被哪些策略条目引用、重建/删除）；
  - `fw.json` 的 geo 前缀保留在「策略 geo 前缀（只读）」折叠区，仍可逐条清理；
  - 原「地理与账号」里的 `#geocollections` 卡片删除，避免同一份清单出现两处。
- 第三列的下载按钮直接走 `/api/v1/geo/download`；没配 License Key、数据源为本地 CSV 时在卡片内红字说明，不发请求。
- 空态与故障态都有明确文案：
  - 空库：逐行「未安装（edition）」+ 下载按钮；
  - 空集合：「还没有集合：在下方『地理与账号』里选国家后点『保存并生成集合』，或在条目下拉里点『生成』」；
  - 接口失败：显示 `集合清单加载失败：<原因>`（并说明已生效规则不受影响）+「重试」按钮；
  - 后端没返回 `libraries`：「接口没有返回库状态（后端版本可能过旧）」。
- 顺手修掉重复的 `id="geo-msg"`：数据源卡的消息改为 `geo-src-msg`，第三列保留 `geo-msg`。

### 6.39.3 真实验证（临时账号 + 隧道，2026-12-15）

| 宽度 | 布局 | geo 卡 | 溢出 | 旧文案 |
|------|------|--------|------|--------|
| 1280px | `386px × 3` 三列 | 3 个库行 + 6 个集合 + 引用/重建/删除 | `scrollWidth - clientWidth = 0` | 无 |
| 960px | `425px × 2` 两列（第三列换行） | 同上 | 0 | 无 |

- 模拟空库 + 空集合：卡片显示「接口没有返回库状态…」与「还没有集合…」，没有空白；
- 模拟接口失败（`geoCollsError='HTTP 503'`）：显示失败原因 + 重试按钮；
- 浏览器控制台：无 error / warn；
- `make check` 全绿；
- 验证时线上已有 6 个集合（含 CN 766、US 249355 等，非本次创建），本次未改动任何集合与策略数据；临时账号与隧道已清理。

---

## 6.40 追查：同一个 `cn` 集合的 766 / 19780 / 211（2026-12-15）

### 6.40.1 结论

`766` 是 state 里真实存在的当前值，但它是**只按江苏省筛出来的集合**，不是全国 CN；`19780` 才是全国 CN；`211` 是更早一次筛选构建的历史值（已被覆盖）。

| 值 | 实际含义 | 证据 |
|----|----------|------|
| 19780 | 全国 CN，不筛省/市 | 隔离 root 实测：Country 库 `CN` 19824 行 → 19780 前缀；City 库 `CN` 51531 行 → 19780 前缀（聚合后一致） |
| 766 | `province=JIANGSU` 的江苏集合 | 隔离 root 实测：City 库 `CN+JIANGSU` 1117 行 → 766 前缀；audit seq 6050/6051：`granularity=province`、`provinces=["JIANGSU"]`、`kind=city`、`built=["cn"]` |
| 211 | 更早一次按市/省筛选构建（历史值） | state 每个键只存最后一次，`cn` 的 BuiltAt 已被江苏构建覆盖 |

- **state.db**：`geo_key=cn`、766 条（v4=566 / v6=200）、`built_at=2026-12-15T12:23:35Z`（本地 20:23:35）、`source=MaxMind GeoLite2 City（本机 CSV）`；同目录 meta：City 版 `20261211` / 5678228 行 / 540 MB，Country 版 `20261211` / 1068874 行 / 72 MB。
- **接口**：`GET /api/v1/geo/collections` 的 `total_entries` 与每个 `collections[].entries` 都是 `len(state.Geo[key].Entries)`，没有分页或截断，也没有拿“源数据行数”充当条数；`countries[].entries` 同一来源。
- **前端**：集合清单的 `766 条` 与条目列表的 `（19780 条）` 读的是同一个 `entries` 字段，差异只是**取数时刻不同**——12:18 之前是上次构建的 19780，12:23 江苏构建覆盖后变 766，刷新后两处同步。
- **真实生效条数**：江苏构建后最后一次应用（12:26:47）的内核计数为 `allow_geo4=567 / allow_geo6=201`，与 state 的 766（566+200）基本一致，说明当时放行的确实只有江苏；随后策略已回到基线（当前无 CN 条目，`allow_geo4/6=1/1`），不存在“以为拦全了”的现网差异。

### 6.40.2 根因

`state.Geo` 只用集合键（`cn`）标识，不记录生成时的 `province/city` 过滤条件：一个「江苏省」集合和一个「全国」集合可以同名共存、互相覆盖，界面一律显示成「国家 CN」。所以 766 不是统计 bug，而是**筛选语义丢失**。

### 6.40.3 防护：条数体检

- 目录扫描（`geo_catalog.go`）顺带累计每个国家/ASN 在库里的网段行数（按库签名缓存，不额外扫盘）；
- 集合视图对每个国家/ASN 集合计算 `expected`（库内行数），当 `expected ≥ 200` 且 `entries < 5% × expected` 时标 `suspicious` 并给出 `suspicion` 文案；
- 被策略引用的偏低集合额外追加顶格警告（`warnings`），提示“应用后只会覆盖这一部分”；
- 界面显示「⚠ 条数偏低」徽标 + 原因行（含库内行数与占比），「重建」变为主按钮「重建（补全）」。

实测 dev-122（真实数据）：

| 集合 | 条数 | 库内行数 | 占比 | 徽标 |
|------|------|----------|------|------|
| `cn` | 766 | 19824 | 3.9% | ⚠ 条数偏低 |
| `us` | 249355 | 251784 | 99.0% | 无 |
| `ru` | 25467 | 25707 | 99.1% | 无 |
| `jp` | 18307 | 18309 | 100% | 无 |
| `asn:13335` / `asn:4134` | 2863 / 15390 | 2863 / 15390 | 100% | 无 |

960px 与 1280px 均无横向溢出，控制台无 error / warn。

### 6.40.4 单测

- `TestCollectionSuspicionThresholds`：766/19824 命中、19780/19824 不命中、`expected<200` 不判、5% 边界、空集合不判；
- `TestGeoCollectionsFlagsPartialCountryCollection`：1000 行库 + 10 条集合 → 标记 + 引用警告；999 条（全国规模）不误报；
- `make check` 全绿。

---

## 6.41 管理台实时监控开关：热启停、目录校验与真机证据（2026-12-15）

### 6.41.1 改法

之前实时监控只能改 `config.json` 的 `av.realtime_enabled` / `av.realtime_dirs` 再重启 secopsd，
页面上只有一行只读状态。现在「扫描与防护 → 扫描引擎」卡片底部有完整入口：

- **开关 + 监控目录编辑**：勾选「启用实时监控」，目录一行一个（留空回退增量/全盘/基础扫描根）；
- **落盘位置**：只写数据目录的 `runtime-settings.json`（0600）的 `realtime` 段，
  `config.json` 仍是只读基线，删掉该段即回基线；
- **热生效**：`av.WatchRealtime` 从"启动一次就退出"改成 supervisor，每 2 秒比对一次
  `enabled + dirs` 快照，按需启停/重启子 `inotifywait` 进程。关闭时先 `close(stop)` 再等
  `done`，确认进程回收；目录变更则先停旧进程再按新目录起。**不需要手工重启 secopsd**；
- **依赖与目录检查**（保存时就给出可行动原因，不静默）：
  - 提交的目录必须是绝对路径、当下存在、是目录且可读（`av.ValidateRealtimeDirs`）；
  - 开启时若一个可监控目录都没有 → 400「至少填一个绝对路径，或先设置扫描根」；
  - 缺 `inotifywait` → 保存成功但返回安装引导（apt/dnf/zypper），装好后约 2 秒自动开始；
- **状态回显**（`GET /api/v1/av/status` 的 `realtime` + 新接口 `GET/POST /api/v1/av/realtime`）：
  运行中显示监控目录数、队列长度、已送检/命中/丢弃、**最近命中时间**（新增 `last_hit_at`，
  只有真正命中才更新，队列里走过不算）与最近送检时间；未启用写明"只跑定时全盘/增量扫描"；
- **真实失败原因**：inotifywait 的 stderr 收进 4KB 缓冲，退出时把原文带进 `last_error`；
  watch 配额用尽会追加「调大 `fs.inotify.max_user_watches`（如 524288）或缩小监控目录」；
  连续 5 次异常退出发慢到 30 秒重试并标 `running=false`，不再显示"正在重启"这种空话；
- **审计**：开关变更写 `av.realtime.update`（enabled/dirs），子进程启停写 `av.realtime`
  （start/stop，含原因与目录），依赖/目录预检失败按原因去重写入，不会每 2 秒刷一条。

### 6.41.2 真机验证（dev-122，2026-12-15）

环境：Ubuntu 24.04，ClamAV 1.5.5（clamd 在跑）、YARA 4.5.0、LMD 1.6.6、`inotify-tools` 已装，
`max_user_watches=65536`，maldet 自己的 inotifywait 常驻。

| 步骤 | 证据 |
|------|------|
| 页面开启 | 管理台（临时账号经 18443 隧道）勾选启用、目录 `/var/www/secops-rt-test`、点「保存实时监控」→ 提示"supervisor 每 2 秒比对一次配置…无需重启"；3 秒后卡片显示「运行中 · 监控 1 个目录 · 队列 0」，`ps` 可见 `inotifywait -m -r -q -e close_write,create,moved_to … /var/www/secops-rt-test` |
| 投放样本 | EICAR（68 字节）落地 → 页面状态「已送检 3 · 命中 2」「最近命中 2026/12/15 22:36:12」；隔离区 2 条，签名 `{HEX}test.test.eicar.1040.UNOFFICIAL`，action=quarantine，原目录已空 |
| 审计链路 | `av.detect`（路径/签名/id）→ `av.scan`（`mode=realtime`、`hits=1`、`quarantined=1`、`duration_ms=62`、`engine_note` 含 YARA）→ `av.alert`（mail/webhook 均尝试投递）→ 关闭时 `av.realtime stop` |
| 告警 | `av.alert` 记为 `error`：本机到 `smtp.exmail.qq.com:587` DNS/连通超时、企微 webhook `context deadline exceeded`；链路已触发并留审计，投递失败是环境网络限制（与 6.19 一致） |
| 页面关闭 | 取消勾选再保存 → 卡片「未启用 · 只跑定时全盘/增量扫描」，`ps` 中本功能的 `inotifywait` 已消失（`CHILD_GONE`），`runtime-settings.json` 为 0600、`realtime.enabled=false` |
| 依赖/配额提示 | 用默认回退目录（`/home /root /tmp /var/www /opt /srv /usr/local`）开启时，与 maldet 的 inotify 相加超过 65536 watch → 状态直接显示「inotifywait 已退出：Failed to watch /home; upper limit on inotify watches reached!；…调大 max_user_watches 或缩小监控目录」 |

验证后清理：测试样本 `purge` 回 0、测试目录删除、`realtime` 覆盖段删除（回 `config.json` 基线）、
临时账号从 `users.json` 还原、临时工具与隧道停止；`secopsd`/`secops-web` 均为 active。

### 6.41.3 单测

- `TestRuntimeSettingsRealtimeApply`：开关/目录覆盖生效；只写开关不清空已配置目录；
- `TestValidateRealtimeDirs`：不存在 / 不是目录 / 相对路径 / 不可读（root 下跳过）逐项给原因；
- `TestRealtimeSupervisorStates`：关闭 → 目录不存在 → 没有可监控目录 → 缺依赖 → 关闭，
  断言文案与"不启动子进程"（用空 PATH 让依赖检查确定性失败）；
- `TestInotifyExitMessage`：stderr 原文保留、watch 配额引导、主动停止不报成错误；
- `TestAVRealtimeGetAndUpdate`：GET 默认未启用；相对路径/不存在目录/无可监控目录均 400；
  合法目录保存后内存与 `runtime-settings.json` 同步；只关开关保留目录；
- `make check`（dev-122）全绿。

### 6.41.4 已知限制

- 实时监控仍是"发现即隔离"，不做写入拦截（要 fanotify/LSM）；
- watch 配额是整机资源：装了 LMD/maldet 的机器上同时盯多个大目录容易触顶，
  入口只负责把真实原因和调法显示出来，不会替用户改内核参数；
- 保存接口只校验目录"当下可用"，目录后来被删/权限变化由 supervisor 每 2 秒复查并在状态里说明。

---

## 6.42 地理集合层级命名：键跟选择走 + 历史 `cn` 的来源不明标记（2026-12-16）

6.40 追查出的根因是**筛选语义丢失**：`state.Geo` 只按集合键存，`cn` 既可能是全国也可能只是江苏。
本节把键改成"由实际选择推导"，并给无法确认口径的旧集合加上标记与处置入口。

### 6.42.1 命名规则

键只由用户实际选到的那一级推导（`internal/geo/naming.go`），省/市名先做 slug（小写、非 `[a-z0-9]` 折叠成 `-`）：

| 选择 | 集合键 | 展示名 |
|------|--------|--------|
| CN | `cn` | `CN` |
| CN + Jiangsu | `cn-jiangsu` | `CN · Jiangsu` |
| CN + Jiangsu + Nanjing | `cn-jiangsu-nanjing` | `CN · Jiangsu · Nanjing` |

- 不同层级天然不同键，**互不覆盖**；生成入口与 API 都按同一规则算键，不接受"两个字母键装一个省"。
- **选了城市必须同时选省/州**：库里的城市名可能跨省，否则直接 400 并说明原因。
- 策略条目仍然写 `countries`，值可以是层级引用（`CN` / `CN-jiangsu` / `CN-jiangsu-nanjing`），
  编译时按层级**精确**取集合，不再把省/市集合折算进国家（`policy/geo.go`）；缺这一层级的集合明确报错，不产出空集合。
- `state.Geo` 新增 `params`（country/province/city），SQLite 自动补列（`ALTER TABLE geo ADD COLUMN params`）；
  旧行 `params` 为空 = 生成参数不可考。旧 `city:<国家码>` 键仍按国家解析，保持历史行为。

### 6.42.2 界面

- **生成入口改三级联动**：国家输入 + 省/州下拉 + 城市下拉，省/市列表来自 City 库
  （新接口 `GET /api/v1/geo/hierarchy?country=CN`，首次扫一遍 566 MB City CSV，
  之后读 `state/geo/city-hierarchy.json`，按「路径|大小|mtime」签名失效）；下拉项直接标「已生成 N 条 / 未生成」，
  下面实时预览「将生成集合键：cn-jiangsu · 显示名：CN · Jiangsu」。没有 City 库或多选国家时明确置灰并说明原因。
- **条目编辑器国家选择升级为层级树**：国家前 `▸` 展开省/州，再展开城市；勾选哪一级就引用哪一级，
  右侧显示「N 条 / 未生成」，未生成可就地「生成」并自动勾选；已选的层级引用在条目列表里显示成
  `CN · Jiangsu（766 条）`，缺集合显示「缺集合」。
- **集合清单按层级分组**：同一国家/ASN 一个分组头（`CN · China 全国 1 · 省级 2 · 市级 1 · 2220 条前缀`），
  子级缩进显示父子关系；生成/重建后清单强制刷新（`loadGeo()` 里改为 `loadGeoCollections(true)`）。

### 6.42.3 历史数据处置

- 旧 `cn`（38 条，最后一次是 12-15 22:19 按济南筛的构建，`params` 为空）在清单里标
  **「⚠ 条数偏低」「来源不明」**，原因行写明"旧数据没有记录生成时的省/市筛选参数，无法确认它是不是全国"；
- 两个动作：**「按全国重建」**（`rebuild` 对两位字母旧键按全国生成，覆盖原键；生成后仍需重新应用策略）
  与 **「弃用」**（删除该键，确认框会列出仍引用它的策略条目，提示改用带层级的新键）；
- 切回国家级粒度时自动清掉 `runtime-settings.json` 里残留的 `provinces`/`cities`
  （本次实测把 `["Jiangsu"]` / `["Nanjing"]` 清空），避免"参数还在、但从未生效"的误导。

### 6.42.4 真机验证（dev-122，2026-12-16）

City 库：GeoLite2-City-CSV `20261211`、5678228 行、540 MB；逐行统计（`country_code/state_prov/city_name`）。

| 生成（页面三级联动） | 集合 | 前缀数 | 构建命中行数 | 库内同区域行数 |
|----------------------|------|--------|--------------|----------------|
| CN + Jiangsu | `cn-jiangsu` | 766 | 1117 | 1117 |
| CN + Jiangsu + Nanjing | `cn-jiangsu-nanjing` | 211 | 233 | 233 |
| CN + Beijing（省级） | `cn-beijing` | 1205 | 1424 | 1424 |

- **层级不覆盖**：同一时刻 `cn=38`、`cn-jiangsu=766`、`cn-jiangsu-nanjing=211`、`cn-beijing=1205` 并存，
  `GET /api/v1/geo/collections` 回显 `level/parent_key`（1/`cn`、2/`cn-jiangsu`）与分组计数。
- **netns 验证同一来源不同粒度通断**：`vgeo0`(192.168.150.1/24) ↔ `nsgeo` 内 `vgeo1`(192.168.150.2/24)，
  根侧 `python3 -m http.server 18080`；测试源用集合里的真实地址：
  南京 `1.13.0.5`（`cn-jiangsu` 与 `cn-jiangsu-nanjing` 首条均为 `1.13.0.0/20`）、北京 `1.92.1.5`（`cn-beijing` 首条 `1.92.0.0/16`）。

| 临时 `deny_entries` | 1.13.0.5（南京） | 1.92.1.5（北京） |
|---------------------|------------------|------------------|
| 基线（无测试条目） | CONNECT_OK | CONNECT_OK |
| `CN-Jiangsu` | **CONNECT_FAIL（超时）** | CONNECT_OK |
| `CN-Beijing` | CONNECT_OK | **CONNECT_FAIL（超时）** |
| 还原备份后 | CONNECT_OK | CONNECT_OK |

  每次 apply 都产生快照并在 60 秒确认窗内用返回的 token `secops fw confirm` 生效；
  验证后 `cp /tmp/fw.json.bak` 还原并再次 apply+confirm，`diff` 与备份一致，netns/veth/监听/临时文件全部删除，
  `secopsd`/`secops-web` 均 active，未改 ufw 与默认策略。
- **布局**：1280px（`documentElement.scrollWidth=1265`）与 960px（945）均无横向溢出；
  960px 下三级下拉同排、集合清单与分组头正常换行；控制台无 error。
- **`make check`（dev-122）全绿**（gofmt + vet + `go test -race ./...`）。

### 6.42.5 单测

- `TestSlug`/`TestCollectionKey`/`TestCollectionLabel`/`TestValidCollectionRef`：slug 折叠、
  三层键推导、城市缺省报错、层级引用格式；
- `TestGeoHierarchy*`：省/市清单、已生成标记与条数、缓存签名失效；
- `TestGeoSettingsCityBuildUsesProvince`：省级 `cn-beijing` 与市级 `cn-fujian-fuzhou` 保存即生成，键与 `params` 正确；
- `TestGeoSettingsClearsProvinceResidue`：切回国家级时清空残留 `provinces`；
- `TestGeoSettingsScopeValidation` / `TestGeoCollectionRebuild*`：非法粒度、旧自定义键不能安全重建等错误文案；
- `go test ./internal/policy -run Geo`：层级引用精确解析、缺该层级报错、旧两字母键保持旧文案。

### 6.42.6 已知限制

- 首次打开层级联动要扫一遍 City 库（dev-122 566 MB 约二十秒），之后走落盘缓存；
- 条目下拉只搜索"已展开"的省/市（界面有提示：先展开国家），避免一次拉全库；
- 直辖市等省/市同名时按三段生成（市级 Beijing 是 `cn-beijing-beijing`），这是为了不与省级 `cn-beijing` 互相覆盖；
- 生成/重建只改 state，防火墙仍要重新应用一次才生效。

---

## 6.43 fail2ban 模板管理：可读失败原因、可配置日志路径、可删除/新增（2026-12-16）

管理台启用模板时暴露了三个问题：nginx 模板只回原始 `open ... no such file or directory`；
`sshd-ddos` 报 `ERROR: No failure-id group`；日志路径不能改、模板不能删也不能加。
本节一并修掉，并在 dev-122 上做了真机验证。

### 6.43.1 回放失败先翻译成"原因 + 照做步骤 + 可复制片段"（问题 1）

新增 `internal/f2b/diagnose.go`：`DiagnoseDryRun` 按"日志 → filter → 回放结果"顺序定位，
管理台的预览与启用闸门都走同一份诊断。

| code | 触发 | 给用户的动作 |
|------|------|--------------|
| `logpath_invalid` | 相对路径 / 带换行 / 未规范化 | 用「改日志」填规范化绝对路径 |
| `log_missing` | 日志不存在（nginx 场景） | 判断本机有没有 nginx：没有就说"模板不适用，删除或改日志"；有就给 **A 段 http / B 段 server 两段可复制配置** + `nginx -t` + reload + 访问一次让日志出现 |
| `filter_missing` | `filter.d/<name>.conf` 不存在 | 点明这是"上游 filter 在本机不适用"，并说明 `fail2ban-regex` 会把不存在的 filter 名当成正则字面量（所以报 `No failure-id group`）；动作：换本机已有 filter / 删除模板 / 新增模板写 failregex |
| `filter_invalid` | filter 存在但没有 `<HOST>` | 上游规则不合规；换 filter 或自建规则 |
| `no_match` | 日志可读但 2 MiB 内命中 0 | 核对日志格式、手工 `fail2ban-regex`、或先用影子期观察 |
| `regex_error` | 工具执行失败 | 手工复核 + `fail2ban-client -t` |

启用被拒绝时把 `prob.Text()` 整段返回，页面 `alert` 里就是中文原因、编号步骤与 nginx 片段：

```
启用前回放失败，拒绝启用。
nginx 日志 /var/log/nginx/access.secops.log 不存在：当前 nginx 没有按 secops 片段记录这份日志
照做步骤：
  1) 把下面 A 段加进 /etc/nginx/nginx.conf 的 http { } ...
  3) sudo nginx -t && sudo systemctl reload nginx
可复制的配置（A 段放 http 块、B 段放站点 server 块）：
log_format secops '...';
access_log /var/log/nginx/access.secops.log secops;
...
```

### 6.43.2 sshd-ddos / postfix-sasl 改用上游 filter+mode（问题 2）

dev-122（Ubuntu 24.04 / Fail2Ban v1.0.2）上 `filter.d/sshd-ddos.conf` 根本不存在：
上游 0.10 起把 sshd 的 ddos 规则并入 `sshd.conf` 的 mode，`postfix-sasl` 同理并入
`postfix.conf`。`Params` 新增 `mode`（渲染为 `mode     = ...`）：

| 模板 | 原 filter | 现 filter + mode |
|------|-----------|------------------|
| sshd-ddos | `sshd-ddos`（本机不存在） | `sshd` + `ddos` |
| postfix-sasl | `postfix-sasl`（本机不存在） | `postfix` + `auth` |

真机回放 `/var/log/auth.log`：`4490 matched / 5324 missed`，影子期启用后
`fail2ban-client status sshd-ddos` 正常运行。`wordpress-auth` 没有可替换的上游 filter，
保留原样并在缺失时按 6.43.1 给出"删除 / 自建"动作。

### 6.43.3 日志路径可配置 + 模板删除 + 手工新增（问题 3）

新增 `internal/f2b/templates_store.go`：本地增删改落 `/var/lib/secops/f2b-templates.json`
（0600，不回写 `config.json`），结构见 `deploy/fail2ban/README.md`。

- **改日志**：每行模板都有「改日志」，存 `overrides[name].logpath`；预览/启用都按覆盖值渲染。
  `logpath` 允许任意规范化绝对路径（`/opt/...` 也可以），仍拒绝相对路径与换行。
- **删除**：`DELETE /api/v1/f2b/templates?name=&confirm=true` 移除
  `jail.d/<name>.local` 与自建 filter（内容一致才删，不误删发行版同名文件），
  `-t` 失败自动恢复；内置模板记为 `removed`，从列表隐藏。
- **新增**：`POST /api/v1/f2b/templates` 填名称、filter、日志路径、阈值、port/desc 与
  `filter_text`（可选）。`filter_text` 必须含 `[Definition]`/`failregex` 且**有且仅有一个 `<HOST>`**；
  本机没有该 filter 又没填规则直接 400，并说明缺什么。
- 所有改动写审计：`f2b.template.save` / `f2b.template.delete`（不含日志内容）。

### 6.43.4 真机顺带发现的静默失效：backend=polling

第一次真机验证时，模板"启用成功、jail 在跑"，但
`fail2ban-client get nginx-secops-trap logpath` 显示 `No file is currently monitored`：
Debian/Ubuntu 的全局 backend 是 systemd/auto，**`logpath` 被忽略**，jail 实际在读 journal。
现在 `Render` 对文件日志默认写 `backend = polling`，修复后同一个验证显示
`File list: /var/log/secops-verify/secops-trap.log`。这条不改会让"非默认日志路径"整体失效。

### 6.43.5 真机验证（dev-122，2026-12-16）

`secops` 二进制与 `web/index.html` 部署后重启 `secopsd`/`secops-web`，全部通过 API（root unix socket）驱动：

| 场景 | 结果 |
|------|------|
| nginx-secops-scan 预览 | `code=log_missing`、中文原因、含 `log_format secops` 的片段、5 条步骤 |
| nginx-secops-scan 启用 | 400 拒绝，错误里带同一份原因/步骤/片段，未写 `/etc/fail2ban` |
| wordpress-auth 启用 | 400 拒绝；`上游 filter 在本机不适用` + 可用 filter 列表 + 删除/新增动作；保留 `No failure-id group` 原始报错 |
| sshd-ddos 预览 | 渲染 `mode     = ddos`，回放命中 4490 条（不再报 No failure-id group） |
| sshd-ddos 影子期启用 | `-t` 通过、reload 成功、`fail2ban-client status sshd-ddos` 正常；随后停用 |
| 非默认日志路径 | `nginx-secops-trap` 改 `logpath=/var/log/secops-verify/secops-trap.log` → 启用 → jail 写该路径、`-t`/reload 通过、运行态 `File list` 指向该文件 |
| 删除模板 | `wordpress-auth` 删除后 `status.templates` 只剩 10 个，其它模板不受影响 |
| 手动新增 | `secops-verify-manual`（自建 failregex，命中 2 条）→ 启用 → `filter.d` 写入、`-t` 通过、jail 运行；再删除后 jail/filter 文件均移除 |
| 清理 | 临时日志目录、临时模板与 jail 文件删除，`fail2ban-client -t`/reload 通过，jail 回到 `nginx-botsearch, nginx-http-auth, sshd`；未改 ufw 与默认策略 |

### 6.43.6 接口

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/f2b/status` | 模板多了 `custom`/`overridden`/`log_present`/`filter_text`，以及"本机无 nginx"的提示 |
| POST | `/api/v1/f2b/jail` | 预览响应新增 `diagnosis {code,reason,steps,snippet,detail}`；启用失败同样带这段 |
| POST | `/api/v1/f2b/templates` | 改内置参数（日志路径等）或新增/编辑手工模板 |
| DELETE | `/api/v1/f2b/templates?name=&confirm=true` | 删除模板并清理 jail/filter 文件 |

### 6.43.7 单测

- `internal/f2b`：`TestDiagnoseMissingNginxLogGivesSnippet` / `…MissingNginxExplainsNoNginx` /
  `…MissingFilterExplainsUpstream` / `…NoMatch` / `…InvalidLogPath`；
  `TestTemplateStoreRoundTrip`（0600、覆盖/自定义/删除合并）、`TestCustomTemplateValidate`、
  `TestRemoveJailFilesAndRollback`（只删自己写的 filter、`-t` 失败恢复）；
  `TestUpstreamModeTemplates`（sshd-ddos/postfix-sasl 的 filter+mode）、`TestLogPathMustBeAbsolute`、
  `TestBackendRender`（默认 polling）。
- `internal/api`：`TestF2BTemplateLogPathOverride`、`TestF2BCustomTemplateCRUD`、
  `TestF2BCustomTemplateRequiresFilterSource`、`TestF2BTemplateDeleteUnknown`。

### 6.43.8 已知限制

- 内置模板删除只是"从本机列表隐藏"（`f2b-templates.json` 的 `removed`）。
  要恢复：用同一个名字 `POST /api/v1/f2b/templates`，或删掉该文件里对应项。
- 自建 filter 的语法仍由 `fail2ban-regex` / `fail2ban-client -t` 兜底，`ValidateFilterText`
  只挡"缺段/缺 `<HOST>`"这类必然失败的写法。
- 手工模板按单一 `failregex` 场景设计；多行/复杂 filter 仍建议维护 `filter.d/*.conf` 后用
  「新增模板」引用它。
- 删除模板会停掉对应 jail 并释放其封禁（nft 集合随 jail 一起回收）。

---

## 6.44 蜜罐默认开启：nginx 侧自动接入 + 日志预建 + logrotate（2026-12-16）

### 6.44.1 之前的状态（三个断点）

| 断点 | 现象 |
|------|------|
| 蜜罐 `location` 只写在 `deploy/nginx/secops-anti-scan.conf` 片段里 | `secops nginx-log`（0c5fac6）只接 `log_format` + `access.secops.log`，装完机器上没有任何蜜罐 location，jail 再开也是空跑 |
| `nginx-secops-trap` 模板 `Enabled: false` | 默认不生效，等于"有这个功能但要人手工开" |
| 没有 logrotate、也不预建日志文件 | `secops-trap.log` 第一次命中才出现；更糟的是 fail2ban 的 `logpath` 不存在会**启动失败**；日志长期无限增长；轮转后 nginx 不重开文件，新文件一直是空的 |

### 6.44.2 改法

| 能力 | 实现 |
|------|------|
| 蜜罐 location 自动注入 | `secops nginx-log` 在**每个 http 上下文 `server {}`** 里幂等追加 `location ~ ^/(secops-trap\|\.secops-canary) { access_log .../secops-trap.log secops; return 404; }`；已有等价 location（匹配串含 `secops-trap`/`.secops-canary`，或已把日志写到蜜罐文件）直接复用，绝不重复写（重复 location 会让 `nginx -t` 报 duplicate） |
| 日志文件预建 | 配置通过 `nginx -t` 后、reload 前建好 `secops-trap.log`（`0640 root`，只建不截断）；`nginx -t` 自己也会先把文件建出来——两条路都保证"jail 启用前文件已存在" |
| 默认开启 | 模板 `Enabled: true`，`Render` 出来的 jail 就是 `enabled = true`（有单测锁住两者一致）；`install.sh` 第 7.2 步跑 `secops f2b jail nginx-secops-trap --enable` |
| logpath 存在性校验 | `secops f2b jail` 在启用前检查日志：缺失就**跳过而不是写 `enabled=true`**（fail2ban 起不来比没启用严重）；`--force` 可强行写 |
| logrotate | 写 `/etc/logrotate.d/secops-nginx`（内容相同不重写）：两份日志同组轮转，`daily / rotate 14 / compress / create 0640 root root`，`postrotate` 用 `kill -USR1 $(cat /run/nginx.pid)` 让 nginx 重开文件 |
| 回放闸门重新划线 | 有数据却命中 0 条 → 仍然**拒绝**（规则与日志格式不匹配）；日志存在但**一条记录都没有** → 允许启用，但审计记 `verified=false`、`verify_note` 写清原因、响应带 `warnings`（默认开启的蜜罐日志天生是空的，不能要求人工先造流量） |
| 重复部署幂等 | 配置内容不变 → "无需改动"；jail/filter 与目标状态一致（忽略"生成时间"那行）→ 不重启 jail；logrotate 内容一致 → 不重写 |

### 6.44.3 命令

```bash
sudo secops nginx-log --dry-run          # 先看要改什么（含蜜罐 location 落在哪些文件）
sudo secops nginx-log                    # 接入/补齐（幂等）；--no-trap 只接访问日志，--trap-log-path 改蜜罐日志路径
sudo secops f2b jail nginx-secops-trap --disable   # 一键停用蜜罐封禁
sudo secops f2b jail nginx-secops-trap --enable    # 再开启
```

`maxretry=1` + `bantime=2592000`（30 天）意味着**访问一次就封一个月**，误点链接、不看
robots.txt 的善意爬虫、预览机器人一样吃满。只想观察不封就用管理台的「影子期」
（`banaction=dummy`）。细节与代价写进了 [secops-anti-scan.conf](deploy/nginx/secops-anti-scan.conf)
和 [deploy/fail2ban/README.md](deploy/fail2ban/README.md)。

### 6.44.4 dev-122 真机验证（2026-12-16）

环境：Ubuntu 24.04 / nginx 1.24.0 / Fail2Ban 1.0.2 / `sites-enabled/default` 故意**没有** server 级
`access_log`（全靠 http 层继承，正好覆盖"只继承日志的站点"这条路径）。先清掉本功能相关痕迹
（`conf.d/secops-access-log.conf`、`logrotate.d/secops-nginx`、`secops-trap.log`、trap jail）再跑安装。

| 步骤 | 结果 |
|------|------|
| 干净状态 | `secops-trap.log` 不存在、`logrotate.d/secops-nginx` 不存在、`default` 里 `secops-trap` 命中 0 |
| `install.sh` | `http 上下文：/etc/nginx/conf.d/secops-access-log.conf（新建）`、`server 块追加 access_log：1 个文件`、`蜜罐 location：2 个 server`、`logrotate：新建`、`nginx -t 通过，已 reload`；备份 `.secops-bak-1797409296-default` |
| 日志先于 jail | 装完 `secops-trap.log` 已存在（`mode=644 root:root size=0`），随后才写 jail |
| jail | `jail.d/nginx-secops-trap.local` 里 `enabled = true`、`bantime = 2592000`、`backend = polling`、`ignoreip` 默认本机+私网；`fail2ban-client status` 里出现 `nginx-secops-trap`，`File list: /var/log/nginx/secops-trap.log` |
| 命中 | 本机 `curl http://127.0.0.1/secops-trap/` → `HTTP 404`，`secops-trap.log` 落 `127.0.0.1 - - [...] "GET /secops-trap/ HTTP/1.1" 404 162`；`access.secops.log` 里**没有**这条（不重复计数） |
| 真封 + 30 天 | 回环/私网默认在 `ignoreip`（`ignoreself=True`），本机又没有公网入向 80；用临时 jail 覆盖（`ignoreself=false`、`ignoreip=10.0.0.0/8`）制造非白名单源 → fail2ban `Found 127.0.0.1` → `Ban 127.0.0.1`，`Currently banned: 1`，`bantime` 查询 `2592000`，`nft` 集合 `addr-set-nginx-secops-trap` 里有 `127.0.0.1`，再访问 `curl` exit=7（`HTTP 000`，被 `reject`）；`unbanip` 后 `HTTP 404` 恢复正常；临时覆盖已删除并 reload，`ignoreip`/`ignoreself` 回到默认 |
| fail2ban 重启 | `systemctl restart fail2ban` → active，5 个 jail 全在（证明 logpath 存在时默认开启不会拖垮服务） |
| 轮转 | `logrotate -f /etc/logrotate.d/secops-nginx` → 两份日志各自生成 `.1`、新文件 `0640 root:root`，nginx 主进程 PID 不变（4013022）；轮转后再访问，新 `secops-trap.log` 与 `access.secops.log` 都有新行（`kill -USR1` 生效） |
| 重跑安装 | 输出 `无需改动：… 已有等价 log_format/access_log`、`nginx-secops-trap 已是目标状态，无需改动（重复部署不会重复重启 jail）`；三份文件 md5 前后一致；`grep -c 'location ~ ^/(secops-trap'` 仍是 2（没有重复注入）；`nginx -t` 通过 |
| `access.log` 不受影响 | 重跑前后 `access.log` 2816768 → 2816854 字节，末尾是本次 `GET /` 的 200 行 |
| scanwatch 不重复计数 | `runtime-settings.json` 里 `scanwatch.logs` 仍是 `/var/log/nginx/access.log` + `/var/log/nginx/access.secops.log`，全文 `secops-trap` 出现 0 次 |
| 一键停用/再启用 | `--disable` → jail 列表少一个、文件 `enabled = false`；`--enable` → 回到 5 个 jail、`enabled = true`；两次都 `fail2ban-client -t` 通过 |

### 6.44.5 单测

- `internal/nginxlog`：`TestPlanAddsHTTPAndServerLog`（两个 server 都注入 location、只继承日志的
  server 不加 secops `access_log`）、`TestPlanTrapLocationIdempotent`（首轮 1 个 location，二轮
  `TrapReused=1` 且无改动）、`TestPlanReusesUserTrapLocation`（用户已有等价 location 不重复注入）、
  `TestPlanNoTrap`、`TestEnsureLogFile`（0640、不截断、目录缺失报错）、`TestEnsureLogrotate`
  （created/none/updated/skipped + 含 `kill -USR1`）。
- `internal/f2b`：`TestScanTemplatesUseBanAction` 里锁定"蜜罐默认开、另两条默认关"、
  `TestTrapJailRendersEnabled`（`enabled = true` / `maxretry = 1` / `bantime = 2592000` /
  `backend = polling`）、`TestLogEmpty`（空日志 ≠ 命中 0 条）。
- `cmd/secops`：`TestSameJailState`（只有"生成时间"不同算一致，启用状态或 filter 变了算不一致）。

### 6.44.6 已知边界

- 蜜罐 `location` 注入到**每个** server（含只继承 http 层日志的站点）：location 只影响
  `/secops-trap`、`/.secops-canary` 这几条路径，它们本来也是 404；代价是这几条命中不再进
  `access.log`/`access.secops.log`（改记 `secops-trap.log`），这是刻意的——否则 scanwatch 会重复计数。
  显式写 `access_log off` 的 server 仍然跳过。
- 只预建 `secops-trap.log`；`access.secops.log` 仍由 nginx 首次写入时创建（scanwatch 对缺文件有容错）。
- 无公网入向 80 的机器（本机经 NAT 只开放 SSH）无法自然产生外部命中；真实封禁链路是用临时
  `ignoreself/ignoreip` 覆盖验证的，验证后已还原默认。生产上看到的第一条命中通常来自公网扫描器。
- fail2ban 数据库会 `Restore Ban` 历史封禁：本次验证中旧记录 `203.0.113.9` 在 jail 首次创建时被恢复，
  已手工 unban。
- `logrotate` 片段用 `create 0640 root root`（不跟随 Debian `adm` 组）：fail2ban 与 secopsd 都以
  root 读日志，管理员若习惯用 `adm` 组看日志，可自行改成 `root adm`。

---

## 7. 测试与交叉编译

```bash
make check                                  # 格式 + vet + 单测（-race）
make arm64                                  # GOOS=linux GOARCH=arm64 交叉编译
go test ./internal/netutil -run TestRange -v # 区间转前缀（GeoIP 正确性）
go test ./internal/geo -v                     # GeoLite2 Country/City/ASN 转换、安装与元数据、按省/市/ASN 筛选
go test ./internal/policy -run 'Geo|Entry' -v # 条目级国家/ASN 展开、缺库报错、白名单优先警示
go test ./internal/api -run 'TestPolicySourceEntries|TestGeoBuildASN' -v # 条目接口与 ASN 构建
go test ./internal/api -run 'TestGeoCollection|TestPolicySourceEntriesRejectsMissingCollection' -v # 集合仓库清单/引用/删除/重建与缺集合校验
go test ./internal/policy -v                 # 冲突阻断 / allow_only 校验 / 端口白名单 / docker 段
go test ./internal/distro ./internal/fw -v   # 发行版家族映射、nftables 安装计划、快照表名
go test ./internal/docker -v                 # docker ps 端口映射解析、网桥发现
go test ./internal/av -v                     # 隔离-还原往返、系统路径保护、安装计划、增量游标、告警通道
                                            # 含实时监控 supervisor 状态、目录校验、inotify 退出原因
go test ./internal/api -run 'TestAVRealtime' -v # 实时监控开关保存/目录校验/运行期文件回显
go test ./internal/f2b -v                    # 11 个 jail 模板、自建 filter、一键安装计划（六家族）、失败诊断
                                            # 含 filter 与 deploy 一致性、ignoreip 校验、UA 名单对齐、real_ip 检测
                                            # 含回放诊断（nginx 片段/上游 filter 缺失）、模板存储、删除回滚、mode/backend
go test ./internal/api -run 'TestF2B' -v      # 模板日志路径覆盖、手工新增/删除、缺 filter 来源的拒绝
go test ./internal/scanwatch -v              # 滑窗阈值/节奏 CV、offset 持久化、日志轮转、半行拼接
                                            # 含跨重启窗口/静默期快照、轮转 .gz 去重、事件环与忽略名单
go test ./internal/rdns -v                   # PTR 白名单+正查、伪造 PTR、超时降级、负缓存、UA 声明
go test ./internal/av -run 'TestPlanDue|TestCollectFiles|TestSendAlert' -v
go test ./internal/scansched -v              # "HH:MM" / "SUN 03:00" 的 Latest/Next
go test ./internal/audit -v                  # 哈希链篡改检测
go test ./internal/store -v                  # 状态库往返/整体替换/并发读写/旧 JSON 迁移
go test ./internal/api -run TestIntel -v     # 本地恶意 IP：筛选/分页/CSV/TXT 导出
go test ./internal/api -run 'TestAV|TestF2B|TestPeers|TestGeoBuild' -v  # 手动扫描/隔离区、fail2ban、peers、本地构建
go test ./internal/api -run 'TestAI' -v     # AI 配置保存/校验/不泄密 + 测试连接各错误分支
go test ./internal/auth -v                   # PBKDF2 向量、账号库、会话过期、登录限流、CSRF 令牌
go test ./internal/llm -v                    # OpenAI 兼容客户端：成功/429/超时/非法 JSON/缺 key/Probe
go test ./internal/rulefactory -v            # 严格 JSON、危险正则、脱敏、干跑与拒绝分支
```

单测覆盖的安全不变量：黑白名单双向冲突、`allow_only` 空白名单拒绝、阻断级冲突拒绝应用、
确认窗口过期回滚且幂等、系统路径 delete→quarantine、还原权限/mtime 精确、审计链篡改必断。

---

## 8. 路线图

| 版本 | 内容 |
|------|------|
| v0.2 | 容器端口 → `deny_ports` 自动生成（当前需手写）、无 nft 机器的 `fw install` 实装验证、RHEL/SUSE/Arch/Alpine 安装实机验证 |
| v0.3 | 日志聚类自动抽样 + AI 规则工厂接入真实模型与真机 fail2ban（当前已实现严格校验/干跑/影子期/人审，仅桩服务验证）、真实 nft 集成测试（netns）、k8s/CNI 网桥自动发现 |
| v0.4 | 多机集中管理（拉模式主动上报，避免开放入站端口）、等保 2.0 三级条款映射报表 |

## 9. 许可与署名

- 代码：建议 Apache-2.0（含专利授权）。当前仓库未附 LICENSE 文件，对外发布前必须补。
- 地理数据：DB-IP City Lite，**CC BY 4.0**，必须署名 `IP Geolocation by DB-IP`。
- 情报源：Spamhaus DROP 免费但产品内需署名；abuse.ch 受其 ToS（2025-11-04）约束，仅认证用户、
  非营利 fair use、禁止衍生作品，商用需经 Spamhaus 授权。**本仓库不分发任何第三方情报数据。**
