# secops-suite

面向单机 / 小规模 Linux 服务器的一体化开源安全套件，用一个 Go 二进制 + 一个 Web 管理面，
把**病毒扫描与隔离**、**IP 情报封禁 / 白名单**、**fail2ban 与规则工厂**、**GeoIP 国家省级封禁**、
**端口扫描监测**、**防火墙变更治理**统一到一个进程里。

- **版本**：1.0.0
- **许可证**：Apache License 2.0（见 [LICENSE](LICENSE)）
- **语言**：Go（纯 Go 依赖，无 cgo，可交叉编译 amd64 / arm64）
- **管理面**：`secops web`，非 root 运行，只监听回环，用户名密码登录

> 本项目是可编译、可单测、可部署的开源版本。设计上遵循"永不把自己关在门外"和"永不误删系统"
> 两条硬约束，所有触碰内核的变更都有快照、60 秒确认窗口与超时自动回滚。

---

## 目录结构

| 目录 / 文件 | 内容 |
|-------------|------|
| `secops/` | 主程序（Go 源码、`Makefile`、`etc/` 配置样例、`deploy/` 安装脚本、`web/` 管理面、详细文档见 [secops/README.md](secops/README.md)） |
| `spike/` | 能力验证脚本（nft 共存、GeoIP、冲突检测、隔离还原、回滚、容器端口、重启自愈等 13 项） |
| `docs/` | 设计与计划文档 |
| `deploy_binary.sh` | 开发机到目标机的二进制热部署脚本（停服 → 替换 → 安装数据源 → 启动） |

---

## 核心能力

- **病毒扫描与隔离**：ClamAV 安装与调度（全盘 / 增量）、第二引擎（YARA / LMD）、inotify 实时监控，
  命中即隔离并告警；系统关键路径强制降级为隔离，payload 权限 0000，可精确还原。
- **IP 情报封禁 / 白名单**：接入 Spamhaus / abuse.ch / AbuseIPDB 等情报源，清洗聚合后写 ipset，
  按 CIDR 渲染 nft 规则；双向冲突检测，黑名单不覆盖白名单。
- **fail2ban 与规则工厂**：按发行版安装 fail2ban 与 jail，内置 nginx 蜜罐 / 扫描 / 陷阱过滤器；
  AI 规则工厂生成 fail2ban 正则，严格 JSON 草案、危险规则拒绝、影子期人工确认，**绝不自动应用**。
- **GeoIP 封禁**：DB-IP City Lite（CC BY 4.0）按国家 / 省州生成前缀集合，独立表加法式写入。
- **端口扫描监测（netwatch / scanwatch）**：只读 conntrack 或 nft 日志，识别可疑端口扫描并告警，
  不写防火墙、不调 fail2ban。
- **防火墙变更治理**：独立表 `inet secops`，只做加法；每次 apply 落快照 → `nft -f` 原子应用 →
  60 秒待确认 → 超时自动回滚；重启自愈（`secopsd` 启动恢复 + 30s 巡检 + 超期回滚）。
- **Web 管理面**：概览 / 配置 / 记录三层，策略增删、审计过滤导出、告警渠道测试、报告收发、
  账号管理，所有改动写哈希链审计（JSONL，改一条即断链）。

---

## 快速开始

```bash
cd secops
make check          # gofmt + go vet + go test -race
make build          # 产出 bin/secops
./bin/secops version
./bin/secops env    # 探测后端：nft / ipset / clamdscan / fail2ban 是否存在、有无待确认变更
```

只读预演（**不改内核**，推荐先跑）：

```bash
./bin/secops fw plan --policy etc/policy/fw.json
./bin/secops net conflict --allow-file allow.txt --deny-file deny.txt --json
./bin/secops geo sample --out /tmp/sample.csv
```

交叉编译发布包：

```bash
make dist           # 产出 dist/secops-1.0.0-linux-amd64.tar.gz（含双架构二进制 + 配置 + 脚本 + web）
```

---

## 部署到服务器

一条命令安装（需 root，等价于建号、装二进制与 Web、装 systemd unit、补 `api.allow_uids`、
生成令牌、启动、自检）：

```bash
sudo bash deploy/install.sh            # 二进制在本地
sudo bash deploy/install.sh --url <二进制URL>   # 二进制不在本地
sudo bash deploy/uninstall.sh          # 卸载（默认保留 /etc/secops 与 /var/lib/secops）
sudo bash deploy/uninstall.sh --purge  # 连配置和数据一起删
```

装完策略在 `/var/lib/secops/policy/fw.json`（守护进程读这一份），令牌 `/etc/secops/web.token`
（0640 root:secops，因为 `secops-web` 以非 root 用户跑）。

**真正应用防火墙时务必保留带外通道**（云控制台 / 串口 / IPMI）：

```bash
secops fw apply                       # 落快照 → 原子应用 → 打印令牌与回滚命令
secops fw confirm <token>             # 人或脚本在 60s 内确认
# 没人确认时，用 systemd-run 保证到点回滚（不依赖守护进程存活）
systemd-run --on-active=60s --unit=secops-guard --collect secops guard-watch --token <token>
```

Web 管理面（只监听回环，远程用 SSH 隧道）：

```bash
systemctl status secopsd secops-web
ssh -L 8443:127.0.0.1:8443 <你>@<服务器>   # 然后打开 http://127.0.0.1:8443
# 首次部署跳到 /setup 设置第一个账号（密码只存 PBKDF2 哈希）；之后用 /login 登录
```

Bearer 令牌默认关闭，仅给脚本调用用：

```bash
sudo secops token-init
# config.json 设 "web": {"bearer_enabled": true} 后重启 secops-web
curl -H "Authorization: Bearer $(sudo cat /etc/secops/web.token)" http://127.0.0.1:8443/api/v1/status
```

---

## 架构

```
              ┌──────────────── 唯一写防火墙的进程 ────────────────┐
  ClamAV ───▶ │ secopsd (root, 无网络端口)                          │
  ipset/nft ◀─│  · 独立表 inet secops，只做加法，不接管默认策略        │
  fail2ban ◀─ │  · 每次变更：快照 → nft -f 原子应用 → 60s 待确认 → 自动回滚│
  情报源    ─▶│  · JSONL 哈希链审计（改一条就断链）                   │
  nft 日志 ─▶ │  · netwatch / scanwatch 只读采集，不写内核            │
              └───────────────┬────────────────────────────────────┘
                              │ unix socket + SO_PEERCRED（只认 uid）
                     ┌────────┴────────┐
                secops CLI        secops web（非 root，只听 127.0.0.1，用户名密码登录；Bearer 可选）
```

三条硬约束（写在代码里，不只是文档）：

1. **永不把自己关在门外**：`deny_covers_allow`（黑名单盖住白名单）直接拒绝应用；任何 apply 都有
   60 秒确认窗口，超时自动回滚，守护进程重启后补做倒计时丢失检查。
2. **永不误删系统**：`av.action=delete` 在系统关键路径下一律降级为**隔离**（可还原权限、属主、mtime）。
3. **情报不越许可**：abuse.ch / Spamhaus 数据只在本机运行时使用，不落公开库、不做再分发；
   GeoIP 用 DB-IP City Lite（CC BY 4.0），展示处署名 `IP Geolocation by DB-IP`。

---

## 数据源自动探测

`secops netwatch install` 会**自动探测**可用数据源并配置运行时：优先 conntrack，不可用则铺
nft-log（建 nft 表 + log prefix 规则 + rsyslog 路由到日志文件）。安装时同步写入
`runtime-settings.json`（其优先级高于 `config.json`，避免被旧值覆盖），保证 daemon 启动即用对数据源。

---

## 能力验证

`spike/` 下 13 项脚本在目标机（root + nft）逐项验证关键能力，FAIL 即该能力暂不上线：

```bash
cd spike
./00-preflight.sh        # 前置探测
./04-conflict.sh         # 黑白名单冲突 10 项断言
sudo ./07-quarantine-restore.sh   # 隔离→还原，权限/mtime 精确
sudo ./08-rollback-60s.sh          # 60s 确认与超时回滚
sudo ./11-docker-forward.sh        # 容器端口治理
sudo ./12-reboot-reconcile.sh      # 删表（等价重启）后能否自愈
```

---

## 安全说明

- 管理面 `secops-web` 以非 root 用户 `secops` 运行，只监听 `127.0.0.1:8443`，远程访问走 SSH 隧道。
- 会话 Cookie 为 HttpOnly + SameSite=Strict，写操作另带 CSRF 令牌；密码只存 PBKDF2-HMAC-SHA256 哈希。
- AI / 情报源 key 走数据目录（0600）或环境变量，不回显明文，审计只记主机名 / 协议 / 模型。
- 二进制无网络监听端口（root 守护进程），对外只暴露 unix socket，仅认 uid。

---

## 贡献与许可

欢迎提交 Issue 与 PR。请先读 [secops/README.md](secops/README.md) 的「已实现 / 未实现」清单，
了解当前边界后再动手。

本项目基于 **Apache License 2.0** 开源，见 [LICENSE](LICENSE)。第三方组件与数据源遵守各自许可：
DB-IP（CC BY 4.0）、Spamhaus / abuse.ch / AbuseIPDB（见 `etc/config.json` 中 `intel.feeds` 的许可说明，
启用前请按各源要求注册并署名）。
