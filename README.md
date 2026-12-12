# secops-suite 交付包（2026-12-09）

三件产物，对应"3 项同步推动"：

| 目录/文件 | 内容 | 怎么用 |
|-----------|------|--------|
| `secops/` | **MVP 骨架代码**（Go，零第三方依赖，可编译/可单测/可交叉编译） | 先读 `secops/README.md` 的「已实现/未实现」清单，再 `make check && make build` |
| `spike/` | **§13 的 10 项 Spike 执行包 + 容器端口治理（11）+ 重启自愈（12）**（13 个脚本 + 公共库 + README） | 在**目标机**（root + nft）逐项跑，FAIL 即该能力暂不上线；先读 `spike/README.md` 的"如实说明" |
| `恶意IP举报站-PRD.md` | **举报站独立 PRD**（数据模型/API/反刷单/72h 申诉/合规/2 人月计划） | **举报站已确认放弃**，PRD 仅作决策记录；主产品只做本机已收集条目的查看与导出 |

配套方案文档在项目根目录：`Linux服务器开源安全软件-可行性调研与方案完善.md`（FR 编号、风险 R1–R12、
演练 E1–E8、Spike 10 项原文均在此）。

## 30 秒自检（无需 root、无需 nft）

```bash
cd secops && make check          # gofmt + vet + go test -race，全绿
./bin/secops env                 # 探测后端与待确认变更
./bin/secops fw plan --policy etc/policy/fw.json    # 只渲染不落地
cd ../spike && ./04-conflict.sh  # 黑白名单冲突 10 项断言
sudo ./11-docker-forward.sh     # 容器 forward 链与现实暴露端口（非 root 只跑渲染校验）
sudo ./12-reboot-reconcile.sh   # 删表（等价重启）后能否自愈
./07-quarantine-restore.sh       # 隔离→还原，权限/mtime 精确
```

## 本轮实测结论（开发机，非目标机）

- Go：`make check` 全绿（22 个包有单测，`-race` 通过；`intel` 仅有 CLI 演练），amd64 + arm64 均编译通过。
- Web 登录认证（2026-12-09）：浏览器改为用户名密码登录（PBKDF2-HMAC-SHA256 只存哈希、
  HttpOnly/SameSite=Strict 会话 Cookie + 非安全方法强制 CSRF、5 次/15 分钟失败限流、
  首次 `/setup` 初始化、登出）；Bearer 保留但默认关闭，仅作脚本调用开关。
  dev-122 上 `make check` 全绿，并用临时 root 起 `secops web` 做过端到端 curl 验证
  （setup/login/logout/CSRF/限流/Bearer 开关），详见 `secops/README.md` 6.12。
- Web 配置入口（2026-12-09）：管理台新增**扫描计划**（全盘/增量时间、扫描根、排除目录）、
  **告警渠道**（webhook / SMTP）、**GeoIP 开关与数据源**、**当前账号改密**，情报源面板补上启停开关。
  可改设置写数据目录的 `runtime-settings.json`（0600），不回写 `config.json`；情报源 key 只显示尾 4 位，
  SMTP 密码只回 `has_password`，webhook 只回 host；改配置与改密均写哈希链审计。
  dev-122 上 `make check` 全绿；新增单测覆盖运行期设置往返/0600、参数校验、密码与 webhook 不回显、
  GeoIP 下载门禁。未做真实浏览器点击、真实 SMTP/webhook 投递与 systemd 权限回归，详见 `secops/README.md` 6.13。
- Web 管理能力补齐（2026-12-09）：管理台现在读取真实 `policy/fw.json`，支持**白名单/黑名单/geo 按条增删**、
  **端口白/黑名单按端口+协议+来源增删**、**完整策略 JSON 保存/保存并应用**；所有触碰内核的改动统一走
  `apply → 60 秒确认 → 超时自动回滚`，回滚时策略文件随快照恢复。审计日志新增**动作/操作者/结果/关键字/时间过滤、
  分页、CSV/JSONL 导出、哈希链校验**。报告手动触发与待确认变更确认/回滚是既有能力，本批未重复实现。
  dev-122 上 `make check` 全绿；新增单测覆盖策略备份/恢复、条目/端口增删校验、审计过滤/导出/篡改检测。
  **未在真实 root+nft 环境从 Web 点“保存并应用”做端到端演练**（API 测试走 `apply=false`），也未做浏览器自动化点击，
  详见 `secops/README.md` 6.14。
- Web 信息架构重排（2026-12-11）：管理台改为「概览 / 配置 / 记录」三层页签；首屏只留状态摘要与
  需决策项（待确认变更、未就绪组件、容器暴露面建议），配置分组默认收起，记录/报告后置；
  长任务统一 busy 态与结果回显，窄窗口不横向裁切关键操作。控件与后端契约不变，
  dev-122 真机验证通过，详见 `secops/README.md` 6.20；2026-12-12 修复顶栏后端与
  待确认卡片在窄屏下的塌行（误用 `.kv` 网格），见 6.22；计数器明细改为稳定节点，
  2 秒刷新不再收起（见 6.23）。
- 告警渠道连通测试与报告接收人继承（2026-12-12）：告警渠道新增「测试邮件 / 测试 Webhook」，
  用表单当前值（含未保存）真发真打，回显耗时、SMTP 问候语/STARTTLS/认证/最终响应与失败分类，
  同通道 10 秒冷却，审计脱敏；webhook 支持通用 JSON / 企业微信 / 钉钉（关键词/加签）/ 飞书 / Slack 五种格式，
  测试与真实投递同一套组装逻辑，平台 errcode 拒收会如实报错（通用格式也解析 errcode/errno/code/ok/success/error），
  并按 URL 域名自动预选格式；日报/周报/月报接收人留空时继承告警渠道收件人，
  界面把继承名单**直接预填进输入框**（未改随告警渠道刷新），SMTP 可用时默认勾「邮件」，
  「实际发送给」始终显示真实地址，渠道与告警配置不一致时给 warnings 而不是静默不发；
  手工「立即发送」强制重发、按钮有进行中态，结束后按落盘/邮件/webhook 逐通道回显成功或失败原因。
  dev-122 实测真实 SMTP 投递（`smtp.exmail.qq.com:587`，2391 ms）与本地 webhook 桩，详见 `secops/README.md` 6.21。
- 本轮新增并已单测通过：**端口级白名单 FR-14**（per-port 集合 + `priority -300` 守卫链，全局 allow 绕不过）、
  **容器端口治理 FR-25**（`fwd_in`/`fwd_out` 挂 `forward priority -10`，出向只封黑名单）、
  **容器暴露面探测**（`secops env` / `fw plan` / 管理台状态把 `0.0.0.0` 发布端口标红）、
  **重启自愈**（apply 落盘 `active.nft`，`secopsd` 启动 `Boot` 恢复 + 30s 巡检 + 超期 pending 回滚）、
  **管理入口识别**（`secops peers` 从 `/proc/net/tcp` 取真实 SSH 来源 IP，判云厂商并给控制台提示，不自动改策略）、
  **本地恶意 IP 查看/导出**（管理台按来源/族/关键字筛 + 分页，CSV/TXT 全量导出；举报站确认放弃，不实现任何 UGC 功能）、
  **病毒扫描闭环**（`av install` 按发行版安装 ClamAV；定时全盘默认周日 03:00；增量默认 10 分钟、mtime 游标与失败退避；
  命中后 webhook/SMTP 即时告警）、
  **防火墙安装与变更窗口**（`fw install` 按发行版装 nftables，已有 nft 时幂等短路、不启用 nftables.service；
  `fw apply` 的 60 秒确认窗口与超时自动回滚已在 dev-122 真机验证；同时修掉手工回滚按配置表名删错表的缺陷）。
- Spike：`00/04/07` 已实跑（04 十项断言全 PASS；07 隔离往返 PASS）；`01/02/03/08` 需 root+nft，
  `06` 需 clamav/yara，`09/10` 需 fail2ban，`11` 的内核/容器段需 root+docker —— 这些**未验证**，是本包最大的不确定点。
- 未做真机验证的部分已在 `secops/README.md` §3.2 逐项列明，不做任何"已支持"的含糊表述；
  `fw install` 的真实装包（无 nft 机器）、`secopsd`/`secops web` 常驻启动、SMTP 成功发信仍是缺口。
- AI 规则工厂（2026-12-11）：新增 OpenAI Chat Completions 兼容接入（同一套代码可指讯飞星火 MaaS
  `/v2/chat/completions`）、严格 JSON 草案、危险正则/越界字段拒绝、脱敏采样、`fail2ban-regex` 干跑、
  log-only 影子期与人工 `approve`/`promote`，生成与确认全过程写哈希链审计，**绝不自动 fw apply**。
  key 优先级为「管理台保存（数据目录 0600）> 环境变量 > 仓库外文件」，缺失即报错。
  Web 管理台新增 AI 模型接入表单（协议 / Base URL / Key / 模型列表）与「测试连接」：
  测试用最小请求展示状态码、耗时与返回模型，区分 401/403、404（星火 `/v2` 提示）、429、超时与连接失败；
  保存与测试都不回显 key，审计只记协议 / Base URL 主机名 / 模型。dev-122 上 `make check` 全绿；
  单测用 httptest 桩覆盖成功/格式错误/超时/429/危险规则拒绝，以及 Web 配置与测试连接各错误分支。
  **未用真实模型 key 调用（OpenAI/星火真实厂商调用未验证），也未在装 fail2ban 的机器上验证真实写盘**，
  详见 `secops/README.md` 6.16。
- AV 真机（Ubuntu 24.04 / ClamAV 1.5.4）：`av install` 实装成功；EICAR 命中→隔离→webhook 告警、
  以及 `RunDue` 增量调度路径均实跑通过（命中链路用真实 clamscan + 本机最小签名库，官方库因带宽
  只下了 17 MB，未跑完整全盘，详见 `secops/README.md` 6.9.4）。
- 防火墙真机（Ubuntu 24.04 / nftables 1.0.9）：`fw install --dry-run` 识别 ubuntu/debian 计划，`sudo fw install`
  走幂等短路（nft 已存在）；`fw apply` 在独立表 `secops_fwtest` 上验证确认路径（60s 窗口内 confirm、pending 清除）
  与超时路径（guard-watch 61s 后自动回滚、表消失、pending 清除、审计落地），详见 `secops/README.md` 6.10。
