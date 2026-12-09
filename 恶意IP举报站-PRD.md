# 恶意 IP 举报站 PRD（独立立项版 v0.1）

> 定位：**公开的、可核验的、可申诉的恶意 IP 数据源**——不是"又一个 IP 黑名单"。
> 与 secops 主产品的关系：**同源但独立立项**。主产品把本站在线库作为**可选情报源**接入，
> 但两者可分别部署、分别授权、分别停服。本文档只覆盖举报站本体。

---

## 1. 背景与定位

### 1.1 为什么单独做

- 主产品（secops）是**单机防护工具**，合规面小；举报站是**UGC 平台 + 公开数据服务**，合规面大
  （ICP 备案、公安联网备案、UGC 审核、隐私政策、日志留存、滥用治理），混在一起会把主产品的
  开源自托管分发拖死（自托管用户不可能去备案）。
- 数据许可也要求隔离：第三方情报（abuse.ch / Spamhaus）**只能在本机运行时自用，不能进公开库**。
  本站只能发布**自有核验数据**（用户举报 + 本站扫描器实测 + 蜜罐观测），并以 CC0/CC-BY-4.0 授权。

### 1.2 一句话价值主张

> 给运维一个"**能查、能信、能申诉、能下载**"的恶意 IP 库：每条记录都带证据、置信度、存活期，
> 误报能被撤下，撤下过程公开可查。

### 1.3 目标用户与角色

| 角色 | 诉求 | 权限 |
|------|------|------|
| 匿名访客 | 查一个 IP 是否恶意、看证据、下载公开库 | 只读、限流 |
| 注册用户（运维） | 提交举报、跟踪处理、订阅导出 | 举报、查看自己记录、申诉他人记录 |
| 审核员 | 处理举报队列、抽检、裁决申诉 | 审核、驳回、封禁记录、封号 |
| 数据消费者（程序） | 拉取结构化数据做防火墙 | API Key + 配额 |
| 站点管理员 | 运营指标、滥用治理、合规材料 | 全后台 |

### 1.4 非目标（明确划线）

- 不做"实时阻断云"（不做 SaaS 防护，只做数据）。
- 不做匿名公开"人肉"：**不展示任何与 IP 关联的个人身份信息**，不展示端口扫描结果中的 banner 原文。
- 不收录"仅一次失败登录"这类弱证据（防误伤）。

---

## 2. 核心流程

```
举报/自动采集 → 归一化+去重 → 打分(置信度) → 分级(P1/P2/P3)
        → 人工抽检(抽样率按分数递减) → 发布(带 TTL) → 到期自动失效
                          ↓                              ↑
                       申诉(72h SLA) ──────→ 撤下/降级/维持 ── 公开指标更新
```

1. **采集**：用户举报（Web 表单 / API）、本站扫描器主动复现（如 SSH 弱口令爆破、HTTP 漏洞扫描）、
   蜜罐观测。
2. **归一化**：IPv4/IPv6 规范化、去重、剔除保留网段与 CDN/云厂商共享出口（见 §5）。
3. **打分**：多信号加权（§4），产出 `confidence 0–100`。
4. **分级**：P1（≥85，直接发布）、P2（60–84，抽样 20% 人工复核后发布）、P3（40–59，仅内部留存不公开）。
5. **发布**：公开页 + API + 导出文件，带 `ttl_days`、`source`、`confidence`、`first_seen`、`last_seen`。
6. **失效**：默认 **TTL 30 天**（可配置 7/30/90），到期自动下架；续期必须**重新出现新证据**。
7. **申诉**：被举报方（或代运维）提交申诉，**72 小时内给出结论**，结论与理由公开（脱敏）。

---

## 3. 数据模型（PostgreSQL）

```sql
-- 举报条目：一次提交
CREATE TABLE report (
  id            BIGSERIAL PRIMARY KEY,
  ip            INET NOT NULL,
  reporter_id   BIGINT,               -- 匿名举报为 NULL，但记 reporter_fp
  reporter_fp   TEXT NOT NULL,        -- 设备/账号指纹，用于反刷单，不外露
  category      TEXT NOT NULL,        -- ssh_bruteforce|web_scan|spam|c2|botnet|other
  evidence_kind TEXT NOT NULL,        -- log_excerpt|scanner_result|honeypot|cve
  evidence      JSONB NOT NULL,       -- 脱敏后证据（不含正文内容、不含凭据）
  observed_at   TIMESTAMPTZ NOT NULL, -- 观测时间（非提交时间）
  status        TEXT NOT NULL DEFAULT 'pending', -- pending|accepted|rejected|merged
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 发布条目：一个 IP 一条，聚合多次举报
CREATE TABLE entry (
  ip            INET PRIMARY KEY,
  asn           INT,
  as_org        TEXT,
  country       CHAR(2),              -- 仅国家级展示；省市不做公开断言（精度不足）
  category      TEXT NOT NULL,
  confidence    SMALLINT NOT NULL CHECK (confidence BETWEEN 0 AND 100),
  grade         CHAR(2) NOT NULL,     -- P1|P2|P3
  evidence_cnt  INT NOT NULL DEFAULT 1,
  distinct_src  INT NOT NULL DEFAULT 1, -- 去重后的独立举报人/独立采集源数量
  first_seen    TIMESTAMPTZ NOT NULL,
  last_seen     TIMESTAMPTZ NOT NULL,
  ttl_days      SMALLINT NOT NULL DEFAULT 30,
  expires_at    TIMESTAMPTZ NOT NULL,
  state         TEXT NOT NULL DEFAULT 'published', -- published|disputed|withdrawn
  internal_note TEXT                 -- 不外露
);

-- 申诉
CREATE TABLE appeal (
  id          BIGSERIAL PRIMARY KEY,
  entry_ip    INET NOT NULL,
  claimant    TEXT NOT NULL,         -- 邮箱（脱敏展示）
  reason      TEXT NOT NULL,
  evidence    JSONB,
  status      TEXT NOT NULL DEFAULT 'open', -- open|upheld|rejected|escalated
  opened_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at  TIMESTAMPTZ,
  sla_deadline TIMESTAMPTZ NOT NULL  -- opened_at + 72h
);

-- 公开指标（每日快照，避免实时算）
CREATE TABLE metrics_daily (
  day            DATE PRIMARY KEY,
  published_cnt  INT, withdrawn_cnt INT,
  appeal_cnt     INT, appeal_upheld  INT,
  false_positive_rate NUMERIC(5,2),  -- 被申诉成立 / 已裁决申诉
  report_rejected_cnt INT
);
```

索引：`entry(expires_at)`、`entry(confidence DESC)`、`report(ip, status)`、`appeal(sla_deadline)`。

---

## 4. 反刷单与置信度（本 PRD 的核心难点）

### 4.1 威胁模型

| 滥用方式 | 后果 | 对策 |
|----------|------|------|
| 单账号批量刷恶意 IP（打击竞争对手/嫁祸） | 误封无辜 IP | 每日限额 + 多 ASN 交叉确认 + 账号信誉分 |
| 伪造证据截图 | 假数据入公开库 | 证据必须机器可校验（日志行 + 可复现扫描结果），截图仅作辅助 |
| 用 CDN/云厂商出口 IP 做"恶意样本" | 一次封禁打死一片 | CDN/云出口网段**一律不发布**（见 §5.3） |
| 恶意举报真实业务 IP 以触发"防卫性封禁" | 平台成为攻击工具 | 申诉优先 + 24h 内同类 IP 举报聚集自动降级 |
| 爬虫抓取公开库再回灌 | 自证循环、数据污染 | 导出文件带样例指纹；回灌检测（同 IP 同证据哈希） |

### 4.2 置信度公式（可解释、可审计）

```
base = 30
+ 25 × min(1, distinct_src / 3)          # 独立来源交叉确认（3 个独立来源即满分）
+ 20 × 本站扫描器复现成功                  # 可复现证据权重最高
+ 10 × (ASN 多样性 ≥ 2)                   # 跨 ASN 交叉确认
+ 10 × (该类目历史准确率 ≥ 0.9)            # 类目准入门槛来自 metrics_daily
- 20 × (IP 属于 CDN/云共享出口)            # 共享出口直接不发布（负分只是兜底）
- 15 × (过去 90 天该 IP 被申诉成立过)
confidence = clamp(base, 0, 100)
```

**硬规则（不因分数高而放行）**：
- 保留网段、本机回环、CDN/云出口网段、公共 DNS、邮件服务商出口 → **不发布**。
- `distinct_src = 1` 且无扫描器复现 → 最高 P3，**不公开**。
- 同一 IP 24 小时内被 ≥5 个新账号举报 → 触发**人工前置审核**（防刷）。

### 4.3 账号与配额

| 项 | 值 |
|----|----|
| 未注册/未登录 | 只读查询，**不能举报**（仅可留邮箱通知） |
| 注册用户每日举报 | 20 条（超额进队列末尾，次日重置） |
| 账号信誉分 | 初始 60；被采纳 +2、被驳回 -5、被判恶意刷单 -30；<20 冻结举报权 |
| API Key | 只读导出，默认 1000 req/h、10 次全量/天；商用需申请 |

---

## 5. 数据质量与误伤控制

### 5.1 证据最小化

- 日志证据只保留：时间、源 IP、命中规则、目标服务名。**剔除**用户名、口令、URL 路径参数、User-Agent 原文。
- 扫描结果只保留：`CVE/规则 ID`、协议层特征、时间。**不保留** banner 原文与响应正文。

### 5.2 保留网段与特殊地址（直接拒收，且在页面上给出原因）

`0.0.0.0/8`、`10/8`、`100.64/10`、`127/8`、`169.254/16`、`172.16/12`、`192.168/16`、
`198.18/15`、`224/4`、`240/4`、`::1/128`、`fc00::/7`、`fe80::/10`、`ff00::/8`、`2001:db8::/32`。

### 5.3 共享出口黑名单（技术性硬拒）

- 主流 CDN/云厂商出口段（维护一份 ASN + 网段清单，来源：公开 ASN 数据，**只做内部判定，不公开**）。
- 公共 DoH/公共 DNS 解析器、公共 SMTP 中继、Tor 出口（可选，默认不发布但标注 `tor_exit`）。

### 5.4 发布前的自动检查

1. `ip ∈ 保留网段 / 共享出口` → 拒收并回显原因。
2. `evidence` 结构校验失败 → 拒收。
3. `confidence < 40` → 进 P3 内部留存（不公开）。
4. 24h 内同 IP 举报数异常 → 人工队列。

---

## 6. API（只读为主，写入需鉴权）

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/v1/ip/{ip}` | 单 IP 详情（含置信度、类别、首末次观测、TTL、状态） |
| GET | `/api/v1/entries?grade=P1&category=c2&page=` | 分页列表 |
| GET | `/api/v1/metrics/daily` | 公开指标（误报率、撤销量） |
| POST | `/api/v1/report` | 提交举报（登录 + 配额 + 幂等键） |
| POST | `/api/v1/appeal` | 提交申诉（邮箱验证） |
| GET | `/api/v1/appeal/{id}` | 申诉进度（72h SLA 倒计时） |
| GET | `/export/{kind}.txt.gz` | 导出（纯 IP/CIDR 列表；带样例指纹与许可头） |
| GET | `/export/{kind}.json.gz` | 导出（带 confidence/source/ttl 字段） |

约定：
- 全部响应带 `X-Data-License: CC0-1.0` 与 `Last-Modified`；`ETag` 支持增量拉取。
- 速率限制：匿名 60 req/min（按 IP），API Key 1000 req/h；`429` 带 `Retry-After`。
- 幂等：`POST /report` 需 `Idempotency-Key`，同 key 30 分钟内返回同一结果（防重复计数）。

---

## 7. 申诉与 SLA

| 阶段 | 时限 | 动作 |
|------|------|------|
| 提交 | — | 邮箱验证 + 说明理由 + 可选举证 |
| 自动受理 | 立即 | 生成 `sla_deadline = now + 72h`，条目转 `disputed`（页面显示"争议中"） |
| 人工裁决 | ≤72h | 维持（`rejected`）/ 撤下（`upheld`，条目 `withdrawn` 且不再导出）/ 升级（`escalated`） |
| 公示 | 裁决后 | 在条目页与 `/metrics/daily` 更新，保留"曾争议、已撤下"的历史痕迹（IP 不重复发布同一证据） |

**超时处理**：超过 72h 未裁决 → 条目自动转 `disputed` 并从导出中剔除（宁可少发，不可错发），
同时计入内部超时告警。

---

## 8. 公开指标（可核查的自我约束）

页面常驻展示（数据来自 `metrics_daily`）：

- 当前发布条目数 / 近 30 天新增 / 到期下架数
- 申诉总数、申诉成立率、平均裁决时长（小时）
- **误报率**（申诉成立 / 已裁决申诉）与**撤销量**，不允许隐藏
- 举报拒收率与拒收原因分布（保留网段 / 证据不足 / 疑似刷单）

> 原则：**先把误报率公开，再谈数据规模**。误报率连续 30 天 > 5% 时，站点自动降级为
> "仅内部使用"，停止对外导出（写进运维手册，代码强制）。

---

## 9. 合规（中国大陆运营必须项）

| 项 | 要求 | 落地点 |
|----|------|--------|
| ICP 备案 | 站点域名备案，页脚展示备案号 | 上线前置条件 |
| 公安联网备案 | 境内服务**上线 30 日内**完成联网备案，页脚展示 | 运维 checklist 硬门禁 |
| 日志留存 | 用户发布信息与访问日志留存**不少于 6 个月**（网安法口径） | 独立日志库 + 180 天滚动，禁止应用层删除 |
| 个人信息 | 最小化收集；举报人身份仅内部可见；隐私政策 + 注销权 | 隐私政策页 + 数据导出/删除接口 |
| UGC 审核 | 举报内容先审后发（machine + 人工抽样），违规内容留存证据后下架 | 审核队列 + 操作留痕 |
| 内容安全 | 禁止在证据区上传任意文件；证据结构化，杜绝"上传附件夹带" | 只收 JSON 字段，不收二进制 |
| 数据出境 | 默认不向境外提供个人数据；导出仅含 IP 与统计字段 | 导出白名单字段 |

**数据许可（对外承诺）**：
- 本站自有数据以 **CC0-1.0** 发布（IP 列表本身在多数法域不构成个人数据，但仍按最宽松授权）。
- 若未来引入需署名的源（如 DB-IP 做国家级归属），导出文件与页面必须带署名，且**不改变 CC0 部分**。
- **绝不**把第三方受限数据（abuse.ch / Spamhaus BGP 数据集）写入公开库或导出文件。

---

## 10. 非功能指标

| 指标 | 目标 |
|------|------|
| 查询 P99 | < 50ms（读多写少，entry 表 + 缓存） |
| 导出生成 | 全量 100 万条 < 60s，产物 gzip |
| 可用性 | 99.5%（单区域起步） |
| 写入吞吐 | 峰值 50 report/s（队列削峰） |
| 数据新鲜度 | 发布延迟 < 10 分钟（采集→打分→发布） |

---

## 11. 里程碑与人力

| 阶段 | 周期 | 交付 | 人力 |
|------|------|------|------|
| M1 骨架 | 3 周 | 举报表单 + 归一化 + 保留网段拒收 + 单 IP 查询页 + 审核后台最小版 | 1 后端 + 0.5 前端 |
| M2 打分与发布 | 3 周 | 置信度引擎、P1/P2/P3、TTL 自动下架、导出（txt/json + ETag） | 1 后端 |
| M3 申诉与指标 | 2 周 | 申诉流程 + 72h SLA 计时 + metrics_daily + 公开指标页 | 1 全栈 |
| M4 合规与上线 | 2 周 | 备案材料、隐私政策、日志 180 天、限流与反刷、压测 | 1 运维 + 0.5 法务 |
| 合计 | **约 10 周** | — | **约 2 人月**（不含法务/备案等待时间） |

技术栈建议：Go + PostgreSQL + 单页前端（与主产品同语言栈，便于复用 netutil 的 IP 归一化逻辑）；
部署 1 台 2C4G 起步（读多写少），CDN 前置。

---

## 12. 风险

| # | 风险 | 影响 | 对策 |
|---|------|------|------|
| S1 | 被恶意刷单灌入假 IP，误封无辜 | 信誉崩塌 | §4 多重交叉确认 + 每日限额 + 人工前置；导出带 confidence 让消费方自定阈值 |
| S2 | CDN/云共享出口被收录，一次封一片 | 大面积误伤 | §5.3 硬拒清单 + 上线前人工复核 ASN |
| S3 | 申诉积压超 72h | 合规与口碑风险 | 超时自动转 disputed 并从导出剔除；SLA 看板告警 |
| S4 | 被举报方反向施压/法律函 | 运营中断 | 证据结构化留存、裁决理由公开、法务预案 |
| S5 | 第三方数据混入公开库 | 许可违约（abuse.ch §7.3） | 代码层禁止跨库写入；导出字段白名单；定期审计 |
| S6 | 备案未完成即上线 | 被要求关停 | 上线 checklist 硬门禁（备案号未填则站点 503） |
| S7 | 数据规模小、没人用 | 项目自然死亡 | 先把"可申诉 + 误报率公开"做成差异化，联合 2–3 家托管商共建 |

---

## 13. 与主产品（secops）的接口

- 主产品**默认不启用**本站作为情报源；启用需用户在配置里显式填写 URL（`intel.feeds[]`）。
- 拉取使用 `if-none-match` + `confidence >= 用户阈值`（建议 ≥85）；主产品本地仍执行 §5 的清洗，
  **不信任任何上游**（含本站）。
- 本站**不推送**、不要求主产品回传数据（避免把自托管用户变成数据源，也避免隐私争议）。
