# AI 规则工厂每日自动处理 — 设计文档

**日期**: 2026-12-18
**状态**: 待审批

## 1. 意图与为什么

当前 AI 规则工厂的流程是：用户手动勾选日志源 → 点生成 → AI 出草案 → 干跑闸门 → pending → 用户 approve（进影子期）→ 用户 promote（正式上线）。全程需要用户介入，没有定时调度，也没有"剔除已被现有规则覆盖的日志"这一层。

目标是改造为**每日自动处理管道**：每天定时对配置的日志文件做预处理（提取 HTTP 200 日志 → 剔除能被现有 fail2ban 规则匹配的行），把剩余的、尚未被覆盖的日志模式展示在界面上，自动触发 AI 形成规则，测试通过后产出 pending 草案。用户在界面上看到测试通过的草案，点"确认启用"一步上线——后台仍先经过影子期再自动转正式，用户无需操作两次。同时保留手动选择日志文件手动生成的能力。

**为什么**：让规则工厂从"手动触发、全量喂日志"升级为"定时跑、只关注尚未被覆盖的新模式"，降低重复劳动和规则冗余，同时用影子期守住安全底线。

## 2. 目标 / 非目标 / 反目标

**目标**：
- 每日定时任务自动跑预处理 + AI 生成，产出 pending 草案
- 预处理管道：提取 HTTP 200 日志行，剔除已被现有 fail2ban 规则匹配的行
- 剩余日志模式展示在界面上，用户可见
- 用户"确认启用"一步操作：进入影子期，到期后自动转正式
- 保留手动选择日志源手动生成的能力
- 复用现有 `rulefactory.Generate` 流水线和 `f2b.DryRun` 干跑闸门

**非目标**：
- 不改变 AI 生成规则的硬校验逻辑（Parse/Validate 不变）
- 不改变 fail2ban 规则的落盘与 reload 机制（仍走 `f2b.Apply`）
- 不做多文件并发生成（每日任务逐源处理）
- 不做规则冲突检测（多条草案可能覆盖同一模式，由用户在界面甄别）

**反目标**：
- 绝不自动 apply（跳过用户确认直接上线）——影子期是底线，但用户确认是不可省略的触发点
- 不在预处理阶段放宽安全校验（HTTP 200 提取和去重是确定性过滤，不是猜意图）
- 不引入新的调度框架（复用 scansched + Watch goroutine 模式）
- 不扩展 scansched 的调度格式（只用现有的 `HH:MM` / `DOW HH:MM`）

## 3. 约束

- 项目无 cgo，可离线交叉编译，尽量少依赖；不引入新第三方库
- 调度配置存于 `config.json`，改了需重载或重启（与 `AV.FullScanAt` 同款）
- 现有 `Draft` 结构体和状态机有测试覆盖，改动需保持向后兼容
- `f2b.DryRun` 基于 `fail2ban-regex` 命令，预处理阶段不能每次起子进程做逐行匹配（性能约束）
- Windows 本地开发 + Linux 部署，跨平台路径处理用 `path` 而非 `filepath`

## 4. 方案选择

考虑了三种方案：

**方案 A：独立调度器 + 新预处理模块（选定）**
- 新增 `rulefactory/preprocess.go`（HTTP 200 提取 + 去重）、`rulefactory/schedule.go`（Watch goroutine）
- 扩展 `config.AI` 配置，新增调度字段
- 修改状态机：confirm 合并 approve+promote，Watch 自动转正式
- 优势：复用现有 Generate 流水线，改动集中，不引入新依赖
- 代价：需要新增预处理和调度代码，但逻辑清晰

**方案 B：嵌入 scanwatch 调度**
- 把 AI 每日任务作为 scanwatch 的一个子任务
- 劣势：scanwatch 职责是日志监控，强行耦合会破坏模块边界，且 AI 生成需要 llm.Client，scanwatch 不持有该依赖

**方案 C：外部 cron 调 CLI**
- 用系统 cron 定时调 `secops ai generate --source X`
- 劣势：依赖外部 cron 配置，无界面反馈，无法自动触发确认流程，不可控

选定**方案 A**。

## 5. 详细设计

### 5.1 预处理管道（`preprocess.go`）

新增文件 `secops/internal/rulefactory/preprocess.go`。

#### 5.1.1 HTTP 200 提取

```go
// ExtractHTTP200 从日志行中筛选 HTTP 状态码为 200 的行。
// 兼容 Combined / Common / Nginx 等常见日志格式：
// 状态码位于请求串（引号内）之后、响应大小之前。
// 主正则："[^"]*"\s+(\d{3})  捕获请求串后的状态码
func ExtractHTTP200(lines []string) []string
```

实现：用正则 `"[^"]*"\s+(\d{3})` 捕获状态码（与 `cluster.go` 中 `tplHTTPStatus` 同款思路），保留状态码为 200 的行。无匹配的行直接丢弃（非 HTTP 日志或无法解析）。空输入返回空切片，不报错。

#### 5.1.2 剔除已覆盖行

```go
// ExistingFilter 描述一个已安装的 fail2ban filter。
type ExistingFilter struct {
    Name        string        // filter 名（不含 .conf）
    FailRegex   string        // failregex 原文
    IgnoreRegex string        // ignoreregex 原文（可空）
    FilterFile  string        // /etc/fail2ban/filter.d/<Name>.conf 完整路径
    compiled    *regexp.Regexp // nil = Go 无法编译，跳过
}

// LoadExistingFilters 读取 filterDir（/etc/fail2ban/filter.d）下所有 *.conf，
// 解析 [Definition] 段的 failregex / ignoreregex。目录不存在返回空切片，不报错。
func LoadExistingFilters(filterDir string) ([]ExistingFilter, error)

// FilterUnmatched 返回未被任何现有 filter 的 failregex 匹配的行。
// 策略（用户已确认）：
//  1. 对每个 filter，将 failregex 中的 <HOST> 替换为 IP 匹配模式 [0-9a-fA-F:.]+
//  2. 尝试 Go regexp.Compile；失败则尝试将 (?P<name> 替换为 ( 后再编译
//  3. 仍失败则跳过该 filter（视为不覆盖），该 filter 的日志行保留为候选
//  4. ignoreregex 同样尝试编译；若行匹配 ignoreregex 则不视为"已覆盖"
func FilterUnmatched(lines []string, filters []ExistingFilter) (unmatched, matched []string, skippedFilters []string)
```

关键决策（用户已确认）：
- **优先 Go 正则**：`<HOST>` 替换为 `[0-9a-fA-F:.]+`（IPv4/IPv6），用 Go `regexp.Compile` 编译，逐行 `MatchString`。
- **降级策略**：编译失败 → 尝试 `(?P<name>` → `(` 替换后再编译 → 仍失败则**跳过该 filter**，保留候选行，审计中标记跳过的 filter 名。不实际调 `fail2ban-regex` 做降级（避免每行起子进程的性能开销）。
- **ignoreregex**：若行匹配 ignoreregex 则不视为"已覆盖"（该行会被 ignore，不会被现有规则封禁）。

#### 5.1.3 预处理入口

```go
// PreprocessResult 汇总一次预处理的统计。
type PreprocessResult struct {
    TotalLines      int       // 读取的总行数
    HTTP200Lines    int       // 提取到的 HTTP 200 行数
    RemovedByDedup  int       // 被现有规则覆盖而剔除的行数
    Remaining       []string  // 剩余行（用于展示和喂 AI）
    SkippedFilters  []string  // 无法解析而跳过的 filter 名
    Sources         []string  // 处理的日志源
    RunAt           time.Time
}

// RunPreprocess 对给定日志文件执行完整预处理管道。
func RunPreprocess(logPaths []string, filterDir string) (PreprocessResult, error)
```

边界情况：
- 空日志文件 → 返回空结果，不报错
- 非 HTTP 日志（无状态码行）→ HTTP200Lines=0，Remaining 为空，不报错
- filter 目录不存在 → LoadExistingFilters 返回空切片，全部行视为未覆盖，不报错

### 5.2 调度（`schedule.go`）

新增文件 `secops/internal/rulefactory/schedule.go`，参考 `report` 模块的 Watch 模式。

```go
// Watch 启动 AI 规则工厂每日调度。
// 每 tickerInterval 轮询一次，到点后对配置的日志源执行预处理 + AI 生成。
func Watch(cfg *config.Config, paths config.Paths, lg *audit.Log, llmClient *llm.Client, tickerInterval time.Duration, stop <-chan struct{})
```

**触发逻辑**：
- `scansched.Parse(cfg.AI.DailyAt)` 解析调度规格，支持 `HH:MM` 和 `DOW HH:MM` 两种格式（用户已确认不扩展）
- `sp.Latest(now, loc)` 计算最近触发点，与 state 文件中 `LastRun` 比对，到点且未跑过则执行
- state 文件 `ai-schedule-state.json` 记录 `LastRun`，做幂等去重（同一触发点不重复执行）

**防重入**：仿照 AV 的 `fullRunning` + mutex 模式（`internal/av/schedule.go`），`running` 标志确保上一轮未跑完不叠加。

**执行流程**（`RunDaily`）：
1. 对每个配置的日志源，调用 `RunPreprocess`
2. 若有剩余行，聚类采样 → 调用 `Generate` → 产出 Record（status=pending）
3. 写入审计 `ai.scheduled_generate`（actor="scheduler", result=ok/error, detail 含源名、行数、草案 ID）
4. 若某源无剩余行，审计记录 `ai.scheduled_skip`（无新模式）

**首次运行行为**：daemon 启动后，按 `DailyAt` 计算下一个触发点。不额外做"启动即跑一次"，避免重启时重复生成。

**LLM client 构造时机**：daemon 启动时构造一次全局 `*llm.Client`，由 Watch goroutine 持有。key 文件热更新不在本期处理（后续如需，可加 reload 信号）。

### 5.3 状态机变更

**原状态机**：
```
pending → (approve) → shadow → (promote) → live
pending → (reject) → rejected
```

**新状态机**：
```
pending → (confirm) → shadow → (auto-promote after ShadowMinutes) → live
pending → (reject) → rejected
```

变更说明：
- 新增 `confirm` 动作：进入影子期，设置 `ShadowUntil = now + ShadowMinutes`
- `Record`（原 `DraftRecord`，统一命名）新增字段 `ShadowUntil *time.Time`（`omitempty` 对 `time.Time` 无效，必须用指针）
- Watch goroutine 每轮检查 status=shadow 且 `ShadowUntil != nil && ShadowUntil.Before(now)` 的记录，自动执行 promote
- 原 `/api/v1/ai/drafts/promote`（即时发布）保留供 CLI 兼容，界面只暴露 `confirm`
- 界面在影子期中显示倒计时（"影子期中，约 X 分钟后自动启用"）

### 5.4 API 变更

文件 `secops/internal/api/ai_draft.go`，路由前缀统一为 `/api/v1/ai/...`（与现有一致）。

| 路由 | 方法 | 说明 | 变更 |
|------|------|------|------|
| `/api/v1/ai/drafts` | GET/POST | 列出/生成草案 | POST 支持自动预处理（传入日志源即可，内部跑 HTTP 200 + 去重） |
| `/api/v1/ai/drafts/confirm` | POST | 确认启用（进影子期，定时转正式） | **新增** |
| `/api/v1/ai/drafts/approve` | POST | 原 approve（保留兼容） | 不变 |
| `/api/v1/ai/drafts/promote` | POST | 原即时 promote（保留兼容，CLI 用） | 不变 |
| `/api/v1/ai/preprocess` | POST | 手动预处理（HTTP 200 + 去重，返回统计和剩余行预览） | **新增** |
| `/api/v1/ai/schedule` | GET | 查询调度状态（上次运行、下次运行、开关、日志源） | **新增** |

`confirm` 请求体：`{ "id": "<draft-id>", "shadow_minutes": 30 }`（shadow_minutes 可选，默认取配置值）

`aiDraftItem` 视图结构体同步新增 `shadow_until` 字段，`aiDraftItemOf` 映射补上。

### 5.5 配置变更

`config.go` 的 `Config` 内扩展 `AI` 结构体：

```go
AI struct {
    // 现有 LLM 字段不变：Enabled, Protocol, BaseURL, Endpoint, Model, Models,
    //   KeyFile, KeyEnv, KeyRuntime, TimeoutSeconds, MaxTokens

    // 新增调度字段
    DailyAt       string        `json:"daily_at,omitempty"`       // "02:00" 或 "MON 02:00"
    LogSources    []AILogSource `json:"log_sources,omitempty"`    // 每日处理的日志源
    ShadowMinutes int           `json:"shadow_minutes,omitempty"` // 影子期时长，默认 30
    MaxLines      int           `json:"max_lines,omitempty"`      // 复用 Options.MaxLines
    TopClusters   int           `json:"top_clusters,omitempty"`   // 复用 Options.TopClusters
}

type AILogSource struct {
    Name    string `json:"name"`     // 日志源名（如 nginx、sshd）
    LogPath string `json:"log_path"` // /var/log/ 下绝对路径
    Hint    string `json:"hint,omitempty"` // 可选提示
}
```

**配置联动**（实现时必须同步更新）：
- `config.go` 的 `AI` struct 新增字段
- `MergeDefaults` 补充默认值（ShadowMinutes 默认 30，MaxLines/TopClusters 复用现有默认）
- `ValidateAI` 校验 DailyAt 格式（通过 `scansched.Parse`）、LogSources 路径合法性

### 5.6 前端变更

文件 `secops/web/index.html`，在 `#sec-ai` 区域扩展：

**新增区块：每日调度卡片**
- 调度开关状态（只读展示当前配置）
- 上次运行时间、下次运行时间、上次运行结果
- 配置的日志源列表
- "立即运行"按钮（手动触发一次每日任务）

**预处理结果展示**
- 在草案生成前，展示预处理统计：总行数 / HTTP 200 行数 / 去重剔除行数 / 剩余行数
- 剩余行预览（聚类后的代表行，最多显示若干条）

**草案列表操作变更**
- 原"通过"按钮改为"确认启用"，点击后弹确认框，确认后进入影子期
- 影子期中的草案显示倒计时（基于 `shadow_until` 字段）
- 自动转正式后状态更新为"已启用"

**手动生成保留**
- 用户仍可勾选日志源，点"生成草案"手动触发（走同样的预处理管道）

### 5.7 文件清单

| 文件 | 变更 |
|------|------|
| `internal/rulefactory/preprocess.go` | **新增**：HTTP 200 提取、去重、PreprocessResult、RunPreprocess |
| `internal/rulefactory/schedule.go` | **新增**：Watch、RunDaily、防重入、state 文件 |
| `internal/rulefactory/preprocess_test.go` | **新增**：HTTP 200 提取和去重的单元测试 |
| `internal/rulefactory/schedule_test.go` | **新增**：调度触发和幂等的单元测试 |
| `internal/rulefactory/factory.go` | 修改：Record 新增 ShadowUntil 字段；confirm 逻辑 |
| `internal/rulefactory/store.go` | 修改：保存/加载 ShadowUntil（*time.Time） |
| `internal/api/ai_draft.go` | 修改：新增 confirm、preprocess、schedule 端点；aiDraftItem 补字段 |
| `internal/config/config.go` | 修改：扩展 AI 配置结构体、MergeDefaults、ValidateAI |
| `cmd/secops/main.go` | 修改：daemon 启动 AI Watch goroutine |
| `cmd/secops/ai.go` | 修改：CLI 新增 confirm 子命令、preprocess 子命令 |
| `web/index.html` | 修改：调度卡片、预处理展示、确认按钮、影子期倒计时 |

## 6. 实现者的决定（已记录的约定）

- **调度格式**：只用 scansched 现有的 `HH:MM` / `DOW HH:MM`，不扩展（用户已确认）
- **去重降级**：Go 正则优先 → `(?P<name>` 替换 → 仍失败则跳过+审计标记，不调 fail2ban-regex（用户已确认）
- **confirm 行为**：进影子期 + ShadowMinutes 倒计时 + Watch 自动 promote；原即时 promote 端点保留供 CLI（用户已确认）
- **ShadowUntil 类型**：`*time.Time`（对齐 store.go 中 ApprovedAt/LiveAt 的风格）
- **结构体命名**：统一用 `Record`（非 DraftRecord）
- **路由前缀**：统一 `/api/v1/ai/...`
- **首次运行**：daemon 启动后按下一个 DailyAt 触发，不做启动即跑
- **LLM client**：daemon 启动时构造一次全局共享，key 热更新本期不处理
