# AI 规则工厂每日自动处理 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将 AI 规则工厂从手动全量生成改造为每日定时预处理（提取 HTTP 200 → 剔除已覆盖行）→ 自动生成草案 → 用户"确认启用"一步进影子期 → 到期自动转正式的完整管道。

**Architecture:** 新增预处理模块和调度器，扩展 Record 状态机支持 confirm+影子期自动 promote，复用现有 Generate 流水线和 f2b 干跑闸门。调度复用 scansched 的 HH:MM 格式和 report.Watch 的 ticker 模式。

**Tech Stack:** Go（标准库为主，无新依赖）、regexp、time、net/http

**Spec:** [docs/superpowers/specs/2026-12-17-ai-rulefactory-daily-design.md](docs/superpowers/specs/2026-12-17-ai-rulefactory-daily-design.md)

## Global Constraints

- Go 标准库，不引入新第三方依赖；无 cgo，可离线交叉编译
- 调度格式只用 scansched 现有的 `HH:MM` / `DOW HH:MM`，不扩展
- 路由前缀统一 `/api/v1/ai/...`
- 跨平台路径处理用 `path`（非 filepath）处理 filter 目录内的正则文件
- `ShadowUntil` 必须用 `*time.Time`（`omitempty` 对 `time.Time` 无效）
- 去重降级：Go 正则优先 → `(?P<name>` 替换 → 仍失败则跳过，不调 fail2ban-regex
- confirm 后进影子期，到期由 Watch 自动 promote；原即时 promote 端点保留供 CLI

## Review Focus

- **非 HTTP 日志行（无状态码）**：ExtractHTTP200 应静默丢弃，不报错、不计入 HTTP200Lines → Task 3 测试覆盖
- **空日志文件**：RunPreprocess 返回空 Remaining，不报错 → Task 3 测试覆盖
- **filter 目录不存在**：LoadExistingFilters 返回空切片，全部行视为未覆盖 → Task 3 测试覆盖
- **Python 专有语法 filter**（`(?P<host>...)`）：先尝试 Go 编译，失败后替换 `(?P<name>`→`(` 再编译，仍失败则跳过并记录 → Task 3 测试覆盖
- **影子期到期时日志已轮转**：自动 promote 复用现有 recheckGate 干跑，干跑失败则不 promote → Task 5 测试覆盖

---

## File Structure

**新增：**
- `secops/internal/rulefactory/preprocess.go` — HTTP 200 提取、去重、PreprocessResult、RunPreprocess
- `secops/internal/rulefactory/preprocess_test.go` — 预处理单元测试
- `secops/internal/rulefactory/schedule.go` — Watch、RunDaily、防重入、state 文件
- `secops/internal/rulefactory/schedule_test.go` — 调度触发和幂等测试

**修改：**
- `secops/internal/rulefactory/store.go` — Record 新增 ShadowUntil 字段
- `secops/internal/rulefactory/factory.go` — 新增 Confirm 函数
- `secops/internal/config/config.go` — 扩展 AI 配置结构体
- `secops/internal/api/ai_draft.go` — 新增 confirm/preprocess/schedule handler，aiDraftItem 补字段
- `secops/internal/api/server.go` — 注册新路由
- `secops/cmd/secops/main.go` — daemon 启动 rulefactory.Watch
- `secops/cmd/secops/ai.go` — CLI 新增 confirm/preprocess 子命令
- `secops/web/index.html` — 调度卡片、预处理展示、确认按钮、影子期倒计时

---

### Task 1: 配置扩展

**Files:**
- Modify: `secops/internal/config/config.go:210-234`（AI struct 字段区）
- Modify: `secops/internal/config/config.go:339-347`（MergeDefaults AI 默认值区）
- Modify: `secops/internal/config/config.go:798-817`（ValidateAI 校验区，在现有 AI 校验逻辑后追加）

**Interfaces:**
- Produces: `config.AI` 新增字段 `DailyAt string`、`LogSources []AILogSource`、`ShadowMinutes int`、`MaxLines int`、`TopClusters int`；新类型 `config.AILogSource`（`Name string`、`LogPath string`、`Hint string`）

- [ ] **Step 1: 扩展 AI struct**

在 `config.go` 的 AI struct（L233 `MaxTokens int` 之后）追加字段：

```go
// DailyAt 是每日自动预处理的触发时刻，格式 HH:MM 或 DOW HH:MM（如 "02:00"、"MON 03:00"）。
DailyAt string `json:"daily_at,omitempty"`
// LogSources 是每日任务要处理的日志源列表。
LogSources []AILogSource `json:"log_sources,omitempty"`
// ShadowMinutes 是确认启用后影子期时长（分钟），默认 30。
ShadowMinutes int `json:"shadow_minutes,omitempty"`
// MaxLines / TopClusters 复用 Options 的对应字段（0 = 默认值）。
MaxLines     int `json:"max_lines,omitempty"`
TopClusters  int `json:"top_clusters,omitempty"`
```

在 AI struct 之后新增：

```go
// AILogSource 描述一个每日任务要处理的日志源。
type AILogSource struct {
	Name    string `json:"name"`
	LogPath string `json:"log_path"`
	Hint    string `json:"hint,omitempty"`
}
```

- [ ] **Step 2: 更新 MergeDefaults**

在 `MergeDefaults` 函数 AI 默认值区（L347 `c.AI.MaxTokens = 1024` 之后）追加：

```go
c.AI.ShadowMinutes = 30
```

- [ ] **Step 3: 更新 ValidateAI**

在 `ValidateAI` 函数末尾（L580 `return ValidateAIEndpoint(c.AI.Endpoint)` 之前或之后，确保在 `if !c.AI.Enabled` 的 early return 之后不执行）追加：若 `c.AI.DailyAt != ""`，调用 `scansched.Parse(c.AI.DailyAt)`，解析失败返回中文错误"ai.daily_at 格式非法（应为 HH:MM 或 DOW HH:MM）"。同时校验每个 LogSource 的 LogPath 非空。

- [ ] **Step 4: 运行编译验证**

Run: `go build ./...`
Expected: 编译通过，无错误

- [ ] **Step 5: Commit**

```bash
git add secops/internal/config/config.go
git commit -m "feat(config): 扩展 AI 配置支持每日调度与影子期"
```

---

### Task 2: Record 扩展 + Confirm 函数

**Files:**
- Modify: `secops/internal/rulefactory/store.go:33-69`（Record struct）
- Modify: `secops/internal/rulefactory/factory.go:244-280`（Promote 函数附近，新增 Confirm）

**Interfaces:**
- Consumes: `config.Config`、`Options`、`Promote`（复用其影子期写入逻辑）
- Produces: `Record.ShadowUntil *time.Time`；`func Confirm(cfg *config.Config, opt Options, id, actor string, shadowMinutes int) (Record, error)`

- [ ] **Step 1: Record 新增 ShadowUntil**

在 `store.go` Record struct 中，`LiveAt *time.Time` 之后追加：

```go
ShadowUntil *time.Time `json:"shadow_until,omitempty"`
```

- [ ] **Step 2: 编译验证字段序列化**

Run: `go build ./...`
Expected: 编译通过

- [ ] **Step 3: 编写 Confirm 函数的失败测试**

在 `secops/internal/rulefactory/rulefactory_test.go` 新增测试 `TestConfirmEntersShadow`：

```go
func TestConfirmEntersShadow(t *testing.T) {
	// 构造一个 pending 状态的 Record（通过 Generate 产出）
	// 调用 Confirm(opt, id, "tester", 30)
	// 断言 rec.Status == StatusShadow
	// 断言 rec.ShadowUntil != nil 且 *rec.ShadowUntil ≈ now+30min
	// 断言 rec.ApprovedAt != nil
}
```

- [ ] **Step 4: 运行测试确认失败**

Run: `go test ./internal/rulefactory/ -run TestConfirmEntersShadow -v`
Expected: FAIL（Confirm 函数未定义）

- [ ] **Step 5: 实现 Confirm 函数**

在 `factory.go` Promote 函数之后新增：

```go
// Confirm 将 pending 草案转入影子期：写入 fail2ban log-only jail，
// 设置 ShadowUntil 计时器。到期后由 schedule.Watch 自动调用 Promote 转正式。
func Confirm(cfg *config.Config, opt Options, id, actor string, shadowMinutes int) (Record, error) {
	rec, err := LoadRecord(opt.StateDir, id)
	if err != nil {
		return rec, err
	}
	if rec.Status != StatusPending {
		return rec, fmt.Errorf("草案状态为 %s，只有 pending 才能确认启用", rec.Status)
	}
	if err := recheckGate(opt, &rec, "ai.confirm"); err != nil {
		return rec, err
	}
	if actor == "" {
		actor = opt.actor()
	}
	// 复用 Promote 中的影子期写入逻辑：构建 jail（shadow=true），Apply
	// 设置 rec.Status = StatusShadow, rec.ApprovedAt = now, rec.ShadowUntil = now + shadowMinutes
	// SaveRecord，返回 rec
}
```

具体实现：参考 Promote 函数中 `f2b.Apply(f2b.Params{...})` 的调用方式，将 `rec.Status` 设为 `StatusShadow`，`rec.ApprovedAt` 和 `rec.ShadowUntil` 设为对应时间值，调用 `SaveRecord`。

- [ ] **Step 6: 运行测试确认通过**

Run: `go test ./internal/rulefactory/ -run TestConfirmEntersShadow -v`
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add secops/internal/rulefactory/store.go secops/internal/rulefactory/factory.go secops/internal/rulefactory/rulefactory_test.go
git commit -m "feat(rulefactory): 新增 confirm 动作与 ShadowUntil 字段"
```

---

### Task 3: 预处理管道

**Files:**
- Create: `secops/internal/rulefactory/preprocess.go`
- Create: `secops/internal/rulefactory/preprocess_test.go`

**Interfaces:**
- Consumes: 无外部依赖（纯标准库）
- Produces:
  - `type ExistingFilter struct { Name, FailRegex, IgnoreRegex, FilterFile string; compiled *regexp.Regexp }`
  - `func LoadExistingFilters(filterDir string) ([]ExistingFilter, error)`
  - `func FilterUnmatched(lines []string, filters []ExistingFilter) (unmatched, matched []string, skippedFilters []string)`
  - `type PreprocessResult struct { TotalLines, HTTP200Lines, RemovedByDedup int; Remaining []string; SkippedFilters []string; Sources []string; RunAt time.Time }`
  - `func RunPreprocess(logPaths []string, filterDir string) (PreprocessResult, error)`
  - `func ExtractHTTP200(lines []string) []string`

- [ ] **Step 1: 编写 ExtractHTTP200 测试**

在 `preprocess_test.go` 中：

```go
func TestExtractHTTP200(t *testing.T) {
	lines := []string{
		`127.0.0.1 - - [18/Dec/2026:02:00:01] "GET /api HTTP/1.1" 200 512 "-" "curl/8.0"`,
		`127.0.0.1 - - [18/Dec/2026:02:00:02] "POST /login HTTP/1.1" 404 0 "-" "curl/8.0"`,
		`not an http log line`,
		`127.0.0.1 - - [18/Dec/2026:02:00:03] "GET / HTTP/1.1" 200 - "-" "curl/8.0"`,
	}
	got := ExtractHTTP200(lines)
	// 应只保留第 1 和第 4 行（状态码 200）
	if len(got) != 2 { ... }
}

func TestExtractHTTP200Empty(t *testing.T) {
	got := ExtractHTTP200(nil)
	if len(got) != 0 { ... }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/rulefactory/ -run TestExtractHTTP200 -v`
Expected: FAIL（ExtractHTTP200 未定义）

- [ ] **Step 3: 实现 ExtractHTTP200**

在 `preprocess.go` 中：

```go
var httpStatusRe = regexp.MustCompile(`"[^"]*"\s+(\d{3})`)

func ExtractHTTP200(lines []string) []string {
	out := make([]string, 0)
	for _, ln := range lines {
		m := httpStatusRe.FindStringSubmatch(ln)
		if len(m) >= 2 && m[1] == "200" {
			out = append(out, ln)
		}
	}
	return out
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/rulefactory/ -run TestExtractHTTP200 -v`
Expected: PASS

- [ ] **Step 5: 编写 LoadExistingFilters 和 FilterUnmatched 测试**

在 `preprocess_test.go` 中，用 `t.TempDir()` 创建临时 filter 目录，写入测试用 `.conf` 文件：

```go
func TestLoadExistingFilters(t *testing.T) {
	dir := t.TempDir()
	// 写入一个 .conf 文件，含 [Definition] 段和 failregex
	// 断言返回的 ExistingFilter 的 Name/FailRegex 正确
	// 测试 filterDir 不存在时返回空切片不报错
}

func TestFilterUnmatched(t *testing.T) {
	filters := []ExistingFilter{
		{Name: "test", FailRegex: "<HOST> .*", IgnoreRegex: ""},
	}
	// 编译后手动设置 compiled 字段（或通过构造函数）
	lines := []string{
		"1.2.3.4 something bad",
		"5.6.7.8 different pattern",
	}
	unmatched, matched, skipped := FilterUnmatched(lines, filters)
	// 第一行被匹配（剔除），第二行未匹配（保留）
}

func TestFilterUnmatchedPythonRegex(t *testing.T) {
	// filter 含 (?P<host>...) Python 语法
	// 验证降级翻译：(?P<host>) -> ( 后能编译，或跳过
}

func TestFilterUnmatchedSkipped(t *testing.T) {
	// filter 含 Go 无法编译的语法（如嵌套重复量词）
	// 验证被跳过，skippedFilters 包含其 Name，行保留为候选
}
```

- [ ] **Step 6: 运行测试确认失败**

Run: `go test ./internal/rulefactory/ -run TestLoadExistingFilters -v`
Expected: FAIL

- [ ] **Step 7: 实现 LoadExistingFilters 和 FilterUnmatched**

在 `preprocess.go` 中实现：

`LoadExistingFilters`：遍历 `filterDir` 下 `*.conf` 文件，读取内容，用正则解析 `failregex = ...` 和 `ignoreregex = ...`（多行取 `\n` 连接）。对每个 filter 尝试编译（见 FilterUnmatched 的编译逻辑），设置 `compiled` 字段（nil 表示跳过）。

编译逻辑（私有函数 `compileFailRegex(failRegex string) *regexp.Regexp`）：
1. 将 `<HOST>` 替换为 `[0-9a-fA-F:.]+`
2. `regexp.Compile`，成功则返回
3. 失败则将 `(?P<name>` 替换为 `(`，再 `regexp.Compile`，成功则返回
4. 仍失败返回 nil

`FilterUnmatched`：遍历 filters，对 compiled 非 nil 的 filter 逐行 `MatchString`。匹配 failregex 且不匹配 ignoreregex 的行归入 matched。所有行遍历后，未在任何 matched 中且未被任何 ignoreregex 排除的行归入 unmatched。compiled 为 nil 的 filter 的 Name 加入 skippedFilters。

- [ ] **Step 8: 运行测试确认通过**

Run: `go test ./internal/rulefactory/ -run 'TestLoadExistingFilters|TestFilterUnmatched' -v`
Expected: PASS

- [ ] **Step 9: 编写 RunPreprocess 测试**

在 `preprocess_test.go` 中：

```go
func TestRunPreprocess(t *testing.T) {
	dir := t.TempDir()
	// 写入一个日志文件，含 HTTP 200 和 404 行
	// 写入一个 filter .conf 文件，覆盖其中部分 200 行
	res, err := RunPreprocess([]string{logPath}, dir)
	// 断言 res.TotalLines > 0, res.HTTP200Lines > 0
	// 断言 res.RemovedByDedup >= 0
	// 断言 res.Remaining 不含被覆盖的行
	// 断言 res.Sources 包含日志路径
}

func TestRunPreprocessEmptyLog(t *testing.T) {
	// 日志文件为空
	// 断言不报错，Remaining 为空
}

func TestRunPreprocessNoFilterDir(t *testing.T) {
	// filterDir 不存在
	// 断言不报错，全部 200 行保留为候选
}
```

- [ ] **Step 10: 运行测试确认失败**

Run: `go test ./internal/rulefactory/ -run TestRunPreprocess -v`
Expected: FAIL

- [ ] **Step 11: 实现 RunPreprocess 和 PreprocessResult**

在 `preprocess.go` 中：

```go
type PreprocessResult struct {
	TotalLines     int      `json:"total_lines"`
	HTTP200Lines   int      `json:"http200_lines"`
	RemovedByDedup int      `json:"removed_by_dedup"`
	Remaining      []string `json:"remaining"`
	SkippedFilters []string `json:"skipped_filters,omitempty"`
	Sources        []string `json:"sources"`
	RunAt          time.Time `json:"run_at"`
}

func RunPreprocess(logPaths []string, filterDir string) (PreprocessResult, error) {
	// 读取所有日志文件（行拼接），统计 TotalLines
	// ExtractHTTP200 提取，统计 HTTP200Lines
	// LoadExistingFilters
	// FilterUnmatched，统计 RemovedByDedup
	// 组装 PreprocessResult，Sources = logPaths
}
```

- [ ] **Step 12: 运行测试确认通过**

Run: `go test ./internal/rulefactory/ -run TestRunPreprocess -v`
Expected: PASS

- [ ] **Step 13: 运行全量测试**

Run: `go test ./internal/rulefactory/ -v`
Expected: 全部 PASS

- [ ] **Step 14: Commit**

```bash
git add secops/internal/rulefactory/preprocess.go secops/internal/rulefactory/preprocess_test.go
git commit -m "feat(rulefactory): 新增预处理管道（HTTP 200 提取 + 去重）"
```

---

### Task 4: 调度器

**Files:**
- Create: `secops/internal/rulefactory/schedule.go`
- Create: `secops/internal/rulefactory/schedule_test.go`

**Interfaces:**
- Consumes: `config.Config`、`config.Paths`、`audit.Log`、`llm.Client`、`scansched.Spec/Parse/Latest`、`Generate`、`RunPreprocess`、`Confirm`（不直接用，由 Watch 自动 promote 时用 `Promote`）
- Produces: `func Watch(cfg *config.Config, paths config.Paths, lg *audit.Log, llmClient *llm.Client, tickerInterval time.Duration, stop <-chan struct{})`

- [ ] **Step 1: 编写 Watch 调度测试**

在 `schedule_test.go` 中，测试调度触发的幂等性：

```go
func TestScheduleIdempotent(t *testing.T) {
	// 构造一个 cfg，DailyAt 设为即将到来的时间点
	// 用 mock llmClient（或 nil，测试空跑）
	// 启动 Watch goroutine
	// 断言同一触发点只执行一次（通过审计记录或 state 文件验证）
}
```

注意：完整调度测试需要构造 llm.Client，较复杂。此测试聚焦 state 文件的幂等去重逻辑，可抽出为内部函数 `shouldRun(statePath, spec, now) bool` 做单元测试。

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/rulefactory/ -run TestScheduleIdempotent -v`
Expected: FAIL

- [ ] **Step 3: 实现调度器**

在 `schedule.go` 中：

```go
type scheduleState struct {
	LastRun string `json:"last_run"` // RFC3339 时间戳
}

// shouldRun 判断当前是否应该触发：spec 的下一个触发点是否已到且未执行过。
func shouldRun(statePath string, spec scansched.Spec, now time.Time) bool {
	// 读取 state 文件，获取 LastRun
	// 计算 spec.Latest(now) 的下一个触发点
	// 若 LastRun < 触发点 <= now，返回 true
}

// Watch 启动每日调度。
func Watch(cfg *config.Config, paths config.Paths, lg *audit.Log, llmClient *llm.Client, tickerInterval time.Duration, stop <-chan struct{}) {
	if tickerInterval <= 0 {
		tickerInterval = 30 * time.Second
	}
	spec, err := scansched.Parse(cfg.AI.DailyAt)
	if err != nil {
		// DailyAt 为空或解析失败：不启动调度，记录审计
		return
	}
	statePath := filepath.Join(paths.StateDir, "ai-schedule-state.json")
	running := false
	var mu sync.Mutex
	t := time.NewTicker(tickerInterval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			mu.Lock()
			if running {
				mu.Unlock()
				continue
			}
			if !shouldRun(statePath, spec, now) {
				mu.Unlock()
				continue
			}
			running = true
			mu.Unlock()
			RunDaily(cfg, paths, lg, llmClient, statePath)
			mu.Lock()
			running = false
			mu.Unlock()
		}
	}
}
```

`RunDaily`：对 `cfg.AI.LogSources` 中每个源调用 `RunPreprocess`，若有剩余行，构造 `Options` + `Input` 调用 `Generate`，审计记录 `ai.scheduled_generate`。无剩余行审计 `ai.scheduled_skip`。同时检查所有 shadow 状态且 ShadowUntil 已到期的记录，调用 `Promote` 自动转正式。

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/rulefactory/ -run TestScheduleIdempotent -v`
Expected: PASS

- [ ] **Step 5: 运行全量测试**

Run: `go test ./internal/rulefactory/ -v`
Expected: 全部 PASS

- [ ] **Step 6: Commit**

```bash
git add secops/internal/rulefactory/schedule.go secops/internal/rulefactory/schedule_test.go
git commit -m "feat(rulefactory): 新增每日调度器与影子期自动 promote"
```

---

### Task 5: API 端点

**Files:**
- Modify: `secops/internal/api/ai_draft.go:46-72`（aiDraftItem struct 补字段）
- Modify: `secops/internal/api/ai_draft.go:74-86`（aiDraftItemOf 补映射）
- Modify: `secops/internal/api/ai_draft.go`（新增 handler 函数）
- Modify: `secops/internal/api/server.go:216-219`（注册路由）

**Interfaces:**
- Consumes: `rulefactory.Confirm`、`rulefactory.RunPreprocess`、`rulefactory.LoadRecord`、`rulefactory.SaveRecord`
- Produces: 3 个新端点：
  - `POST /api/v1/ai/drafts/confirm` — body `{"id":"...", "shadow_minutes":30}`
  - `POST /api/v1/ai/preprocess` — body `{"log_paths":["..."], "filter_dir":"/etc/fail2ban/filter.d"}`
  - `GET /api/v1/ai/schedule` — 返回调度状态

- [ ] **Step 1: aiDraftItem 补 ShadowUntil 字段**

在 `ai_draft.go` 的 `aiDraftItem` struct 中，`LiveAt` 之后追加：

```go
ShadowUntil *time.Time `json:"shadow_until,omitempty"`
```

在 `aiDraftItemOf` 中 `LiveAt: r.LiveAt` 之后追加：

```go
ShadowUntil: r.ShadowUntil,
```

- [ ] **Step 2: 编写 confirm handler 测试**

在 `ai_draft_test.go` 中：

```go
func TestConfirmDraftAPI(t *testing.T) {
	// 创建一个 pending 草案（通过 Generate 或直接构造 Record）
	// POST /api/v1/ai/drafts/confirm {"id":"...", "shadow_minutes":30}
	// 断言 200，返回的 record 状态为 shadow，shadow_until 非空
}
```

- [ ] **Step 3: 运行测试确认失败**

Run: `go test ./internal/api/ -run TestConfirmDraftAPI -v`
Expected: FAIL（路由未注册）

- [ ] **Step 4: 实现 confirm handler**

在 `ai_draft.go` 中新增 `handleAIDraftConfirm`：

```go
func (s *Server) handleAIDraftConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 POST")
		return
	}
	var req struct {
		ID            string `json:"id"`
		ShadowMinutes int    `json:"shadow_minutes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体解析失败: "+err.Error())
		return
	}
	if req.ID == "" {
		writeErr(w, http.StatusBadRequest, "缺少 id")
		return
	}
	shadowMinutes := req.ShadowMinutes
	if shadowMinutes <= 0 {
		shadowMinutes = s.Cfg.AI.ShadowMinutes
	}
	// 构造 Options（复用现有模式：llm.Client、audit、StateDir 等）
	// 调用 rulefactory.Confirm
	// 返回 record JSON
}
```

参考 `handleAIDraftApprove` 的 Options 构造方式（llm.Client 构造、audit、StateDir）。

- [ ] **Step 5: 实现 preprocess handler**

在 `ai_draft.go` 中新增 `handleAIPreprocess`：

```go
func (s *Server) handleAIPreprocess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost { ... }
	var req struct {
		LogPaths  []string `json:"log_paths"`
		FilterDir string   `json:"filter_dir"`
	}
	// 解析，调用 rulefactory.RunPreprocess
	// 返回 PreprocessResult JSON
}
```

默认 FilterDir 为 `/etc/fail2ban/filter.d`。

- [ ] **Step 6: 实现 schedule handler**

在 `ai_draft.go` 中新增 `handleAISchedule`：

```go
func (s *Server) handleAISchedule(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet { ... }
	// 读取 state 文件（ai-schedule-state.json），计算下次触发点
	// 返回 { enabled, daily_at, last_run, next_run, log_sources }
}
```

- [ ] **Step 7: 注册路由**

在 `server.go` L219 附近追加：

```go
mux.HandleFunc("/api/v1/ai/drafts/confirm", s.auth(s.handleAIDraftConfirm))
mux.HandleFunc("/api/v1/ai/preprocess", s.auth(s.handleAIPreprocess))
mux.HandleFunc("/api/v1/ai/schedule", s.auth(s.handleAISchedule))
```

- [ ] **Step 8: 运行测试确认通过**

Run: `go test ./internal/api/ -run TestConfirmDraftAPI -v`
Expected: PASS

- [ ] **Step 9: 运行全量 API 测试**

Run: `go test ./internal/api/ -v`
Expected: 全部 PASS

- [ ] **Step 10: Commit**

```bash
git add secops/internal/api/ai_draft.go secops/internal/api/server.go secops/internal/api/ai_draft_test.go
git commit -m "feat(api): 新增 confirm/preprocess/schedule 端点"
```

---

### Task 6: daemon 启动调度 + CLI

**Files:**
- Modify: `secops/cmd/secops/main.go:1489-1495`（daemon Watch goroutine 区）
- Modify: `secops/cmd/secops/ai.go`（新增 confirm/preprocess 子命令）

**Interfaces:**
- Consumes: `rulefactory.Watch`、`llm.NewClient`、`config.AIKeySource`
- Produces: CLI 子命令 `secops ai confirm <id>` 和 `secops ai preprocess <log-path>`

- [ ] **Step 1: daemon 启动 rulefactory.Watch**

在 `main.go` L1495 `go scanwatch.Watch(...)` 之后追加：

```go
// AI 规则工厂每日调度：始终启动，由 cfg.AI.DailyAt 和 cfg.AI.LogSources 决定是否触发。
go rulefactory.Watch(b.cfg, b.p, b.lg, b.llmClient, 30*time.Second, nil)
```

前提：daemon 启动时需构造全局 `llm.Client`（若 `cfg.AI.Enabled`）。在 daemon 启动流程中（`b` 结构体初始化处）构造：

```go
if b.cfg.AI.Enabled {
	key, _, err := b.cfg.AIKeySource()
	if err == nil {
		timeout := time.Duration(b.cfg.AI.TimeoutSeconds) * time.Second
		client, cerr := llm.NewClient(llm.Options{
			Protocol: b.cfg.AI.Protocol, BaseURL: b.cfg.AI.BaseURL,
			Endpoint: b.cfg.AI.Endpoint, Model: b.cfg.AI.Model,
			Key: key, Timeout: timeout, MaxTokens: b.cfg.AI.MaxTokens,
		})
		if cerr == nil {
			b.llmClient = client
		}
	}
}
```

- [ ] **Step 2: 编译验证**

Run: `go build ./...`
Expected: 编译通过

- [ ] **Step 3: CLI 新增 confirm 子命令**

在 `cmd/secops/ai.go` 中，在现有子命令分发处新增：

```go
case "confirm":
	return cmdAIConfirm(args[1:])
case "preprocess":
	return cmdAIPreprocess(args[1:])
```

`cmdAIConfirm`：解析 `--id` 和 `--shadow-minutes` 参数，调用 `rulefactory.Confirm`，输出结果。

`cmdAIPreprocess`：解析 `--log-path`（可多次）和 `--filter-dir`，调用 `rulefactory.RunPreprocess`，输出统计和剩余行预览。

- [ ] **Step 4: 编译验证**

Run: `go build ./...`
Expected: 编译通过

- [ ] **Step 5: Commit**

```bash
git add secops/cmd/secops/main.go secops/cmd/secops/ai.go
git commit -m "feat(daemon): 启动 AI 每日调度，CLI 新增 confirm/preprocess"
```

---

### Task 7: 前端变更

**Files:**
- Modify: `secops/web/index.html`（`#sec-ai` 区域，约 L2200-2560）

**Interfaces:**
- Consumes: `GET /api/v1/ai/schedule`、`POST /api/v1/ai/preprocess`、`POST /api/v1/ai/drafts/confirm`、`GET /api/v1/ai/drafts`
- Produces: 调度状态卡片、预处理统计展示、确认启用按钮、影子期倒计时显示

- [ ] **Step 1: 新增调度状态卡片**

在 `#sec-ai` 区域顶部新增"每日调度"卡片，调用 `GET /api/v1/ai/schedule` 获取状态，展示：调度时间（DailyAt）、日志源列表、上次运行时间、下次运行时间、"立即运行"按钮（手动触发一次，调用一个轻量端点或复用现有生成流程）。

- [ ] **Step 2: 草案列表确认按钮变更**

将原有"通过"（approve）按钮改为"确认启用"，点击后弹出确认对话框，确认后调用 `POST /api/v1/ai/drafts/confirm`，body 为 `{"id":"...", "shadow_minutes":30}`。成功后刷新列表。

- [ ] **Step 3: 影子期倒计时显示**

对状态为 `shadow` 的草案，根据 `shadow_until` 字段计算倒计时，显示"影子期中，约 X 分钟后自动启用"。倒计时每秒更新（或每 10 秒）。

- [ ] **Step 4: 预处理统计展示**

在生成草案前（手动生成或每日自动），展示预处理统计：总行数、HTTP 200 行数、去重剔除行数、剩余行数。可通过调用 `POST /api/v1/ai/preprocess` 获取后展示，或在生成流程中返回统计。

- [ ] **Step 5: 验证前端加载**

Run: `go build ./... && go run ./cmd/secops web`
Expected: 编译通过，web 服务正常启动，AI 区域显示调度卡片和确认按钮

- [ ] **Step 6: Commit**

```bash
git add secops/web/index.html
git commit -m "feat(web): AI 调度卡片、确认启用按钮与影子期倒计时"
```

---

## Execution Handoff

计划已完成并保存至 `docs/superpowers/plans/2026-12-18-ai-rulefactory-daily-plan.md`。请审阅计划，确认是否准确反映了你的意图。确认后请选择执行方式：

- **Subagent 驱动**：每个任务由独立 subagent 实现并审查，任务间有独立审查门，最后做全分支审查。最彻底，每个任务和审查消耗一次新上下文。
- **原生执行**：我在本会话中逐任务实现，最后由独立审查者在最强模型上审查整个分支。最快，直到最后才做独立审查。适合任务间接口依赖清晰、计划自包含的情况。

对于这个计划，我推荐**原生执行**，因为任务间接口已在各任务的 Interfaces 块中明确锁定，7 个任务的规模适中，计划已携带完整设计上下文。计划是否准确，以及选择哪种执行方式？
