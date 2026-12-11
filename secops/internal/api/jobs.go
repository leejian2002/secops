// jobs.go：管理面里"触发后不该占住 HTTP 请求"的任务登记表。
//
// 只放在内存：重启后运行状态丢失，但扫描/构建的真实结果仍落在 state 与
// quarantine 目录里。用内存表而不是再引一个队列，是因为这里只需要
// "同一个任务别并发跑两次 + 前端能轮询状态"这两件事。

package api

import (
	"sync"
	"time"

	"secops/internal/rollback"
)

const (
	jobRunning = "running"
	jobDone    = "done"
	jobError   = "error"
)

type jobState struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	// Progress 是当前阶段（如"编译（cmake --build，约 4 分钟）"），
	// 让安装这种十几分钟的任务能告诉用户"卡在哪一步"。
	Progress string `json:"progress,omitempty"`
	Result   any    `json:"result,omitempty"`
	Error    string `json:"error,omitempty"`
}

type jobRegistry struct {
	mu    sync.Mutex
	jobs  map[string]*jobState
	order []string
	limit int
}

func newJobRegistry(limit int) *jobRegistry {
	if limit <= 0 {
		limit = 20
	}
	return &jobRegistry{jobs: map[string]*jobState{}, limit: limit}
}

// create 登记一个 running 任务；调用方随后必须在 goroutine 里 finish。
func (r *jobRegistry) create(kind string) *jobState {
	r.mu.Lock()
	defer r.mu.Unlock()
	j := &jobState{ID: rollback.NewToken(), Kind: kind, Status: jobRunning, StartedAt: time.Now().UTC()}
	r.jobs[j.ID] = j
	r.order = append(r.order, j.ID)
	for len(r.order) > r.limit {
		old := r.order[0]
		r.order = r.order[1:]
		if old != j.ID {
			delete(r.jobs, old)
		}
	}
	cp := *j
	return &cp
}

func (r *jobRegistry) finish(id string, result any, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	if !ok {
		return
	}
	now := time.Now().UTC()
	j.FinishedAt = &now
	j.Result = result
	j.Progress = ""
	if err != nil {
		j.Status = jobError
		j.Error = err.Error()
		return
	}
	j.Status = jobDone
}

// setProgress 更新运行中任务的阶段文案（安装类长任务用）。
func (r *jobRegistry) setProgress(id, stage string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if j, ok := r.jobs[id]; ok && j.Status == jobRunning {
		j.Progress = stage
	}
}

func (r *jobRegistry) get(id string) (jobState, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	j, ok := r.jobs[id]
	if !ok {
		return jobState{}, false
	}
	return *j, true
}

// running 判断某类任务是否还在跑：扫描/构建都只允许同时一个，
// 否则多个 clamdscan 会把磁盘和内存压垮，多个构建会互相覆盖 state。
func (r *jobRegistry) running(kind string) (jobState, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range r.order {
		j := r.jobs[id]
		if j != nil && j.Kind == kind && j.Status == jobRunning {
			return *j, true
		}
	}
	return jobState{}, false
}

// listKind 返回最近的任务（新的在前）。
func (r *jobRegistry) listKind(kind string, max int) []jobState {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]jobState, 0, max)
	for i := len(r.order) - 1; i >= 0 && len(out) < max; i-- {
		j := r.jobs[r.order[i]]
		if j == nil || j.Kind != kind {
			continue
		}
		out = append(out, *j)
	}
	return out
}

// jobReg 懒初始化：测试里常直接构造 &Server{}，不应要求每个用例都记得建表。
func (s *Server) jobReg() *jobRegistry {
	s.jobsOnce.Do(func() {
		if s.jobs == nil {
			s.jobs = newJobRegistry(20)
		}
	})
	return s.jobs
}
