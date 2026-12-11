// install.go 实现 secops fw install：按发行版安装 nftables。
//
// 边界（与 av install 同样的保守原则）：
//   - 已经有 nft 就幂等短路：不升级、不重装、不碰包管理器；
//   - 不启用发行版的 nftables.service：其 /etc/nftables.conf 常带 flush ruleset，
//     会清掉别人和 secops 自己的表；规则持久化由 secopsd 的 active.nft + reconcile 负责；
//   - 安装后只做只读验证（nft --version / nft list tables），不加载任何规则。
package fw

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"secops/internal/distro"
	"secops/internal/pkgmgr"
)

// InstallStep 是安装计划中的一步。
type InstallStep struct {
	Name          string   `json:"name"`
	Cmd           []string `json:"cmd,omitempty"`
	Env           []string `json:"env,omitempty"`
	IgnoreFailure bool     `json:"ignore_failure,omitempty"`
}

// InstallPlan 是某一发行版的 nftables 安装计划。
type InstallPlan struct {
	Distro distro.Info   `json:"distro"`
	Family string        `json:"family"`
	Steps  []InstallStep `json:"steps"`
	Notes  []string      `json:"notes,omitempty"`
}

// InstallOptions 控制安装执行。
type InstallOptions struct {
	DryRun bool
}

// InstallStepResult 是单步执行结果。
type InstallStepResult struct {
	Name   string   `json:"name"`
	Status string   `json:"status"` // planned|ok|ignored|skipped|error
	Cmd    []string `json:"cmd,omitempty"`
	Output string   `json:"output,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// InstallResult 是整次安装的结果。
type InstallResult struct {
	Distro           distro.Info         `json:"distro"`
	Family           string              `json:"family"`
	DryRun           bool                `json:"dry_run"`
	AlreadyInstalled bool                `json:"already_installed"`
	NftBin           string              `json:"nft_bin,omitempty"`
	NftVersion       string              `json:"nft_version,omitempty"`
	Steps            []InstallStepResult `json:"steps"`
	Notes            []string            `json:"notes,omitempty"`
	Error            string              `json:"error,omitempty"`
}

// PlanInstall 生成 nftables 安装计划。
func PlanInstall(d distro.Info) (InstallPlan, error) {
	if d.Family == "" {
		d.Family = distro.FamilyOf(d.ID, d.IDLike)
	}
	p := InstallPlan{Distro: d, Family: d.Family}
	if p.Family == "" {
		return p, fmt.Errorf("不支持的发行版 %q；请用 --distro 指定 debian|rhel|fedora|suse|arch|alpine", d.ID)
	}
	switch p.Family {
	case "debian":
		// apt 命令一律走 pkgmgr：secopsd 的能力集不含 SETUID/SETGID，apt 默认把
		// 下载方法降权到 _apt 会 setgroups 失败（详见 internal/pkgmgr 包注释）。
		p.Steps = []InstallStep{
			{Name: "apt-get update", Cmd: pkgmgr.AptUpdate(), IgnoreFailure: true},
			{Name: "安装 nftables", Cmd: pkgmgr.AptInstall("nftables"),
				Env: []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"}},
		}
	case "rhel", "fedora":
		p.Steps = []InstallStep{
			{Name: "安装 nftables", Cmd: []string{"dnf", "install", "-y", "nftables"}},
		}
	case "suse":
		p.Steps = []InstallStep{
			{Name: "zypper 安装 nftables", Cmd: []string{"zypper", "--non-interactive", "install", "nftables"}},
		}
	case "arch":
		p.Steps = []InstallStep{
			{Name: "pacman 安装 nftables", Cmd: []string{"pacman", "-Sy", "--noconfirm", "nftables"}},
		}
	case "alpine":
		p.Steps = []InstallStep{
			{Name: "apk 安装 nftables", Cmd: []string{"apk", "add", "--no-cache", "nftables"}},
		}
	default:
		return p, fmt.Errorf("暂不支持发行版家族 %q", p.Family)
	}
	p.Notes = append(p.Notes,
		"不启用 nftables.service：发行版默认的 /etc/nftables.conf 常含 flush ruleset，会清空现有表（包括别人的表）；规则持久化由 secopsd 的 active.nft + reconcile 负责。",
		"安装后不加载任何规则；下一步用 secops fw plan 预览、secops fw apply 应用（带确认窗口与超时自动回滚）。")
	return p, nil
}

// PlanInstallByID 用于 --distro 覆盖（接受发行版 ID 或家族名）。
func PlanInstallByID(id string) (InstallPlan, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	switch id {
	case "debian", "rhel", "fedora", "suse", "arch", "alpine":
		return PlanInstall(distro.Info{ID: id, Family: id})
	}
	return PlanInstall(distro.Info{ID: id, Family: distro.FamilyOf(id, "")})
}

func clampInstallOutput(s string) string {
	s = strings.TrimSpace(s)
	const max = 4000
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}

func nftVersion() string {
	out, err := Exec("nft", "--version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// Install 执行安装计划。已有 nft 时直接返回成功（幂等），不需要 root。
func Install(plan InstallPlan, opt InstallOptions) InstallResult {
	res := InstallResult{Distro: plan.Distro, Family: plan.Family, DryRun: opt.DryRun, Notes: plan.Notes}
	if opt.DryRun {
		res.NftBin = look("nft")
		res.NftVersion = nftVersion()
		if res.NftBin != "" {
			res.AlreadyInstalled = true
			res.Notes = append(res.Notes, "当前已安装 nft；真实执行会幂等短路（下面的计划仅用于预览缺失场景）")
		}
		for _, s := range plan.Steps {
			res.Steps = append(res.Steps, InstallStepResult{Name: s.Name, Status: "planned", Cmd: s.Cmd})
		}
		return res
	}
	if bin := look("nft"); bin != "" {
		res.AlreadyInstalled = true
		res.NftBin = bin
		res.NftVersion = nftVersion()
		res.Steps = append(res.Steps, InstallStepResult{Name: "检测 nft", Status: "skipped", Output: bin})
		res.Notes = append(res.Notes, "已安装 nft，跳过包管理器（本命令不升级、不重装）。")
		return res
	}
	if os.Geteuid() != 0 {
		res.Error = "需要 root 权限：请用 sudo secops fw install 运行"
		return res
	}
	for _, step := range plan.Steps {
		if len(step.Cmd) == 0 {
			continue
		}
		r := InstallStepResult{Name: step.Name, Cmd: step.Cmd}
		cmd := exec.Command(step.Cmd[0], step.Cmd[1:]...)
		cmd.Env = append(os.Environ(), step.Env...)
		out, err := cmd.CombinedOutput()
		r.Output = clampInstallOutput(string(out))
		if err != nil {
			r.Error = err.Error()
			if step.IgnoreFailure {
				r.Status = "ignored"
			} else {
				r.Status = "error"
				res.Steps = append(res.Steps, r)
				res.Error = fmt.Sprintf("%s 失败: %v", step.Name, err)
				res.NftBin = look("nft")
				res.NftVersion = nftVersion()
				return res
			}
		} else {
			r.Status = "ok"
		}
		res.Steps = append(res.Steps, r)
	}

	// 只读验证：能执行 nft 且能列出现有表，才算真的可用。
	bin := look("nft")
	res.NftBin = bin
	res.NftVersion = nftVersion()
	if bin == "" {
		res.Error = "安装后仍未找到 nft：包管理器报告成功但二进制缺失，请检查 PATH 或手工安装 nftables"
		return res
	}
	if _, err := Exec("nft", "list", "tables"); err != nil {
		res.Error = fmt.Sprintf("安装后 nft 不可用（list tables 失败）: %v", err)
	}
	return res
}
