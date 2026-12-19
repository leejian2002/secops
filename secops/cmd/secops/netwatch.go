package main

import (
	"fmt"
	"os"

	"secops/internal/netwatch"
)

// cmdNetWatch 是部署流程里的一步：自动完成 netwatch 数据源的系统侧配置。
//
// 幂等：探测 conntrack 可用则直接启用（只写 config.json）；不可用则自动
// 铺 nft-log 链路（日志目录/文件 + rsyslog 路由 + nft 表 log 规则 + reload），
// 再写 config.json 启用。部署脚本调用，无需用户另行手动配置。
func cmdNetWatch(args []string) int {
	fs, cp, _ := newFS("netwatch")
	conntrack := fs.String("conntrack-path", netwatch.DefaultConntrackPath, "conntrack 采样文件")
	nftLogDir := fs.String("nft-log-dir", netwatch.DefaultNftLogDir, "nft 日志目录")
	nftLogPath := fs.String("nft-log-path", netwatch.DefaultNftLogPath, "nft 日志文件")
	rsyslogConf := fs.String("rsyslog-conf", netwatch.DefaultRsyslogConf, "rsyslog 片段路径")
	nftTable := fs.String("nft-table", netwatch.DefaultNftTable, "nft 表名")
	stateDir := fs.String("state-dir", "/var/lib/secops", "运行时设置目录（同步 runtime-settings.json）")
	dry := fs.Bool("dry-run", false, "只打印将做的改动，不写文件、不执行命令")
	noReload := fs.Bool("no-reload", false, "只写配置不 reload rsyslog")
	asJSON := fs.Bool("json", false, "以 JSON 输出")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	res, err := netwatch.Apply(netwatch.Options{
		ConfigPath:    *cp,
		StateDir:      *stateDir,
		ConntrackPath: *conntrack,
		NftLogDir:     *nftLogDir,
		NftLogPath:    *nftLogPath,
		RsyslogConf:   *rsyslogConf,
		NftTable:      *nftTable,
		DryRun:        *dry,
		NoReload:      *noReload,
	})
	if *asJSON {
		out := map[string]any{"result": res}
		if err != nil {
			out["error"] = err.Error()
		}
		printJSON(out)
		if err != nil {
			return 1
		}
		return 0
	}
	reportNetWatch(res)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[secops][netwatch] 失败：%v\n", err)
		return 1
	}
	return 0
}

// reportNetWatch 把结果打成安装日志里一眼能看懂的行。
func reportNetWatch(res netwatch.Result) {
	switch res.Status {
	case "dry-run":
		fmt.Printf("[secops][netwatch] 演练（--dry-run），数据源：%s，将做以下改动：\n", res.Source)
	case "applied":
		fmt.Printf("[secops][netwatch] 已配置完成，数据源：%s\n", res.Source)
	case "unchanged":
		fmt.Printf("[secops][netwatch] 无需改动，数据源：%s\n", res.Source)
	}
	for _, a := range res.Actions {
		fmt.Printf("  %s\n", a)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "[secops][警告] %s\n", w)
	}
}
