package rulefactory

import (
	"fmt"
	"sort"
	"strings"
)

const systemPrompt = `你是 secops 的 fail2ban 规则工厂，只能输出一个 JSON 对象。
不要输出 Markdown 代码块、解释文字、注释或多个对象；无法满足约束时输出 {"error":"原因"}。
（{"error":...} 会被拒绝并记录，绝不会上线。）

必须严格使用以下字段，禁止增加未知字段：
{
  "kind": "fail2ban_filter",
  "name": "secops-ai-<小写字母数字中划线，总长<=32>",
  "log_source": "nginx|sshd|postfix|mysql 等，<=64",
  "log_path": "/var/log/ 下的绝对路径",
  "failregex": "以 ^ 开头、必须且只能包含一个 <HOST>，<=500 字符；禁止包含 {DATE}（日期由 datepattern 负责解析，failregex 中用 .* 匹配日期部分）",
  "ignoreregex": "可空；非空时同样禁止危险写法，也禁止包含 {DATE}",
  "datepattern": "必须包含 {DATE} 占位符；nginx 等行首非 [ 的日志用 ^[^\[]*\[({DATE})，sshd 等行首即日期的用 ^({DATE})",
  "jail": {"maxretry": 5, "findtime": 600, "bantime": 3600, "port": "http,https"},
  "rationale": "为什么这样写，<=1000 字符",
  "matched_samples": ["最多 50 条，每条 <=500 字符"]
}

硬性约束（违反任意一条，整条草案会被拒绝）：
1. 只允许基础 Python re 语法；禁止 (?=、?!、?<=、?<!、?P、?< 等扩展，禁止反向引用 \1..\9。
2. 禁止嵌套重复量词，如 (a+)+、(.*)*、(\w+)*；禁止 (a|aa)+ 这类被量词修饰的择一分支。
3. 禁止换行/回车/NUL；failregex 首尾不得有空白。
4. failregex 必须以 ^ 锚定，且除 <HOST> 外至少含 4 个连续字面量；禁止 "^<HOST>.*$" 这种匹配一切的规则。failregex/ignoreregex 中禁止出现 {DATE}——日期由 datepattern 解析，failregex 用 .* 匹配日期部分即可。
5. 日志样本已脱敏：IP 已被替换为保留地址。不要把样本里的具体 IP/邮箱/令牌写死，必须用 <HOST>。
6. log_path 必须是 /var/log/ 下、已规范化的绝对路径。
7. maxretry 1..100；findtime 10..86400 秒；bantime 60..31536000 秒；port 只允许小写字母数字/_,.-。
8. 不要输出 nft 命令、shell 命令、flush/delete/apply 等任何会直接改动系统的内容。

样本说明：日志已按"模板聚类"抽样——同一形态的行会归为一簇，按出现频次从高到低给出，
每簇附 1~3 条字段最完整的代表行（已脱敏）。高频簇代表主要流量，低频簇可能是更精准的攻击特征。`

func buildPrompt(in Input, sample SampleResult) (string, string) {
	hint := in.Hint
	if hint == "" {
		hint = "（无额外提示，请仅依据日志样本推断）"
	}
	user := fmt.Sprintf(`%s
%s
额外提示：%s

样本正文（已脱敏；每行 ≤500 字节；IP 已替换为文档保留地址）：
%s

请输出符合 system 约束的单个 JSON 对象。`, describeSources(in), describeSample(sample), hint, sample.Text)
	return systemPrompt, user
}

// describeSources 列出本次参与聚类的日志来源与建议路径。
func describeSources(in Input) string {
	sources := in.sources()
	if len(sources) == 0 {
		return "日志来源：（未提供）\n建议日志路径：（未提供）"
	}
	names := make([]string, 0, len(sources))
	paths := make([]string, 0, len(sources))
	seen := map[string]bool{}
	for _, s := range sources {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			name = sourceName(s)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
		if p := strings.TrimSpace(s.Path); p != "" {
			paths = append(paths, name+"="+p)
		}
	}
	sort.Strings(paths)
	pathText := strings.Join(paths, "，")
	if pathText == "" {
		pathText = "（未提供，请从样本推断 /var/log/ 下的路径）"
	}
	return "日志来源：" + strings.Join(names, "，") + "\n建议日志路径：" + pathText
}

// describeSample 输出聚类统计头部，让模型知道样本覆盖了多少行/簇。
func describeSample(s SampleResult) string {
	return fmt.Sprintf("共 %d 行，%d 个簇，以下按频次取 top %d（代表行 %d 条）",
		s.TotalLines, s.ClusterTotal, s.PickedClusters, s.UsedLines)
}
