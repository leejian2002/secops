// validate.go：用 nft -c 做"真语法校验"。
//
// 为什么不能只靠单测：nft 的语法细节（链优先级写法、匿名接口集合、set 名合法性）
// 只有 nft 自己最清楚。渲染正确的字符串不代表 nft 能接受，`nft -c -f` 是唯一的真闸门。
//
// 注意：`nft -c` 需要 CAP_NET_ADMIN（与真正 apply 同权限），非 root 会得到
// "Operation not permitted"，这里会把它翻译成人话，而不是当成语法错误。
package fw

import (
	"fmt"
	"os"
	"strings"
)

// Validate 检查 Ruleset 是否能被 nft 解析。不会改动内核（-c 是 check 模式）。
//
// 校验时强制不带 delete table：check 模式下删除不存在的表会报错，
// 而真实 apply 的 delete 与建表在同一个事务里，语义不同。
func Validate(rs Ruleset) error {
	if look("nft") == "" {
		return fmt.Errorf("未找到 nft，无法做语法校验（先 install nftables）")
	}
	rs.DeleteFirst = false
	text, err := Render(rs)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "secops-check-*.nft")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if _, err := Exec("nft", "-c", "-f", name); err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "permitted") || strings.Contains(low, "permission") || strings.Contains(low, "not allowed") {
			return fmt.Errorf("nft -c 需要 root/CAP_NET_ADMIN（当前权限不足）: %w", err)
		}
		return fmt.Errorf("nft -c 语法校验失败: %w", err)
	}
	return nil
}
