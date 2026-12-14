package rulefactory

import (
	"strings"
	"testing"
)

func TestTemplateLine(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string
		drop []string
	}{
		{
			name: "时间戳/状态码/数字",
			in:   `1.2.3.4 - - [14/Dec/2026:10:00:00 +0800] "GET /wp-login.php HTTP/1.1" 404 612 "-" "curl/8.0"`,
			want: []string{"<TS>", "<S404>", "HTTP/<N>.<N>", `/wp-login.php`},
			drop: []string{"14/Dec/2026", "404 612"},
		},
		{
			name: "UUID/URL/十六进制",
			in:   `id=123e4567-e89b-12d3-a456-426614174000 url=https://example.com/a/1 hash=deadbeef00`,
			want: []string{"<UUID>", "<URL>", "<HEX>"},
			drop: []string{"123e4567", "example.com", "deadbeef00"},
		},
		{
			name: "文件系统路径与ISO时间",
			in:   `2026-12-14T10:00:00Z open /var/log/nginx/error.log failed retry=3`,
			want: []string{"<TS>", "<PATH>", "retry=<N>"},
			drop: []string{"/var/log/nginx/error.log", "10:00:00"},
		},
		{
			name: "长 token/base64",
			in:   `blob=QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkwYWJjZGVmZ2hpamts size=7`,
			want: []string{"<TOKEN>", "size=<N>"},
			drop: []string{"QUJDREVG"},
		},
		{
			name: "请求路径保留",
			in:   `1.2.3.4 "GET /api/v2/users?id=42 HTTP/1.1" 500 7`,
			want: []string{`/api/v2/users?id=<N>`, "<S500>"},
			drop: []string{"id=42"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			masked := sanitizeLine(c.in)
			got := templateLine(masked)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Fatalf("模板缺少 %q：\n%s", w, got)
				}
			}
			for _, d := range c.drop {
				if strings.Contains(got, d) {
					t.Fatalf("模板不应包含 %q：\n%s", d, got)
				}
			}
		})
	}
}

func nginxLine(ip, ts, path, status, size string) string {
	return ip + ` - - [` + ts + `] "GET ` + path + ` HTTP/1.1" ` + status + ` ` + size + ` "-" "curl/8.0"`
}

func TestBuildSampleGroupsByTemplate(t *testing.T) {
	log := strings.Join([]string{
		nginxLine("1.1.1.1", "01/Jan/2026:00:00:00 +0800", "/wp-login.php", "404", "12"),
		nginxLine("2.2.2.2", "01/Jan/2026:00:00:05 +0800", "/wp-login.php", "404", "12"),
		nginxLine("3.3.3.3", "01/Jan/2026:00:00:09 +0800", "/wp-login.php", "404", "12"),
		nginxLine("1.1.1.1", "01/Jan/2026:00:00:01 +0800", "/index.html", "200", "1024"),
		nginxLine("1.1.1.1", "01/Jan/2026:00:00:02 +0800", "/index.html", "200", "2048"),
		nginxLine("4.4.4.4", "01/Jan/2026:00:00:03 +0800", "/api/v2/users?id=42", "500", "7"),
	}, "\n")

	res := BuildSample([]Source{{Name: "nginx", Path: "/var/log/nginx/access.log", Log: []byte(log)}}, SampleOptions{})
	if res.TotalLines != 6 || res.ClusterTotal != 3 {
		t.Fatalf("统计错误: total=%d clusters=%d", res.TotalLines, res.ClusterTotal)
	}
	if res.PickedClusters != 3 || res.UsedLines != 6 {
		t.Fatalf("取用错误: picked=%d used=%d", res.PickedClusters, res.UsedLines)
	}
	top := res.Summaries[0]
	if top.Count != 3 || top.Sources["nginx"] != 3 {
		t.Fatalf("最高频簇错误: %+v", top)
	}
	if !strings.Contains(top.Template, "<S404>") {
		t.Fatalf("高频簇应保留状态码: %s", top.Template)
	}
	if top.DistinctIPs != 3 || top.TopIPShare != 33 {
		t.Fatalf("来源分布错误: distinct=%d share=%d", top.DistinctIPs, top.TopIPShare)
	}
	if top.FirstSeen == "" || top.LastSeen == "" || top.FirstSeen == top.LastSeen {
		t.Fatalf("首次/最近出现应被解析: %+v", top)
	}
	if len(res.Clusters[0].Samples) != 3 {
		t.Fatalf("最高频簇应有 3 条代表行，实际 %d", len(res.Clusters[0].Samples))
	}
	// 代表行必须是脱敏后的内容。
	for _, s := range res.Clusters[0].Samples {
		for _, bad := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
			if strings.Contains(s, bad) {
				t.Fatalf("代表行泄露真实 IP %q: %s", bad, s)
			}
		}
	}
	if !strings.Contains(res.Text, "【簇 1】出现 3 次") || !strings.Contains(res.Text, "198.51.100.7") {
		t.Fatalf("样本正文不符合预期:\n%s", res.Text)
	}
}

func TestBuildSampleBudgetAndTopN(t *testing.T) {
	var lines []string
	for i := 0; i < 12; i++ {
		for j := 0; j < 3; j++ {
			lines = append(lines, nginxLine("1.2.3."+itoa(i+1), "01/Jan/2026:00:00:0"+itoa(j)+" +0800",
				"/scan-"+string(rune('a'+i))+".html", "404", "1"))
		}
	}
	log := strings.Join(lines, "\n")

	res := BuildSample([]Source{{Name: "nginx", Log: []byte(log)}}, SampleOptions{MaxLines: 5, TopClusters: 100})
	if res.UsedLines > 5 {
		t.Fatalf("代表行超出预算: %d", res.UsedLines)
	}
	if res.PickedClusters > 5 || res.PickedClusters != len(res.Summaries) {
		t.Fatalf("取用簇数错误: %d", res.PickedClusters)
	}

	res2 := BuildSample([]Source{{Name: "nginx", Log: []byte(log)}}, SampleOptions{TopClusters: 3})
	if res2.PickedClusters != 3 {
		t.Fatalf("top3 应只取 3 簇，实际 picked=%d total=%d used=%d summaries=%+v",
			res2.PickedClusters, res2.ClusterTotal, res2.UsedLines, res2.Summaries)
	}
	if res2.ClusterTotal != 12 {
		t.Fatalf("簇总数应为 12，实际 %d", res2.ClusterTotal)
	}
}

func TestBuildSampleMultiSource(t *testing.T) {
	sshd := strings.Join([]string{
		`Failed password for root from 5.5.5.5 port 40000 ssh2`,
		`Failed password for root from 6.6.6.6 port 40001 ssh2`,
	}, "\n")
	web := nginxLine("7.7.7.7", "01/Jan/2026:00:00:00 +0800", "/wp-login.php", "404", "12")

	res := BuildSample([]Source{
		{Name: "sshd", Path: "/var/log/secure", Log: []byte(sshd)},
		{Name: "nginx", Path: "/var/log/nginx/access.log", Log: []byte(web)},
	}, SampleOptions{})
	if res.TotalLines != 3 || res.ClusterTotal != 2 {
		t.Fatalf("多源统计错误: total=%d clusters=%d", res.TotalLines, res.ClusterTotal)
	}
	var sshdCl, webCl *ClusterSummary
	for i := range res.Summaries {
		switch {
		case res.Summaries[i].Sources["sshd"] > 0:
			sshdCl = &res.Summaries[i]
		case res.Summaries[i].Sources["nginx"] > 0:
			webCl = &res.Summaries[i]
		}
	}
	if sshdCl == nil || sshdCl.Count != 2 || sshdCl.Sources["sshd"] != 2 {
		t.Fatalf("sshd 簇来源归并错误: %+v", sshdCl)
	}
	if webCl == nil || webCl.Sources["nginx"] != 1 {
		t.Fatalf("nginx 簇来源归并错误: %+v", webCl)
	}
	if !strings.Contains(res.Text, "sshd×2") || !strings.Contains(res.Text, "nginx×1") {
		t.Fatalf("样本正文应标注来源:\n%s", res.Text)
	}
}

func TestBuildSampleMasksBeforeClustering(t *testing.T) {
	log := strings.Join([]string{
		`1.2.3.4 admin@corp.internal Authorization: Bearer abcdefghijklmnop`,
		`1.2.3.4 admin@corp.internal Authorization: Bearer abcdefghijklmnop`,
	}, "\n")
	res := BuildSample([]Source{{Name: "nginx", Log: []byte(log)}}, SampleOptions{})
	for _, bad := range []string{"1.2.3.4", "admin@corp.internal", "abcdefghijklmnop"} {
		if strings.Contains(res.Text, bad) {
			t.Fatalf("聚类结果泄露 %q:\n%s", bad, res.Text)
		}
	}
	for _, s := range res.Summaries {
		if strings.Contains(s.Template, "1.2.3.4") || strings.Contains(s.Template, "corp.internal") {
			t.Fatalf("簇模板泄露原始值: %s", s.Template)
		}
	}
	// 脱敏后两行同模板 → 1 簇 2 次；IP 只记数量，不记地址。
	if res.ClusterTotal != 1 || res.Summaries[0].Count != 2 || res.Summaries[0].DistinctIPs != 1 {
		t.Fatalf("聚类统计错误: %+v", res)
	}
}

func TestDescribeSampleHeader(t *testing.T) {
	res := SampleResult{TotalLines: 120, ClusterTotal: 9, PickedClusters: 4, UsedLines: 11}
	h := describeSample(res)
	if !strings.Contains(h, "共 120 行，9 个簇，以下按频次取 top 4") || !strings.Contains(h, "代表行 11 条") {
		t.Fatalf("统计头部错误: %s", h)
	}
}
