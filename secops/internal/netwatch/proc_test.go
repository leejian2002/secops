package netwatch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHexIPToDottedIPv4(t *testing.T) {
	cases := map[string]string{
		"0100007F": "127.0.0.1",
		"0200000A": "10.0.0.2",
		"00000000": "0.0.0.0",
		"0201A8C0": "192.168.1.2", // 192.168.1.2 小端
	}
	for in, want := range cases {
		got := hexIPToDotted(in)
		if got != want {
			t.Errorf("hexIPToDotted(%q) = %q, want %q", in, got, want)
		}
	}
	if got := hexIPToDotted("ABCD"); got != "" {
		t.Errorf("hexIPToDotted 长度非法应返回空, got %q", got)
	}
}

func TestSplitHexAddr(t *testing.T) {
	ip, port := splitHexAddr("0100007F:1F90")
	if ip != "127.0.0.1" || port != "8080" {
		t.Errorf("splitHexAddr = (%q, %q), want (127.0.0.1, 8080)", ip, port)
	}
	if ip, _ := splitHexAddr("no-colon"); ip != "" {
		t.Errorf("无冒号应返回空, got %q", ip)
	}
}

func TestScanProcNetSocketsBidirectional(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tcp")
	content := "  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode\n" +
		"  12: 0100007F:1F90 0200000A:0050 01 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 20 4 30 10 -1\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	inodes := map[string]int64{}
	scanProcNetSockets(path, "tcp", inodes)

	// 双向登记：本机 127.0.0.1:8080 → 10.0.0.2:80
	keyA := "127.0.0.1|8080|10.0.0.2|80|tcp"
	keyB := "10.0.0.2|80|127.0.0.1|8080|tcp"
	if inodes[keyA] != 12345 || inodes[keyB] != 12345 {
		t.Errorf("双向登记失败: %v", inodes)
	}
	// 表头不应被登记
	if len(inodes) != 2 {
		t.Errorf("应只登记 2 个方向键, got %d: %v", len(inodes), inodes)
	}
}

func TestSocketKeyMatch(t *testing.T) {
	c := Conn{SrcIP: "127.0.0.1", SrcPort: 8080, DstIP: "10.0.0.2", DstPort: 80, Proto: "tcp"}
	want := "127.0.0.1|8080|10.0.0.2|80|tcp"
	if got := socketKey(c); got != want {
		t.Errorf("socketKey = %q, want %q", got, want)
	}
}

func TestProcsSliceSorted(t *testing.T) {
	m := map[string]ProcInfo{
		"2|b":  {PID: 2, Name: "b"},
		"1|a":  {PID: 1, Name: "a"},
		"3|c":  {PID: 3, Name: "c"},
	}
	got := procsSlice(m)
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].PID > got[i].PID {
			t.Errorf("未按 PID 升序: %v", got)
		}
	}
	if got := procsSlice(nil); got != nil {
		t.Errorf("空映射应返回 nil, got %v", got)
	}
}

func TestProcKey(t *testing.T) {
	if procKey(ProcInfo{PID: 109671, Name: "XunmuRemote"}) != "109671|XunmuRemote" {
		t.Error("procKey 不符合预期")
	}
}
