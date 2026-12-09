package policy

import (
	"os"
	"path/filepath"
	"testing"

	"secops/internal/config"
)

func newPolicyFileTestPaths(t *testing.T) config.Paths {
	t.Helper()
	cfg := config.Default()
	cfg.Rebase(t.TempDir())
	p := cfg.Paths()
	if err := p.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyBackupAndRestore(t *testing.T) {
	p := newPolicyFileTestPaths(t)
	base := BasePolicyPath(p.PolicyDir)
	if err := os.WriteFile(base, []byte(`{"allow":["10.0.0.1/32"]}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const snap = "20260101T000000Z"
	if err := BackupBasePolicy(p, snap); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p.SnapDir, snap, policyBackupName)); err != nil {
		t.Fatalf("快照里应有策略备份: %v", err)
	}
	if err := WriteBasePolicy(p, []byte(`{"allow":["203.0.113.7/32"]}`)); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreBasePolicy(p, snap)
	if err != nil || !restored {
		t.Fatalf("应恢复策略文件，restored=%v err=%v", restored, err)
	}
	got, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"allow":["10.0.0.1/32"]}`+"\n" {
		t.Fatalf("恢复内容不对: %q", got)
	}
}

func TestPolicyRestoreWhenFileWasAbsent(t *testing.T) {
	p := newPolicyFileTestPaths(t)
	const snap = "20260102T000000Z"
	if err := BackupBasePolicy(p, snap); err != nil {
		t.Fatal(err)
	}
	if err := WriteBasePolicy(p, []byte(`{"allow":[]}`)); err != nil {
		t.Fatal(err)
	}
	restored, err := restoreBasePolicy(p, snap)
	if err != nil || !restored {
		t.Fatalf("应删除新建的策略文件，restored=%v err=%v", restored, err)
	}
	if _, err := os.Stat(BasePolicyPath(p.PolicyDir)); !os.IsNotExist(err) {
		t.Fatalf("策略文件应已被删除，stat err=%v", err)
	}
}

func TestPolicyRestoreWithoutBackupIsNoop(t *testing.T) {
	p := newPolicyFileTestPaths(t)
	restored, err := restoreBasePolicy(p, "20260103T000000Z")
	if err != nil || restored {
		t.Fatalf("没有备份时不应恢复，restored=%v err=%v", restored, err)
	}
}

func TestPolicyFileRejectsBadSnapshotID(t *testing.T) {
	p := newPolicyFileTestPaths(t)
	if _, err := safeSnapshotID("../etc"); err == nil {
		t.Fatal("目录穿越的快照 ID 必须拒绝")
	}
	if err := BackupBasePolicy(p, "../etc"); err == nil {
		t.Fatal("BackupBasePolicy 应拒绝非法快照 ID")
	}
}

func TestWriteBasePolicyRejectsEmpty(t *testing.T) {
	p := newPolicyFileTestPaths(t)
	if err := WriteBasePolicy(p, []byte("  \n")); err == nil {
		t.Fatal("空策略必须拒绝")
	}
}
