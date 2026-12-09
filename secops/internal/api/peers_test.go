package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestPeersView(t *testing.T) {
	s := newSettingsTestServer(t)
	rec := getJSON(t, s.handlePeers, "/api/v1/peers")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET peers 应 200，实际 %d: %s", rec.Code, rec.Body.String())
	}
	var v peersView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.Vendor == "" || v.ConsoleHint == "" {
		t.Fatalf("应返回厂商与控制台提示: %+v", v)
	}
}

func TestAddrInAllow(t *testing.T) {
	allow := []string{" 203.0.113.0/24 ", "10.0.0.5", "not-an-ip"}
	if !addrInAllow("203.0.113.9", allow) {
		t.Fatal("网段内地址应命中 allow")
	}
	if !addrInAllow("10.0.0.5", allow) {
		t.Fatal("单 IP 应命中 allow")
	}
	if addrInAllow("198.51.100.1", allow) {
		t.Fatal("网段外地址不应命中")
	}
}
