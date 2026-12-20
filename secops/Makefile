GO ?= go
BIN := secops
OUT := bin
VERSION := 1.0.0

.PHONY: all build test vet fmt tidy check arm64 dist install uninstall clean

all: check build

## check: 格式 + vet + 单测（CI 的最小门禁）
check: fmt vet test

fmt:
	gofmt -l . | tee /tmp/secops-gofmt.log
	test ! -s /tmp/secops-gofmt.log

vet:
	$(GO) vet ./...

test:
	$(GO) test -race -count=1 ./...

build:
	$(GO) build -trimpath -ldflags "-s -w" -o $(OUT)/$(BIN) ./cmd/secops
	@echo "built $(OUT)/$(BIN)"

## arm64: 交叉编译验证（鲲鹏/飞腾/树莓派等）
arm64:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o $(OUT)/$(BIN)-linux-arm64 ./cmd/secops
	@file $(OUT)/$(BIN)-linux-arm64 || true

## dist: 产出发布包（二进制 + 配置样例 + systemd/nft/fail2ban 模板 + web）
dist: build arm64
	rm -rf dist/secops-$(VERSION)
	mkdir -p dist/secops-$(VERSION)
	cp -r $(OUT) dist/secops-$(VERSION)/
	chmod +x dist/secops-$(VERSION)/$(OUT)/$(BIN)-linux-amd64 dist/secops-$(VERSION)/$(OUT)/$(BIN)-linux-arm64
	cp -r etc deploy web README.md LICENSE dist/secops-$(VERSION)/
	cd dist && tar czf secops-$(VERSION)-linux-amd64.tar.gz secops-$(VERSION)
	@echo "dist/secops-$(VERSION)-linux-amd64.tar.gz"

## install: 一条命令装完（需 root）——等价于 sudo bash deploy/install.sh
## 目标：建号/建目录/装二进制与 web/装 unit/补 allow_uids/生成令牌/启动/自检
install: build
	sudo bash deploy/install.sh --no-build

## uninstall: 一条命令卸（默认保留 /etc/secops 与 /var/lib/secops）
uninstall:
	sudo bash deploy/uninstall.sh

clean:
	rm -rf $(OUT) dist
