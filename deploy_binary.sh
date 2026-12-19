#!/bin/bash
set -e

echo "--- 停止 secopsd ---"
sudo systemctl stop secopsd
sudo systemctl reset-failed secopsd

echo "--- 部署新二进制（刚构建的）---"
sudo cp /home/xunmu/secops-linux-amd64 /usr/local/bin/secops
sudo chmod +x /usr/local/bin/secops
ls -la /usr/local/bin/secops
file /usr/local/bin/secops

echo "--- 配置 netwatch 数据源（自动探测 conntrack，不可用则铺 nft-log）---"
# 必须在 secopsd 启动之前执行：daemon 启动时读取 config.json 并缓存，
# 之后不会重读磁盘，若在启动后写入 source，daemon 仍会用默认值 conntrack。
sudo /usr/local/bin/secops netwatch install

echo "--- 修复 config.json 属组（secops 用户需可读以启动 Web）---"
sudo chown root:secops /etc/secops/config.json
sudo chmod 0640 /etc/secops/config.json

echo "--- 启动 secopsd ---"
sudo systemctl start secopsd
sleep 3

echo "--- 部署 secops-web systemd 服务 ---"
sudo tee /etc/systemd/system/secops-web.service > /dev/null << 'EOF'
[Unit]
Description=secops 管理面（Web UI + API 反代）
After=secopsd.service
Requires=secopsd.service

[Service]
Type=simple
User=secops
Group=secops
ExecStart=/usr/local/bin/secops web
Restart=on-failure
RestartSec=3
StartLimitBurst=5
StartLimitIntervalSec=60
StateDirectory=secops
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now secops-web.service
sleep 1

echo "--- 服务状态 ---"
sudo systemctl status secopsd --no-pager -l | head -15
echo "--- Web 状态 ---"
sudo systemctl status secops-web --no-pager -l | head -10

echo "--- 端口 ---"
sudo ss -tlnp | grep -E ':(8080|8443)' || echo "(未发现 8080/8443 监听)"

echo "--- 最近日志 ---"
sudo journalctl -u secopsd --no-pager -n 10
