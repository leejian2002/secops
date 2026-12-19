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

echo "--- 启动 secopsd ---"
sudo systemctl start secopsd
sleep 3

echo "--- 配置 netwatch 数据源（自动探测 conntrack，不可用则铺 nft-log）---"
sudo /usr/local/bin/secops netwatch install

echo "--- 服务状态 ---"
sudo systemctl status secopsd --no-pager -l | head -15

echo "--- 端口 ---"
sudo ss -tlnp | grep -E ':(8080|8443)' || echo "(未发现 8080/8443 监听)"

echo "--- 最近日志 ---"
sudo journalctl -u secopsd --no-pager -n 10
