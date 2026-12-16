#!/bin/bash
# netns 验证环境：veth 一对，netns 侧用真实集合里的源地址访问根侧 18080。
set -e
ip netns del nsgeo 2>/dev/null || true
ip link del vgeo0 2>/dev/null || true
ip netns add nsgeo
ip link add vgeo0 type veth peer name vgeo1
ip link set vgeo1 netns nsgeo
ip addr add 192.168.150.1/24 dev vgeo0
ip link set vgeo0 up
ip netns exec nsgeo ip link set lo up
ip netns exec nsgeo ip link set vgeo1 up
ip netns exec nsgeo ip addr add 192.168.150.2/24 dev vgeo1
# 回程路由：只给两个测试源地址各一条 /32，验证后删除。
ip route replace 1.13.0.5/32 dev vgeo0
ip route replace 1.92.1.5/32 dev vgeo0
pkill -f "http.server 18080" 2>/dev/null || true
nohup python3 -m http.server 18080 --bind 192.168.150.1 >/tmp/http18080.log 2>&1 &
echo $! > /tmp/http18080.pid
sleep 1
curl -s -o /dev/null -w "listener http %{http_code}\n" http://192.168.150.1:18080/
