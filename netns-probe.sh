#!/bin/bash
# 用指定源地址从 netns 访问根侧监听：CONNECT_OK = 放通，CONNECT_FAIL = 被丢。
SRC=$1
ip netns exec nsgeo ip addr flush dev vgeo1
ip netns exec nsgeo ip addr add 192.168.150.2/24 dev vgeo1
ip netns exec nsgeo ip addr add "$SRC/32" dev vgeo1
ip netns exec nsgeo python3 - "$SRC" <<'PY'
import socket, sys
src = sys.argv[1]
s = socket.socket()
s.settimeout(3)
try:
    s.bind((src, 0))
    s.connect(('192.168.150.1', 18080))
    print('CONNECT_OK', src)
except Exception as e:
    print('CONNECT_FAIL', src, type(e).__name__, e)
finally:
    s.close()
PY
