#!/bin/bash
b=/tmp/cdeb/usr/local/bin/clamscan
echo "=== GLIBC versions required ==="
objdump -T "$b" 2>/dev/null | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -8
echo "=== CXXABI/GLIBCXX ==="
objdump -T "$b" 2>/dev/null | grep -oE 'GLIBCXX_[0-9.]+|CXXABI_[0-9.]+' | sort -Vu | tail -5
echo "=== needed ==="
readelf -d "$b" | grep NEEDED
echo "=== freshclam cli help (static? on dev122 runs) ==="
/tmp/cdeb/usr/local/bin/freshclam --version 2>&1 | head -3
