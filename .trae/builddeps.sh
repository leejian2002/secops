#!/bin/bash
set -x
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  g++ make pkg-config python3 python3-pip \
  check libbz2-dev libcurl4-openssl-dev libjson-c-dev libmilter-dev \
  libncurses5-dev libpcre2-dev libssl-dev libxml2-dev zlib1g-dev \
  libmspack-dev cargo rustc
rc=$?
echo "INSTALL_RC=$rc"
cargo --version; rustc --version; cmake --version | head -1; g++ --version | head -1
