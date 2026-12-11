#!/bin/bash
cd /tmp
f=/tmp/clamav.test.deb
ar p $f control.tar.gz > /tmp/c.tar.gz
ls -l /tmp/c.tar.gz
tar -tzf /tmp/c.tar.gz
echo "-- control --"
tar -xzOf /tmp/c.tar.gz ./control
