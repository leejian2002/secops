#!/bin/bash
# 临时把策略里的 deny_entries 换成某层级集合（或还原备份），apply 后立刻 confirm。
# 用法: policy-deny.sh CN-Jiangsu | CN-Beijing | restore
set -e
FILE=/var/lib/secops/policy/fw.json
MODE=$1
if [ "$MODE" = "restore" ]; then
  cp /tmp/fw.json.bak "$FILE"
else
  python3 - "$MODE" <<'PY'
import json, sys
path = '/var/lib/secops/policy/fw.json'
d = json.load(open(path))
d['deny_entries'] = [e for e in d.get('deny_entries', []) if not str(e.get('note', '')).startswith('netns')]
d['deny_entries'].append({'countries': [sys.argv[1]], 'note': 'netns 验证（临时，验证后还原）'})
with open(path, 'w') as f:
    json.dump(d, f, ensure_ascii=False, indent=2)
print('deny refs ->', [e.get('countries') for e in d['deny_entries'] if e.get('countries')])
PY
fi
/usr/local/bin/secops fw apply 2>&1 | tail -8
/usr/local/bin/secops fw confirm 2>&1 | tail -3
