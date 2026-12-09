# Spike 执行包（两周验证清单 10 项 + 容器端口治理 + 重启自愈）

对应方案文档 **§13 两周 Spike 清单**。每个脚本 = 一项可判定的验证，输出 `PASS/FAIL/WARN/SKIP`
并在末尾给出汇总与退出码（有 FAIL 即非 0，可直接接 CI）。

## 0. 先读这三条

1. **这些脚本不是在开发机上跑出来的结论。** 本轮开发环境（云主机）没有 `nft` / `ipset` /
   `clamd` / `fail2ban`，且以非 root 运行。这里只对全部脚本做了 `bash -n` 语法校验，并实际运行了
   **00 / 04 / 07** 三个不依赖 root 与 nft 的脚本（结果见文末）。
   其余脚本请在**目标机**（root、已装 nftables）首跑，按 FAIL 项逐条排查。
2. **脚本只做"加表/删自己建的表"**，不接管系统默认策略、不改 ufw/firewalld 规则、不改 `/etc/fail2ban`
   现有配置（09 只读探测）。所有临时表名都带 `$$` 后缀，退出时清理。
3. **不生成、不下载、不分发恶意样本。** `06-engine-bench.sh` 默认只用 EICAR 行业标准测试串跑通链路；
   真实检出率必须用**你自己的样本集**（`--samples /path`）在隔离环境测。

## 1. 验证项与脚本映射（方案 §13 十项 + 本轮新增第 11 项）

| # | 验证项（方案 §13） | 脚本 | 通过标准 | 前置 |
|---|-------------------|------|----------|------|
| 1 | 环境与共存基线 | `00-preflight.sh` | nft 可用、内存≥3GiB、无 FAIL | 无 |
| 2 | nft 独立表共存与原子性 | `01-nft-coexist.sh` | 建表成功、delete+create 同事务、非法规则整事务回滚、既有表不变 | root + nft |
| 3 | GeoIP CSV 转换 | `02-geoip-build.sh --csv <真实CSV>` | CN 前缀 < 500k 且耗时 < 120s，`nft -c` 通过 | root + nft（可 `/usr/bin/time -v` 看 RSS） |
| 4 | 集合规模基准 | `03-set-bench.sh`（`SIZES="1000 10000 50000 100000"`） | 最慢加载 ≤ 3s；超 10s 则必须先做增量写入 | root + nft |
| 5 | 黑白名单冲突 | `04-conflict.sh` | 6 类场景判定正确，危险方向退出码 3 | secops 二进制 |
| 6 | 增量扫描游标（mtime/ctime） | `05-incremental-ctime.sh` | ctime 能多捕获 chmod 类改动；20 万文件 find < 10s | 无（会建 20 万小文件，注意磁盘） |
| 7 | 三引擎检出对比 | `06-engine-bench.sh [--samples DIR]` | 各引擎对样本集有检出；记录耗时与内存 | clamav / yara / LMD（缺则 SKIP） |
| 8 | 隔离区往返 | `07-quarantine-restore.sh` | 内容/权限/mtime 精确还原，payload 0000 | secops 二进制 |
| 9 | 60s 确认窗口与自动回滚 | `08-rollback-60s.sh` | 超时自动回滚、确认后不回滚、冲突拒绝、审计链通过 | root + nft |
| 10a | fail2ban 版本兼容 | `09-f2b-compat.sh` | 版本归族正确、模板键名完整 | fail2ban（只读） |
| 10b | 规则干跑闸门 | `10-regex-guard.sh` | 正例命中≥3、负例 0 命中且退出码 3 | fail2ban-regex |
| 11 | **容器端口治理（FR-25）** | `11-docker-forward.sh` | forward 链 `priority -10` 可建、入向 oifname/出向 iifname、出向无白名单、端口守卫先于 allow、0.0.0.0 发布端口被识别并告警 | root + nft + docker（非 root 只跑渲染校验） |
| 12 | **重启/被清空后的自愈** | `12-reboot-reconcile.sh` | apply 后落盘 active.nft；删表（等价 reboot）→ `fw reconcile` 报缺失 → `--boot` 恢复且端口守卫链与优先级一起回来、重复执行幂等、审计留痕 | root + nft |

## 2. 用法

```bash
cd spike
./00-preflight.sh
sudo ./01-nft-coexist.sh
sudo SIZES="1000 10000 50000" ./03-set-bench.sh
./04-conflict.sh                     # 默认用 ../secops/bin/secops
./05-incremental-ctime.sh
sudo ./06-engine-bench.sh --samples /opt/samples
./07-quarantine-restore.sh
sudo ./08-rollback-60s.sh            # 内部用 10s 窗口以省时间（生产是 60s）
./09-f2b-compat.sh
./10-regex-guard.sh
sudo ./11-docker-forward.sh          # 容器端口治理（非 root 只跑渲染校验）
sudo ./12-reboot-reconcile.sh    # 重启自愈：删表后能否自己恢复
```

环境变量：
- `SPIKE_KEEP=1` 保留临时目录（排障用）
- `SECOPS=/path/to/secops` 指定二进制（默认 `../secops/bin/secops`）

## 3. 本轮已实跑结果（开发机，非目标机）

| 脚本 | 结果 | 说明 |
|------|------|------|
| `00-preflight.sh` | PASS=5 / FAIL=1 / WARN=10 | 唯一 FAIL 是"缺 nft"——开发机本来就没有，符合预期；内存 4032MiB 达标 |
| `04-conflict.sh` | PASS=10 / FAIL=0 | 6 类冲突场景 + 退出码 3 + 非法输入报错全部正确 |
| `07-quarantine-restore.sh` | PASS=9 / FAIL=0 / WARN=1 | 隔离→权限 0000→还原后 sha256/权限(640)/mtime 完全一致 |
| `11-docker-forward.sh` | PASS=5 / FAIL=0 / WARN=1 / SKIP=2 | 渲染层全部通过（priority -10、oifname/iifname 方向、出向无白名单、端口守卫先于 allow）；本机无 docker 与 root，内核与容器实测 SKIP |

未跑：01/02/03/08/11 的 B 段（需 root + nft）、05（会建 20 万文件，避免污染开发机）、06（无 clamav/yara）、
09/10（无 fail2ban）。**这些是本包最大的不确定点，首跑务必逐条记录结果。**

## 4. 跑完怎么用

- 任何一项 FAIL → **对应能力不要上线**，先修脚本暴露的问题（脚本本身就是回归用例，保留进仓库）。
- 02/03 的耗时会直接决定"整表重建"还是要"增量 diff 写入"，这是 v0.2 的技术分叉点。
- 06 的检出率决定是否必须叠加 YARA + LMD（方案结论是必须，这里用数据证实）。
- 08 是 R1（自锁）的唯一挡箭牌，建议每个版本发布前都跑一次。
