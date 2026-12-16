# fail2ban jail 模板

本目录的 jail 由 `secops f2b render <模板名> --out <路径>` 生成，不要手工维护。

内置 8 个模板（见 `internal/f2b/f2b.go` 的 Templates()）：

| 模板 | 适用场景 | 说明 |
|------|----------|------|
| sshd | 通用 SSH 暴力破解 | maxretry 5 / findtime 10m / bantime 1h |
| sshd-ddos | SSH 连接风暴 | maxretry 20 / bantime 2h；**filter=sshd + mode=ddos**（上游 0.10 起已下线独立 `sshd-ddos.conf`） |
| nginx-http-auth | 后台口令爆破 | 依赖 nginx 的 401 日志格式 |
| nginx-botsearch | 扫描器特征路径 | 命中 /.env、/wp-login 等 |
| nginx-limit-req | 限流触发 | 需 nginx limit_req 日志 |
| wordpress-auth | WP 登录爆破 | 只匹配 wp-login.php POST；Debian/Ubuntu 不自带该 filter，缺失时管理台会提示改用「新增模板」写 failregex |
| postfix-sasl | 邮件认证失败 | **filter=postfix + mode=auth**（上游已下线独立 `postfix-sasl.conf`） |
| mysql-auth | 数据库口令爆破 | 需 mysql 错误日志 |
| **nginx-secops-scan** | 漏扫路径/扩展名指纹（`.env`/`.git/HEAD`/`actuator`/`phpmyadmin`/`.sql`/`.bak`/`.zip`…） | 自建 filter；只匹配 4xx/5xx，maxretry 6 / findtime 5m / bantime 24h |
| **nginx-secops-trap** | 蜜罐禁区（`/secops-trap/`、`/.secops-canary`） | 自建 filter；**maxretry=1**、bantime 30 天、单独日志 `secops-trap.log`，零误报；**默认开启**（访问一次即封一个月，停用见下） |
| **nginx-secops-badbot** | 扫描器 UA（sqlmap/nuclei/xray/acunetix…） | 自建 filter；UA 可伪造，只做短封 1h（降噪）；`python-requests`/`Go-http-client` 只观测不封 |

三个 `nginx-secops-*` 是**自建 filter**（上游没有），必须先生成定义文件：

```bash
secops f2b filter --all --dir /etc/fail2ban/filter.d   # 或 make install 自动铺
secops f2b render --out /etc/fail2ban/jail.d/nginx-secops-trap.local nginx-secops-trap
```

`deploy/fail2ban/filter.d/*.conf` 与 `internal/f2b.Filters()` 是同一份内容（有单测强制），
改规则时两边一起改，否则装机铺的 filter 与管理台写入的会漂移。

依赖前提（不满足则正则全部失效）：
- nginx 使用 `deploy/nginx/secops-anti-scan.conf` 里的 `log_format secops`，日志路径
  `/var/log/nginx/access.secops.log` 与蜜罐专用 `/var/log/nginx/secops-trap.log`；
- 蜜罐 `location` 与该 `log_format` 同时生效——两者都已由 `sudo secops nginx-log`
  （install.sh 第 7.1 步）自动接入，并顺带预建 `secops-trap.log`、铺 `/etc/logrotate.d/secops-nginx`；
- 三条规则里 `nginx-secops-scan` / `nginx-secops-badbot` 默认 `enabled=false`，
  先 `dryrun` + 影子期再开；`nginx-secops-trap` **默认 `enabled=true`**。

### 蜜罐规则默认开启（2026-12-16）

蜜罐路径正常用户与善意爬虫都不该访问，所以装完就守住，代价要写在前面：

- `maxretry=1`：访问一次就计数；
- `bantime=2592000`（30 天）：封一次就是一个月，落在 fail2ban 的 nft 表 `f2b-*`；
- 默认开启意味着**误点链接的自己人、不读 robots.txt 的善意爬虫、预览机器人**
  都会吃满一个月的封禁；
- 只想观察不封：管理台给该 jail 勾「影子期」（`banaction=dummy`）。

停用 / 再开启（一条命令，立即改 fail2ban 状态）：

```bash
sudo secops f2b jail nginx-secops-trap --disable   # 停用
sudo secops f2b jail nginx-secops-trap --enable    # 再开启
```

install.sh 第 7.2 步会在 `/etc/fail2ban` 存在时自动执行 `--enable`。该命令先检查
`logpath` 是否存在：日志缺失时它会**跳过而不是写入 `enabled=true`**——fail2ban 在
`logpath` 不存在时会直接启动失败，那比"没启用"严重得多。`--force` 可强行写入。

管理台启用时的回放闸门也据此区分两种情况：有数据却命中 0 条 → 拒绝（规则与日志格式
不匹配）；日志存在但**一条记录都没有** → 允许启用，但审计记 `verified=false`、返回里带
明确警告（默认开启的蜜罐日志天生是空的，不能要求人工先造流量）。

已知注意：`wordpress-auth` 依赖发行版自带的同名 filter，Debian/Ubuntu（fail2ban 1.0.2）**没有**
`filter.d/wordpress-auth.conf`。管理台启用时会明确报"上游 filter 在本机不适用"，并给出三个动作：
换成本机已有的 filter、删除该模板、或「新增模板」自己填 failregex。

## 日志路径 / 删除 / 新增模板（f2b-templates.json）

模板清单的本地增删改落在数据目录的 `f2b-templates.json`（0600，默认 `/var/lib/secops/`），
不回写 `config.json`：

| 字段 | 含义 |
|------|------|
| `overrides` | 内置模板改过的参数（最常见是 `logpath`；也支持 filter/阈值/port/mode/ignoreip/desc） |
| `custom` | 手工新增的模板；`filter_text` 非空时会随 jail 一起写 `filter.d/<filter>.conf` |
| `removed` | 已从列表删除的内置模板名（jail/filter 文件已移除，避免它又冒出来） |

- **日志路径可配置**：`logpath` 允许任意规范化绝对路径（不再限制 `/var/log`），
  但必须是绝对路径、不含换行；启用时按改过的值渲染。
- **删除**：管理台 `DELETE /api/v1/f2b/templates?name=&confirm=true` 会移除
  `jail.d/<name>.local` 与自建 `filter.d/<filter>.conf`（只在内容与写入时一致才删，不会误删发行版同名 filter），
  随后 `fail2ban-client -t` + reload；`-t` 失败会把文件恢复回去。内置模板只是"从列表隐藏"。
- **新增**：`POST /api/v1/f2b/templates` 填名称、filter、日志路径、阈值与 `filter_text`（可选）；
  本机没有该 filter 又没填规则会被拒绝并说明缺什么。
- **backend=polling**：渲染时对文件日志默认写 `backend = polling`。Debian/Ubuntu 的全局
  backend 是 systemd/auto，若不写这一行，`logpath` 会被忽略——现象是"启用成功、jail 在跑、
  但 `fail2ban-client get <jail> logpath` 显示 No file is currently monitored"，一条都不命中。

## ignoreip：先想清楚谁不能封

模板渲染出的 jail 都带一行 `ignoreip`，默认是
`127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 fe80::/10`
（回环 + 私网）。想加内网探针/跳板机：

```bash
secops f2b render nginx-secops-scan --ignoreip '127.0.0.1/8 ::1 10.0.0.0/8 10.8.0.0/16' --out /tmp/scan.local
```

管理台上「启用」`nginx-secops-badbot` 时会强制要求填 ignoreip（空值直接拒绝）：按 UA 封禁
误封代价最高，先封的往往是自己的监控。

## CDN / 反向代理：不还原真实 IP 就会封整个 CDN

fail2ban 读的是 nginx 日志里的第一列地址。站点前面有 CDN 或反代、而 nginx 没配
`set_real_ip_from` / `real_ip_header` 时，日志里全是回源 IP——达到阈值被 ban 的是 CDN 节点，
表现就是"网站对所有人打不开"。

上线前先确认：

```bash
grep -rn 'set_real_ip_from\|real_ip_header' /etc/nginx/
```

没有输出就先把真实 IP 还原配好（CDN 厂商会给出回源段），再用 dryrun 回放确认
`<HOST>` 是访客 IP 而不是 CDN。管理台的 fail2ban 区会在检测到"有 nginx 但没配 real_ip"时
直接给出这条警告。

## 上线纪律（AI 规则同样适用）

1. 先干跑：`secops f2b dryrun --log /var/log/auth.log --filter sshd`
   - 命中 0 条 → **禁止上线**（说明 filter 与日志格式不匹配，上线只会白跑）
   - 管理台「启用」已内置同一道闸门：用 `fail2ban-regex` 回放日志末尾 2 MiB，命中 0 或
     日志读不到都会直接拒绝，预览框会显示"回放命中 N 条"
2. 只在 `jail.d/` 放 `.local` 文件，避免覆盖发行版自带的 `jail.conf`
3. 先影子期（只记录不封）再真封：**影子期要用 `banaction = dummy`**
   （管理台勾「影子期」等价于它）。`action_mwl` 不是"只记录"——它照样会真封，
   只是多写一份 log 并发邮件，拿它当影子期会在你观察期间真的把人封掉。
   影子 24h 后看 `fail2ban.log` 的命中明细，确认误报可接受再换回 `nftables-multiport`
4. 版本适配：0.11.x / 1.0.2 / 1.1.x 的参数名与默认路径存在差异，改配置后必须
   `fail2ban-client -t` 校验再 reload
5. 排查"封了没生效"先确认 iptables 后端：`iptables --version` 输出 `legacy` 时，
   `nftables-multiport` 的规则在 nft 表 `f2b-*` 里，`iptables -L -n` 看不到，
   要用 `nft list ruleset` 查。它与 secops 自己的 `inet secops` 表互不覆盖。

## 解封与命中复盘

误封（探针、合作方爬虫）不必上服务器翻命令：

```bash
secops f2b status                              # 看各 jail 当前封禁
secops f2b unban sshd 203.0.113.9 --yes        # 不带 --yes 只打印将执行的命令
```

管理台「运行状态」里每个封禁 IP 都能直接点「解封」，审计记 `f2b.unban`；
「最近命中」表格从 `fail2ban.log` 末尾解析封禁记录（时间 / jail / 脱敏 IP），
用来判断影子期是否真的在命中、以及要不要放宽阈值。

`f2b.log_path` 可改（默认 `/var/log/fail2ban.log`）；日志被轮转后只显示当前文件里的记录。
