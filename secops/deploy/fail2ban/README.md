# fail2ban jail 模板

本目录的 jail 由 `secops f2b render <模板名> --out <路径>` 生成，不要手工维护。

内置 8 个模板（见 `internal/f2b/f2b.go` 的 Templates()）：

| 模板 | 适用场景 | 说明 |
|------|----------|------|
| sshd | 通用 SSH 暴力破解 | maxretry 5 / findtime 10m / bantime 1h |
| sshd-ddos | SSH 连接风暴 | 阈值更低，bantime 更长 |
| nginx-http-auth | 后台口令爆破 | 依赖 nginx 的 401 日志格式 |
| nginx-botsearch | 扫描器特征路径 | 命中 /.env、/wp-login 等 |
| nginx-limit-req | 限流触发 | 需 nginx limit_req 日志 |
| wordpress-auth | WP 登录爆破 | 只匹配 wp-login.php POST |
| postfix-sasl | 邮件认证失败 | 需开启 postfix SASL 日志 |
| mysql-auth | 数据库口令爆破 | 需 mysql 错误日志 |
| **nginx-secops-scan** | 漏扫路径/扩展名指纹（`.env`/`.git/HEAD`/`actuator`/`phpmyadmin`/`.sql`/`.bak`/`.zip`…） | 自建 filter；只匹配 4xx/5xx，maxretry 6 / findtime 5m / bantime 24h |
| **nginx-secops-trap** | 蜜罐禁区（`/secops-trap/`） | 自建 filter；**maxretry=1**、bantime 30 天、单独日志 `secops-trap.log`，零误报 |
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
- 蜜罐 `location` 与该 `log_format` 同时生效；
- 三条规则默认 `enabled=false`，先 `dryrun` + 影子期再开。

已知注意：`wordpress-auth` 依赖发行版自带的同名 filter，部分版本没有此文件，启用前先确认
`ls /etc/fail2ban/filter.d/wordpress-auth.conf`，缺失则需自建。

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
