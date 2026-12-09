package main

// 登录页与首次初始化页由管理面直接输出，不依赖静态目录里的文件，
// 避免升级时出现"二进制已换、页面还是旧版"的错配。

const authPageStyle = `
  :root { --bg:#0f1416; --panel:#161d20; --line:#24313a; --text:#d8e2e6; --muted:#7f939d;
          --accent:#17a673; --danger:#c0392b; }
  * { box-sizing:border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:var(--bg); color:var(--text);
         font:14px/1.6 -apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif; }
  main { width:360px; background:var(--panel); border:1px solid var(--line); border-radius:8px;
         padding:26px 26px 22px; }
  h1 { font-size:18px; margin:0 0 4px; font-weight:600; letter-spacing:.5px; }
  h1 span { color:var(--accent); }
  .hint { color:var(--muted); font-size:12.5px; margin:0 0 18px; }
  label { display:block; color:var(--muted); font-size:12.5px; margin:12px 0 5px; }
  input { width:100%; background:#0b1013; color:var(--text); border:1px solid var(--line);
          border-radius:4px; padding:8px 10px; font-size:14px; }
  input:focus { outline:none; border-color:var(--accent); }
  button { width:100%; margin-top:18px; background:var(--accent); border:1px solid var(--accent);
           border-radius:4px; color:#04120c; font-weight:600; padding:9px 12px; font-size:14px; cursor:pointer; }
  button:disabled { opacity:.6; cursor:default; }
  #msg { min-height:20px; margin:12px 0 0; color:var(--danger); font-size:12.5px; }
  .note { color:var(--muted); font-size:12px; margin:14px 0 0; }
`

const loginPageHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>secops 登录</title>
<style>` + authPageStyle + `</style>
</head>
<body>
<main>
  <h1>secops <span>管理台</span></h1>
  <p class="hint">仅监听回环地址；请通过 SSH 隧道或带 mTLS 的反向代理访问。</p>
  <form id="f">
    <label for="u">用户名</label>
    <input id="u" name="username" autocomplete="username" autofocus required maxlength="32">
    <label for="p">密码</label>
    <input id="p" name="password" type="password" autocomplete="current-password" required maxlength="128">
    <button id="b" type="submit">登录</button>
    <p id="msg" role="alert"></p>
  </form>
</main>
<script>
(function () {
  var f = document.getElementById('f');
  var msg = document.getElementById('msg');
  var btn = document.getElementById('b');
  f.addEventListener('submit', async function (e) {
    e.preventDefault();
    btn.disabled = true;
    msg.textContent = '登录中…';
    try {
      var r = await fetch('/api/v1/auth/login', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: document.getElementById('u').value.trim(),
          password: document.getElementById('p').value
        })
      });
      var b = await r.json().catch(function () { return {}; });
      if (r.ok) { location.href = '/'; return; }
      var t = b.error || ('HTTP ' + r.status);
      if (r.status === 429 && b.retry_after) { t += '（' + b.retry_after + ' 秒后重试）'; }
      msg.textContent = t;
    } catch (err) {
      msg.textContent = '无法连接管理面：' + err.message;
    }
    btn.disabled = false;
  });
})();
</script>
</body>
</html>
`

const setupPageHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>secops 初始化</title>
<style>` + authPageStyle + `</style>
</head>
<body>
<main>
  <h1>secops <span>初始化</span></h1>
  <p class="hint">首次部署：设置管理台的第一个账号。密码只保存哈希，之后不可找回，只能重置。</p>
  <form id="f">
    <label for="u">用户名（3..32 位字母、数字、_ . -）</label>
    <input id="u" name="username" autocomplete="username" autofocus required maxlength="32" pattern="[A-Za-z0-9][A-Za-z0-9_.\-]{2,31}">
    <label for="p">密码（至少 10 个字符）</label>
    <input id="p" name="password" type="password" autocomplete="new-password" required minlength="10" maxlength="128">
    <label for="p2">确认密码</label>
    <input id="p2" name="password2" type="password" autocomplete="new-password" required minlength="10" maxlength="128">
    <button id="b" type="submit">创建账号并进入管理台</button>
    <p id="msg" role="alert"></p>
  </form>
  <p class="note">管理面只监听 127.0.0.1，不会对公网开放。</p>
</main>
<script>
(function () {
  var f = document.getElementById('f');
  var msg = document.getElementById('msg');
  var btn = document.getElementById('b');
  f.addEventListener('submit', async function (e) {
    e.preventDefault();
    var pw = document.getElementById('p').value;
    if (pw !== document.getElementById('p2').value) {
      msg.textContent = '两次输入的密码不一致';
      return;
    }
    if (pw.length < 10) {
      msg.textContent = '密码至少 10 个字符';
      return;
    }
    btn.disabled = true;
    msg.textContent = '创建中…';
    try {
      var r = await fetch('/api/v1/auth/setup', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: document.getElementById('u').value.trim(),
          password: pw
        })
      });
      var b = await r.json().catch(function () { return {}; });
      if (r.ok) { location.href = '/'; return; }
      msg.textContent = b.error || ('HTTP ' + r.status);
    } catch (err) {
      msg.textContent = '无法连接管理面：' + err.message;
    }
    btn.disabled = false;
  });
})();
</script>
</body>
</html>
`
