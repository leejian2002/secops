import os, sys, paramiko

HOST = os.environ.get("TH", "192.168.2.139")
USER = os.environ.get("TU", "xunmu")
PW = os.environ.get("TP", "1")
script = sys.argv[1] if len(sys.argv) > 1 else ""

c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect(HOST, username=USER, password=PW, timeout=20, banner_timeout=20, auth_timeout=20)

if script:
    name = os.path.basename(script)
    sf = c.open_sftp()
    sf.put(script, "/tmp/" + name)
    sf.close()
    print("UPLOADED", name)
    cmd = "bash /tmp/" + name
else:
    cmd = "echo ok"

i, o, e = c.exec_command(cmd, timeout=3600)
out = o.read().decode("utf-8", "replace")
err = e.read().decode("utf-8", "replace")
code = o.channel.recv_exit_status()
print("EXIT=%d" % code)
print(out)
if err.strip():
    print("STDERR:")
    print(err)
c.close()
