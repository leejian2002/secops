import paramiko, sys, os

HOST = "192.168.2.139"
USER = os.environ.get("PU", "xunmu")
PW = os.environ.get("PP", "1")

cmd = sys.argv[1] if len(sys.argv) > 1 else "echo ok"

c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect(HOST, username=USER, password=PW, timeout=20, banner_timeout=20, auth_timeout=20)
stdin, stdout, stderr = c.exec_command("bash -lc " + repr(cmd), timeout=600)
out = stdout.read().decode("utf-8", "replace")
err = stderr.read().decode("utf-8", "replace")
code = stdout.channel.recv_exit_status()
print("EXIT=%d" % code)
print(out)
if err.strip():
    print("STDERR:")
    print(err)
c.close()
