"""Real Netmiko and Paramiko against a local Paramiko server on 127.0.0.1: a reconnect and an SCP connection of a
connect()ed connection still log in with the token, and one the device refuses leaves the token in no frame of
its traceback (an error tracker that records locals would show it). Run by test_netmiko_real.py, which skips
without Netmiko and Paramiko. Prints a line per failure and exits 1 if there was one. The tokens are made now and
never printed."""

import gc
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import traceback

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import netmiko  # noqa: E402
import netmiko.base_connection  # noqa: E402
import paramiko  # noqa: E402

from port49 import Token  # noqa: E402
from port49 import netmiko as p49netmiko  # noqa: E402


class Held:
    """The test's own copy of the tokens: left out of the search by its type."""


S = Held()
S.login, S.enable = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
WORK = tempfile.mkdtemp(prefix="port49-rc-")
STATE = {"accept": True}
SENT = []  # what each login on the device sent, in words
failures = []


class Server(paramiko.ServerInterface):
    def get_allowed_auths(self, u):
        return "password"

    def check_auth_password(self, u, p):
        SENT.append("the token" if p == S.login else "an empty password" if p == "" else "something else")
        ok = STATE["accept"] and secrets.compare_digest(p, S.login)
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, cid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, ch):
        return True


def shell(ch):
    prompt = b"leaf1#"
    try:
        ch.send(prompt)
        buf = b""
        while True:
            d = ch.recv(1024)
            if not d:
                return
            buf += d
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.rstrip(b"\r")
                extra = b"\r\nWidth set to 511 columns." if line.startswith(b"terminal width") else (
                    b"\r\nPagination disabled." if line.startswith(b"terminal length") else b"")
                ch.send(line + extra + b"\r\n" + prompt)
    except Exception:
        pass


subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(WORK, "hostkey")], check=True)
HOSTKEY = paramiko.Ed25519Key.from_private_key_file(os.path.join(WORK, "hostkey"))


def serve(sock):
    while True:
        try:
            c, _ = sock.accept()
        except OSError:
            return

        def run(c=c):
            t = paramiko.Transport(c)
            t.add_server_key(HOSTKEY)
            try:
                t.start_server(server=Server())
                ch = t.accept(10)
                if ch:
                    shell(ch)
            except Exception:
                pass

        threading.Thread(target=run, daemon=True).start()


ls = socket.socket()
ls.bind(("127.0.0.1", 0))
ls.listen(20)
PORT = ls.getsockname()[1]
threading.Thread(target=serve, args=(ls,), daemon=True).start()
KH, CFG = os.path.join(WORK, "kh"), os.path.join(WORK, "cfg")
with open(KH, "w", encoding="ascii") as f:
    f.write(f"leaf1 {HOSTKEY.get_name()} {HOSTKEY.get_base64()}\n")
with open(CFG, "w", encoding="ascii") as f:
    f.write(f"UserKnownHostsFile {KH}\nGlobalKnownHostsFile /dev/null\nIdentityFile none\nIdentityAgent none\n")


class Agent:
    def token(self, device, enable=False, ttl=None):
        return Token("leaf1", "127.0.0.1", "arista_eos", "alice", S.login, S.enable)


def in_frames(e):
    """The frames, in e's traceback and its causes', whose locals show the login token."""
    where, seen, x = set(), set(), e
    while x is not None and id(x) not in seen:
        seen.add(id(x))
        for frame, _ in traceback.walk_tb(x.__traceback__):
            for name, value in list(frame.f_locals.items()):
                if isinstance(value, Held) or value is S:
                    continue
                try:
                    if S.login in repr(value):
                        where.add(f"{frame.f_code.co_name}: {name}")
                except Exception:
                    continue
        x = x.__cause__ or x.__context__
    return sorted(where)


def attempt(label, fn, works):
    n = len(SENT)
    try:
        fn()
        if not works:
            failures.append(f"{label}: worked, but the device refuses")
        elif SENT[n:] != ["the token"] and "the token" not in SENT[n:]:
            failures.append(f"{label}: did not log in with the token ({SENT[n:]})")
    except Exception as e:
        if works:
            failures.append(f"{label}: failed ({type(e).__name__})")
        elif "an empty password" in SENT[n:]:
            failures.append(f"{label}: the device was sent an empty password")
        where = in_frames(e)
        if where:
            failures.append(f"{label}: the token is in the locals of {', '.join(where)}")
        text = "".join(traceback.TracebackException.from_exception(e, capture_locals=True).format())
        if S.login in text or S.login in f"{e} {e!r}":
            failures.append(f"{label}: the token is in the printed traceback or the message")
        del e


def main():
    conn = p49netmiko.connect("leaf1", agent=Agent(), ssh_config=CFG, port=PORT, fast_cli=True, conn_timeout=5)
    if not hasattr(netmiko.base_connection.BaseConnection, "_connect_params_dict"):
        failures.append("this Netmiko has no _connect_params_dict: connect() can no longer keep the token out of "
                        "a reconnect's parameters")
    attempt("a reconnect", conn.establish_connection, True)
    attempt("SCP", lambda: netmiko.SCPConn(conn).close(), True)
    STATE["accept"] = False
    attempt("a refused reconnect", conn.establish_connection, False)
    attempt("a refused SCP", lambda: netmiko.SCPConn(conn).close(), False)
    STATE["accept"] = True
    attempt("a reconnect after a refusal", conn.establish_connection, True)
    conn.disconnect()
    attempt("a reconnect after disconnect()", conn.establish_connection, True)
    conn.disconnect()
    gc.collect()


try:
    main()
finally:
    shutil.rmtree(WORK, ignore_errors=True)
for f in failures:
    print(f)
sys.exit(1 if failures else 0)
