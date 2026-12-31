#!/usr/bin/env python3
"""PTY bridge for a real mosh-client, spawned by the terminal gateway.

Usage: mosh-bridge.py <ip> <udp-port> <cols> <rows>
The Mosh session key arrives via the MOSH_KEY environment variable (the
standard mosh-client interface), never via argv. Terminal bytes flow
stdin<->PTY master<->mosh-client; resize requests arrive as JSON lines on
fd 3 ({"cols":N,"rows":N}) and are applied with TIOCSWINSZ + SIGWINCH.
The gateway<->target leg is genuine Mosh SSP over UDP; only the
app<->gateway leg is WebSocket.
"""
import fcntl
import json
import os
import pty
import select
import signal
import struct
import sys
import termios

MOSH_CLIENT = os.environ.get("MOSH_CLIENT_BIN", "mosh-client")


def set_winsize(fd, cols, rows):
    cols = max(10, min(500, int(cols)))
    rows = max(5, min(300, int(rows)))
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def main():
    if len(sys.argv) != 5:
        return 2
    ip, port = sys.argv[1], sys.argv[2]
    cols, rows = int(sys.argv[3]), int(sys.argv[4])
    if not os.environ.get("MOSH_KEY"):
        return 2

    master, slave = pty.openpty()
    set_winsize(slave, cols, rows)
    pid = os.fork()
    if pid == 0:
        # Child: new session, PTY slave as controlling terminal + stdio.
        try:
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            os.dup2(slave, 0)
            os.dup2(slave, 1)
            os.dup2(slave, 2)
            for fd in (master, slave):
                if fd > 2:
                    os.close(fd)
            try:
                os.close(3)
            except OSError:
                pass
            env = dict(os.environ)
            env.setdefault("TERM", "xterm-256color")
            env.setdefault("LANG", "C.UTF-8")
            os.execvpe(MOSH_CLIENT, [MOSH_CLIENT, ip, port], env)
        except Exception:
            os._exit(127)
    os.close(slave)

    resize_buf = b""
    stdin_open = True
    exit_code = 0
    while True:
        fds = [master]
        if stdin_open:
            fds.append(0)
        try:
            os.fstat(3)
            fds.append(3)
        except OSError:
            pass
        try:
            ready, _, _ = select.select(fds, [], [], 1.0)
        except (OSError, select.error):
            ready = []
        # Reap check each loop so a dead client ends the bridge promptly.
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            exit_code = os.waitstatus_to_exitcode(status)
            # Drain any final PTY output before exiting.
            while True:
                r, _, _ = select.select([master], [], [], 0.2)
                if not r:
                    break
                try:
                    data = os.read(master, 65536)
                except OSError:
                    break
                if not data:
                    break
                os.write(1, data)
            break
        for fd in ready:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if fd == master:
                if not data:
                    # PTY closed: client is gone.
                    try:
                        os.kill(pid, signal.SIGHUP)
                    except OSError:
                        pass
                    _, status = os.waitpid(pid, 0)
                    return os.waitstatus_to_exitcode(status)
                os.write(1, data)
            elif fd == 0:
                if not data:
                    stdin_open = False
                    try:
                        os.kill(pid, signal.SIGHUP)
                    except OSError:
                        pass
                else:
                    os.write(master, data)
            elif fd == 3:
                if not data:
                    continue
                resize_buf += data
                while b"\n" in resize_buf:
                    line, resize_buf = resize_buf.split(b"\n", 1)
                    try:
                        req = json.loads(line.decode("utf-8"))
                        set_winsize(master, req["cols"], req["rows"])
                        os.kill(pid, signal.SIGWINCH)
                    except Exception:
                        pass
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
