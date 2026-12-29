#!/usr/bin/env python3
# usage: early_data_stall.py PORT WORKER_PID
#
# Sends a request in TLS 1.3 early data through a proxy that delivers the
# EndOfEarlyData message but withholds the client Finished for a while, so
# the server's SSL_write() returns SSL_ERROR_WANT_READ. Reports whether the
# worker stayed idle meanwhile, then the response status line.

import atexit
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HOLD = 1.0
APPLICATION_DATA = 23
port, pid = int(sys.argv[1]), int(sys.argv[2])
openssl = os.environ.get("OPENSSL_BIN", "openssl")
work = tempfile.mkdtemp()
atexit.register(shutil.rmtree, work, True)
sess = os.path.join(work, "sess")
req = os.path.join(work, "req")

with open(req, "w") as f:
    f.write("GET /big HTTP/1.1\r\nHost: test.com\r\nConnection: close\r\n\r\n")


def cpu_seconds():
    with open("/proc/%d/stat" % pid) as f:
        # the fields after "(comm)", starting at field 3 (state)
        fields = f.read().rsplit(")", 1)[1].split()
    utime, stime = int(fields[14 - 3]), int(fields[15 - 3])
    return (utime + stime) / os.sysconf("SC_CLK_TCK")


def split_records(buf):
    records = []
    while len(buf) >= 5:
        n = 5 + int.from_bytes(buf[3:5], "big")
        if len(buf) < n:
            break
        records.append(buf[:n])
        buf = buf[n:]
    return records, buf


result = {}


def proxy(listener):
    try:
        relay(listener)
    except Exception as e:
        result["error"] = repr(e)


def relay(listener):
    client, _ = listener.accept()
    server = socket.create_connection(("127.0.0.1", port))

    def server_to_client():
        while True:
            data = server.recv(65536)
            if not data:
                break
            client.sendall(data)
        client.shutdown(socket.SHUT_WR)

    threading.Thread(target=server_to_client, daemon=True).start()

    buf = b""

    def read_records():
        nonlocal buf
        data = client.recv(65536)
        if not data:
            raise RuntimeError("client closed before its Finished")
        records, buf = split_records(buf + data)
        return records

    # hold the ClientHello until the early data is here, so everything after
    # it is a reply to the server
    flight1 = []
    while not any(r[0] == APPLICATION_DATA for r in flight1):
        flight1 += read_records()
    server.sendall(flight1[0])

    flight2 = []
    while len(flight2) < 2:
        flight2 += read_records()

    # the request and EndOfEarlyData arrive together, the Finished does not
    server.sendall(b"".join(flight1[1:] + flight2[:-1]))
    time.sleep(0.2)
    before = cpu_seconds()
    time.sleep(HOLD)
    result["cpu"] = cpu_seconds() - before
    server.sendall(flight2[-1])

    while True:
        data = client.recv(65536)
        if not data:
            break
        server.sendall(data)


subprocess.run([openssl, "s_client", "-connect", "127.0.0.1:%d" % port,
                "-tls1_3", "-sess_out", sess, "-quiet"],
               input=b"GET /big HTTP/1.0\r\nHost: test.com\r\n\r\n",
               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
               timeout=5, check=True)

listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
t = threading.Thread(target=proxy, args=(listener,), daemon=True)
t.start()

s_client = subprocess.run([openssl, "s_client",
                         "-connect", "127.0.0.1:%d" % listener.getsockname()[1],
                         "-tls1_3", "-sess_in", sess, "-early_data", req,
                         "-ign_eof"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, timeout=HOLD + 5)
t.join(1)
if t.is_alive() or "error" in result:
    sys.exit("proxy failed: %s" % result.get("error", "still running"))

out = s_client.stdout.decode("latin1")
print("early data accepted" if "Early data was accepted" in out
      else "early data not accepted")
print("busy" if result["cpu"] > HOLD / 2 else "idle")
status = [line for line in out.splitlines() if line.startswith("HTTP/")]
print(status[0].strip() if status else "no response")
