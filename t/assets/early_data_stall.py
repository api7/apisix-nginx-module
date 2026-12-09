#!/usr/bin/env python3
# usage: early_data_stall.py PORT WORKER_PID
#
# Sends a request in TLS 1.3 early data through a proxy that delivers the
# EndOfEarlyData message but withholds the client Finished for a while, so
# the server's SSL_write() returns SSL_ERROR_WANT_READ. Reports whether the
# worker stayed idle meanwhile, then the response status line.

import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

HOLD = 1.0
port, pid = int(sys.argv[1]), int(sys.argv[2])
openssl = os.environ.get("OPENSSL_BIN", "openssl")
work = tempfile.mkdtemp()
sess = os.path.join(work, "sess")
req = os.path.join(work, "req")

with open(req, "w") as f:
    f.write("GET /big HTTP/1.1\r\nHost: test.com\r\nConnection: close\r\n\r\n")


def cpu_seconds():
    with open("/proc/%d/stat" % pid) as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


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
    client, _ = listener.accept()
    server = socket.create_connection(("127.0.0.1", port))
    server_spoke = threading.Event()

    def server_to_client():
        while True:
            data = server.recv(65536)
            if not data:
                break
            server_spoke.set()
            client.sendall(data)
        client.shutdown(socket.SHUT_WR)

    threading.Thread(target=server_to_client, daemon=True).start()

    buf, early, flight2 = b"", [], []
    hello_sent = False
    while len(flight2) < 2:
        data = client.recv(65536)
        if not data:
            return
        records, buf = split_records(buf + data)
        for r in records:
            if not hello_sent:
                server.sendall(r)
                hello_sent = True
            elif not server_spoke.is_set():
                early.append(r)
            else:
                flight2.append(r)

    # the request and EndOfEarlyData arrive together, the Finished does not
    server.sendall(b"".join(early + flight2[:-1]))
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

client = subprocess.run([openssl, "s_client",
                         "-connect", "127.0.0.1:%d" % listener.getsockname()[1],
                         "-tls1_3", "-sess_in", sess, "-early_data", req,
                         "-ign_eof"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, timeout=HOLD + 5)
t.join(1)

out = client.stdout.decode("latin1")
print("early data accepted" if "Early data was accepted" in out
      else "early data not accepted")
print("busy" if result.get("cpu", HOLD) > HOLD / 2 else "idle")
status = [line for line in out.splitlines() if line.startswith("HTTP/")]
print(status[0].strip() if status else "no response")
