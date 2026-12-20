#!/usr/bin/env python3
"""A DNS server for packaging/test-acme-dns.sh: the zone's authoritative server and the
recursive resolver Pebble asks, in one small UDP server.

It serves the delegation of example.test (to itself) and of auth.example.test (to the acme-dns
container), and the one CNAME the user adds by hand when acme-dns registers a name:
_acme-challenge.<name> -> <fulldomain>, read from acme-dns.json in the state directory the
moment vault-gate writes it, once the file STATE/cname-ok exists (the test creates it after
checking vault-gate waits for the record). Queries with RD set (Pebble's resolver) get the
alias followed through acme-dns; queries without it (vault-gate checking the nameservers) get
only the alias, as an authoritative server answers.

usage: acme-dns-stub-dns.py STUB_IP ACMEDNS_IP PEBBLE_IP STATE_DIR
"""
import json
import os
import socket
import struct
import sys

STUB, ACMEDNS, PEBBLE, STATE = sys.argv[1:5]
ZONE, AUTH = "example.test", "auth.example.test"
A, NS, CNAME, TXT = 1, 2, 5, 16


def read_name(b, i):
    labels, jumped, end = [], False, i
    while True:
        n = b[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 == 0xC0:
            p = ((n & 0x3F) << 8) | b[i + 1]
            if not jumped:
                end = i + 2
            jumped = True
            i = p
            continue
        labels.append(b[i + 1 : i + 1 + n].decode().lower())
        i += 1 + n
    return ".".join(labels), (end if jumped else i)


def enc(name):
    out = b""
    for l in name.strip(".").split("."):
        if l:
            out += bytes([len(l)]) + l.encode()
    return out + b"\0"


def rr(name, t, rdata, ttl=1):
    return enc(name) + struct.pack(">HHIH", t, 1, ttl, len(rdata)) + rdata


def cname_target():
    if not os.path.exists(os.path.join(STATE, "cname-ok")):
        return None
    try:
        regs = json.load(open(os.path.join(STATE, "acme-dns.json")))
        return regs["gate.example.test"]["fulldomain"].lower()
    except Exception:
        return None


def upstream_txt(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    q = struct.pack(">HHHHHH", 0x4242, 0, 1, 0, 0, 0) + enc(name) + struct.pack(">HH", TXT, 1)
    s.sendto(q, (ACMEDNS, 53))
    r, _ = s.recvfrom(4096)
    an = struct.unpack(">H", r[6:8])[0]
    i = 12
    _, i = read_name(r, i)
    i += 4
    out = []
    for _ in range(an):
        _, i = read_name(r, i)
        t, _c, _ttl, ln = struct.unpack(">HHIH", r[i : i + 10])
        i += 10
        if t == TXT:
            out.append(r[i : i + ln])
        i += ln
    return out


def answer(data):
    qid, flags, qd = struct.unpack(">HHH", data[:6])
    name, i = read_name(data, 12)
    qtype = struct.unpack(">H", data[i : i + 2])[0]
    question = data[12 : i + 4]
    rd = bool(flags & 0x0100)
    ans = []
    chain = cname_target()
    if name == "_acme-challenge.gate." + ZONE and chain:
        ans.append(rr(name, CNAME, enc(chain)))
        if rd and qtype == TXT:
            for t in upstream_txt(chain):
                ans.append(rr(chain, TXT, t))
    elif qtype == NS and name == ZONE:
        ans.append(rr(name, NS, enc("ns1." + ZONE)))
    elif qtype == NS and name == AUTH:
        ans.append(rr(name, NS, enc("ns." + AUTH)))
    elif qtype == A and name == "ns1." + ZONE:
        ans.append(rr(name, A, socket.inet_aton(STUB)))
    elif qtype == A and name == "ns." + AUTH:
        ans.append(rr(name, A, socket.inet_aton(ACMEDNS)))
    elif qtype == A and name == "pebble":
        ans.append(rr(name, A, socket.inet_aton(PEBBLE)))
    rflags = 0x8400 | (0x0100 if rd else 0) | (0x0080 if rd else 0)
    return struct.pack(">HHHHHH", qid, rflags, 1, len(ans), 0, 0) + question + b"".join(ans)


def serve_tcp():
    # Pebble's resolver asks over TCP.
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", 53))
    ls.listen(16)
    while True:
        c, _ = ls.accept()
        try:
            while True:
                h = c.recv(2)
                if len(h) < 2:
                    break
                n = struct.unpack(">H", h)[0]
                q = b""
                while len(q) < n:
                    q += c.recv(n - len(q))
                r = answer(q)
                c.sendall(struct.pack(">H", len(r)) + r)
        except Exception as e:
            print("tcp error", e, flush=True)
        finally:
            c.close()


import threading

threading.Thread(target=serve_tcp, daemon=True).start()
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 53))
print("stub dns ready", flush=True)
while True:
    d, a = sock.recvfrom(4096)
    try:
        sock.sendto(answer(d), a)
    except Exception as e:  # keep serving
        print("error", e, flush=True)
