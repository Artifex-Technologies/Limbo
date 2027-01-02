#!/usr/bin/env python3
"""The Go and the Rust CLI commands, compared: the socket-client commands (limbo quarantine | settings | instance | license
| exchange) on the same scripted socket, and the manifest commands (version, validate, plan, address, an unknown
command; local_cases) on the same files, limbo report on the same log and records, and limbo analyze (an inbox
here, the scripted socket; analyze_cases), limbo image (records here, the trusted ones under `unshare -r`;
image_cases), limbo doctor and setup (fake programs only, in a user and mount namespace with Limbo's folders replaced;
setup_cases), limbo up, down, launch, export and screenshot (fake virsh, qemu-img, nft, ufw, ssh, waypipe and
xfreerdp3 in such a namespace, /run/limbo/user.sock there being the scripted socket; act_cases), limbo passthrough
(made-up os-release, host policy and sysfs device folders bound over, the answer typed into a pty; passthrough_cases)
and limbo wine (a made-up host: Limbo's fake bwrap, wine and wineserver over /usr/bin, a /dev, /sys, /opt, /etc and
/tmp of the case's own with made-up graphics nodes, display and sound sockets and accounts; the dry run, then runs whose
fake bwrap logs what it is given and acts the sandbox's part, never starting anything; wine_cases), limbo net watch
(real NFLOG packets from nft log rules on loopback in a user and network namespace of its own; net_cases) and limbo
capture (made-up USB devices, a /dev of the namespace's own, and usbmon_fake answering usbmon's one ioctl from a
script; capture_cases).

A fake server listens on a unix socket in a scratch folder, records every request it gets (method, target, Host,
Content-Length, Referer, Transfer-Encoding, the other header names, the body) and answers each with the next raw
response of the case's script (or hangs up). Each case runs the Go binary and then limbo-rs with the same arguments,
environment, stdin, working folder (made afresh with the same files) and script, and compares stdout, stderr, the exit
status, the requests and the files the command left. The answers include what no Limbo daemon sends (redirect chains,
malformed status lines, chunked bodies cut short, JSON of the wrong shape) so the client's error paths are compared
too; not bytes after a complete answer (Go then logs "Unsolicited response received on idle HTTP channel" with a time
stamp, when its read loop happens to see them before the process exits). User-Agent and Accept-Encoding are not compared: the Go transport adds them, limbo-rs does not, no daemon reads
them.

    python3 -I rust/parity/cli-differential.py --go GO_LIMBO --rs LIMBO_RS [--out DIR] [--only SUBSTRING] [--show]

Runs as an ordinary user (no root; the image cases that need root's files run under `unshare -r`). Exit status 0 when the two agree on every case.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # (python3 -I leaves the script's folder out)
from reworded import in_our_words  # noqa: E402

SHA_A = hashlib.sha256(b"hello from the guest\n").hexdigest()


# a Windows guest's processors are the cores of one socket (LIM-69, docs/RUST_PORT.md, "Changed since the Go build left")
ONE_SOCKET = (r'(<cpu mode="host-passthrough">)\n    <topology sockets="1" cores="\d+" threads="1"></topology>\n  </cpu>', r"\1</cpu>")


def resp(body=b"", status="200 OK", headers=(), cl=True, proto="HTTP/1.1"):
    if isinstance(body, str):
        body = body.encode()
    h = [f"{proto} {status}"]
    if cl:
        h.append(f"Content-Length: {len(body)}")
    h.extend(headers)
    # Server.serve closes the connection after each answer, so the answer says so. Without it Go's transport could put
    # the connection back as idle and send its next request on it before it saw the close; that request then met a reset
    # (CI, 2026-11-11: `q verdict conflict`, Go only, "connection reset by peer"). limbo-rs dials anew for each request.
    if not any(x.lower().startswith("connection:") for x in headers):
        h.append("Connection: close")
    return ("\r\n".join(h) + "\r\n\r\n").encode() + body


def ok(obj, status="200 OK", headers=()):
    body = obj if isinstance(obj, (str, bytes)) else json.dumps(obj)
    return resp(body, status, ("Content-Type: application/json",) + tuple(headers))


def err(status, error, code=None, extra=None):
    o = {"error": error}
    if code:
        o.update({"code": code, "message": error, "remedy": "try again"})
    if extra:
        o.update(extra)
    return ok(o, status)


def redirect(status, loc):
    return resp(b"", status, (f"Location: {loc}", "Connection: close"))


HANGUP = "hangup"

REC = {
    "id": "q-0123456789ab", "guest": "lab", "reason": "port scan from guest", "source": "heimdall:limbo-guest",
    "level": "isolate", "status": "open", "opened": "2026-11-10T09:00:00.123Z",
    "evidence": {"zeta": "last", "alpha": "first", "mid": "tab\there"},
    "advisory": [{"source": "sarina", "time": "2026-11-10T09:05:00+02:00", "text": "looks like nmap"}],
    "verdict": {"value": "dangerous", "by": "alice", "note": "confirmed", "time": "2026-11-10T10:00:00Z"},
}
REC2 = {"id": "q-2", "guest": "w\u00e9b", "reason": "manual", "source": "human:bob", "level": "restrict", "status": "closed",
        "opened": "0001-01-01T00:00:00Z"}
ROW = {"name": "lab", "kind": "persistent", "os": "linux", "state": "running", "cpus": 2, "memory_mb": 2048,
       "network": "none", "disk": {"own_bytes": 1288490188, "base_bytes": 3 << 30}, "held_by_heimdall": False,
       "owner": "alice", "pending": True}
ROW2 = {"name": "win11-office", "kind": "disposable", "os": "windows", "state": "stopped", "cpus": 8, "memory_mb": 16384,
        "network": "internet-only", "disk": {"own_bytes": 0, "base_bytes": 12 << 30}, "held_by_heimdall": True, "owner": ""}
STATUS = {"version": "0.1.0-dev", "kvm": True, "ask_password": False, "space": {"total_bytes": 5 << 30}, "extra": [1, 2]}
LICS = {"licenses": [{"id": "l-1", "name": "Windows 11 Pro, old PC", "masked": "XXXXX-...-ABCDE", "assigned": ["win11", "lab"]},
                     {"id": "l-2", "name": "spare", "masked": "XXXXX", "assigned": None}]}
MANIFEST = json.dumps({
    "name": "lab", "os": "linux",
    "image": {"path": "/var/lib/limbo/base.qcow2", "sha256": "0" * 64},
    "access": {"user": "analyst"}, "app": {"name": "Wireshark", "exec": "wireshark"},
})


def C(name, args, answers=(), env=None, stdin=b"", files=None, sock=True):
    """One case: `args` after the command, with {S} for the socket and --socket {S} put first when sock is true."""
    return {"name": name, "args": (["--socket", "{S}"] if sock else []) + list(args), "answers": list(answers),
            "env": env or {}, "stdin": stdin, "files": files or {}}


def cases():
    cs = []
    q = lambda name, args, *a, **k: cs.append(dict(C(name, args, *a, **k), cmd="quarantine"))
    s = lambda name, args, *a, **k: cs.append(dict(C(name, args, *a, **k), cmd="settings"))
    i = lambda name, args, *a, **k: cs.append(dict(C(name, args, *a, **k), cmd="instance"))
    lic = lambda name, args, *a, **k: cs.append(dict(C(name, args, *a, **k), cmd="license"))
    x = lambda name, args, *a, **k: cs.append(dict(C(name, args, *a, **k), cmd="exchange"))

    # ---- quarantine ----
    q("q no args", [], sock=False)
    q("q socket only", [])
    q("q list empty", ["list"], [ok([])])
    q("q list two", ["list"], [ok([REC, REC2])])
    q("q list null", ["list"], [ok("null")])
    q("q list error json", ["list"], [err("500 Internal Server Error", "boom")])
    q("q list error text", ["list"], [resp("not json", "500 Internal Server Error")])
    q("q list own reason", ["list"], [resp("", "404 Gone Fishing")])
    q("q list status only", ["list"], [resp("", "418")])
    q("q list bad json", ["list"], [ok("[{")])
    q("q list type error", ["list"], [ok([{"id": 5}])])
    q("q list nested type error", ["list"], [ok([{"id": "a", "evidence": {"k": 1}}])])
    q("q list bad time", ["list"], [ok([{"id": "a", "opened": "yesterday"}])])
    for n, t in enumerate(['yesterday', '2026-13-01T00:00:00Z', '2026-02-30T00:00:00Z', '2026-11-10T9:00:00Z', '2026-11-10T09:00:00,5Z', '2026-11-10T09:00:00+24:00', '2026-11-10T09:00:00+01:60', '2026-11-10T09:00:00+25:00', '2026-11-10T09:00:00', '2026-11-10T09:00:00Zx', '2026-11-10T24:00:00Z', '2026-11-10 09:00:00Z', '2026-11-10T09:00:60Z', '2026-11-10T09:00:00.Z', '20a6-11-10T09:00:00Z', '2026-11-10T09:00:00+0100', '2026-11-10T09:00:00é', '2026-1-10T09:00:00Z', '']):
        q(f"q list time {n}", ["list"], [ok([{"id": "a", "opened": t}])])
    q("q list ERROR key", ["list"], [ok({"ERROR": "upper"}, "400 Bad Request")])
    q("q list error not string", ["list"], [ok({"error": 5}, "400 Bad Request")])
    q("q list empty error", ["list"], [ok({"error": ""}, "403 Forbidden")])
    q("q list trailing data", ["list"], [ok("[] []")])
    q("q show no id", ["show"])
    q("q show", ["show", "q-1"], [ok(REC)])
    q("q show minimal", ["show", "q-2"], [ok(REC2)])
    q("q show space", ["show", "a b"], [ok(REC2)])
    q("q show escape", ["show", "%zz"])
    q("q show percent ok", ["show", "%41%2F"], [ok(REC2)])
    q("q show query", ["show", "a?b=c"], [ok(REC2)])
    q("q show fragment", ["show", "a#frag"], [ok(REC2)])
    q("q show control", ["show", "a\tb"])
    q("q show unicode", ["show", "w\u00e9b\u2028"], [ok(REC2)])
    q("q show dotdot redirect", ["show", "../x"], [redirect("301 Moved Permanently", "/v1/x"), ok(REC2)])
    q("q show null", ["show", "q-1"], [ok("null")])
    q("q show array", ["show", "q-1"], [ok("[]")])
    q("q restrict", ["restrict", "lab"], [ok({"applied": True})], env={"SUDO_USER": "alice"})
    q("q restrict flags", ["restrict", "lab", "--reason", "it <scans> & more", "-level=isolate"],
      [ok({"applied": False, "error": "no such guest"})])
    q("q restrict float", ["restrict", "lab"], [ok({"applied": 1.5, "error": 3})])
    q("q restrict empty obj", ["restrict", "lab"], [ok({})])
    q("q restrict null", ["restrict", "lab"], [ok("null")])
    q("q restrict array", ["restrict", "lab"], [ok("[1]")])
    q("q restrict dup", ["restrict", "lab"], [ok('{"applied":true,"applied":[1,"a",null,{"z":1,"a":2}]}')])
    q("q restrict no guest", ["restrict"])
    q("q restrict too many", ["restrict", "a", "b"])
    q("q restrict no user", ["restrict", "lab"], [ok({"applied": True})], env={"USER": ""})
    q("q verdict bad", ["verdict", "q-1", "maybe"])
    q("q verdict short", ["verdict", "q-1"])
    q("q verdict safe", ["verdict", "q-1", "safe", "--note", "fine, checked"], [ok(REC), ok({"ok": True})],
      env={"SUDO_USER": "alice"})
    q("q verdict dangerous", ["--note=x", "verdict", "q-1", "dangerous"], [ok(REC2), ok("null")])
    q("q verdict conflict", ["verdict", "q-1", "safe"], [ok(REC), err("409 Conflict", "already decided")])
    q("q verdict bad answer", ["verdict", "q-1", "safe"], [ok(REC), ok("")])
    q("q verdict get fails", ["verdict", "q-1", "safe"], [err("404 Not Found", "no such record")])
    q("q close", ["close", "q-1"], [ok("")])
    q("q close fail", ["close", "q-1"], [err("404 Not Found", "no such record")])
    q("q close no id", ["close"])
    q("q unknown", ["frobnicate"])
    q("q help", ["-h"], sock=False)
    q("q bad flag", ["--bogus", "list"])
    q("q flag missing value", ["list", "--note"])
    # the connection
    if not os.path.exists("/run/limbo"):  # never on a host where a real daemon listens
        q("q default socket", ["list"], sock=False)
    cs.append(dict(C("q socket missing", ["--socket", "{D}/nope.sock", "list"], sock=False), cmd="quarantine"))
    cs.append(dict(C("q socket is dir", ["--socket", "{D}", "list"], sock=False), cmd="quarantine"))
    cs.append(dict(C("q socket empty", ["--socket", "", "list"], sock=False), cmd="quarantine"))
    cs.append(dict(C("q socket relative", ["--socket", "nope.sock", "list"], sock=False), cmd="quarantine"))
    cs.append(dict(C("q socket regular file", ["--socket", "f", "list"], sock=False, files={"f": "x"}), cmd="quarantine"))
    cs.append(dict(C("q socket too long", ["--socket", "/" + "a" * 120, "list"], sock=False), cmd="quarantine"))
    cs.append(dict(C("q socket abstract", ["--socket", "@limbo-cli-differential-nothing", "list"], sock=False), cmd="quarantine"))
    q("q hangup", ["list"], [HANGUP])
    q("q partial status", ["list"], [b"HTTP/1.1 200 OK\r\n"])
    q("q garbage", ["list"], [b"garbage\r\n\r\n"])
    q("q bad code", ["list"], [b"HTTP/1.1 2000 OK\r\n\r\n"])
    q("q bad version", ["list"], [b"HTTP/9 200 OK\r\n\r\n"])
    q("q bad header", ["list"], [b"HTTP/1.1 200 OK\r\nNo colon\r\n\r\n"])
    q("q bad length", ["list"], [b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n[]"])
    q("q short body", ["list"], [b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n[]"])
    q("q close delimited", ["list"], [b"HTTP/1.1 200 OK\r\n\r\n" + json.dumps([REC2]).encode()])
    q("q http10", ["list"], [b"HTTP/1.0 200 OK\r\n\r\n[]"])
    q("q chunked", ["show", "q-2"], [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"id\"\r\n7;x=y\r\n:\"q-2\"}\r\n0\r\n\r\n"])
    q("q chunked cut", ["show", "q-2"], [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"id\"\r\n"])
    q("q chunked bad", ["show", "q-2"], [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"])
    q("q gzip te", ["list"], [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n[]"])
    q("q continue", ["list"], [b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]"])
    q("q 204", ["close", "q-1"], [resp("", "204 No Content")])
    q("q restrict huge number", ["restrict", "lab"], [ok('{"applied":true,"x":[1,{"y":1e400}]}')])
    q("q 304", ["list"], [resp("", "304 Not Modified", cl=False)])
    # redirects
    q("q 302 post", ["restrict", "lab"], [redirect("302 Found", "/v1/q2"), ok({"applied": True})])
    q("q 303 post", ["restrict", "lab"], [redirect("303 See Other", "elsewhere"), ok({"applied": True})])
    q("q 307 post", ["restrict", "lab"], [redirect("307 Temporary Redirect", "/v1/q3?x=1"), ok({"applied": True})])
    q("q 308 post", ["restrict", "lab"], [redirect("308 Permanent Redirect", "http://other/v1/q4"), ok({"applied": True})])
    q("q 301 then 307", ["restrict", "lab"], [redirect("301 Moved Permanently", "/a"), redirect("307 Temporary Redirect", "/b"),
                                              ok({"applied": True})])
    q("q 307 then 301 then 308", ["restrict", "lab"], [redirect("307 Temporary Redirect", "/a"),
                                                       redirect("301 Moved Permanently", "/b"),
                                                       redirect("308 Permanent Redirect", "/c"), ok({"applied": True})])
    q("q redirect 9", ["list"], [redirect("302 Found", f"/r{n}") for n in range(9)] + [ok([])])
    q("q redirect 10", ["list"], [redirect("302 Found", f"/r{n}") for n in range(10)] + [ok([])])
    q("q redirect no location", ["list"], [resp("", "301 Moved Permanently")])
    q("q redirect bad location", ["list"], [redirect("302 Found", "/a%zz")])
    q("q redirect ftp", ["list"], [redirect("302 Found", "ftp://x/y")])
    q("q redirect no host", ["list"], [redirect("302 Found", "http:///nohost")])
    q("q redirect fragment", ["show", "a#f"], [redirect("302 Found", "/b"), ok(REC2)])
    q("q redirect userinfo", ["list"], [redirect("302 Found", "http://u:p@limbo/v1/q"), redirect("302 Found", "/z"), ok([])])
    q("q redirect then hangup", ["list"], [redirect("302 Found", "/x"), HANGUP])
    q("q redirect query only", ["list"], [redirect("307 Temporary Redirect", "?page=2"), ok([])])
    q("q redirect error object", ["close", "q-1"], [redirect("307 Temporary Redirect", "/v1/again"), err("400 Bad Request", "nope")])

    # ---- settings ----
    show = [ok(STATUS), ok({"instances": [ROW, ROW2]}), ok(LICS)]
    s("s no args", [])
    s("s show", ["show"], show)
    s("s show json", ["show", "--json"], show)
    s("s show bare rows", ["show"], [ok(STATUS), ok([ROW]), ok(LICS)])
    s("s show bare rows json", ["-json", "show"], [ok(STATUS), ok([ROW]), ok('{"licenses":null}')])
    s("s show status error", ["show"], [err("503 Service Unavailable", "busy", "busy")])
    s("s show status error json", ["show", "--json"], [err("503 Service Unavailable", "busy", "busy")])
    s("s show status error empty json", ["show", "--json"], [resp("", "503 Service Unavailable")])
    s("s show licenses error", ["show"], [ok(STATUS), ok({"instances": []}), err("500 Internal Server Error", "lic")])
    s("s show instances text", ["show"], [ok(STATUS), ok("oops"), ok(LICS)])
    s("s show instances text json", ["show", "--json"], [ok(STATUS), ok("oops"), ok(LICS)])
    s("s show no instances key", ["show"], [ok(STATUS), ok({"other": 1}), ok(LICS)])
    s("s show status partial", ["show"], [ok({"version": 5, "kvm": True, "Ask_Password": True, "space": {"total_bytes": 1.5}}),
                                         ok({"instances": [{"name": "x", "cpus": "two", "memory_mb": 3}]}), ok(LICS)])
    s("s show status bad", ["show"], [ok("{bad"), ok({"instances": None}), ok(LICS)])
    s("s show html chars json", ["show", "--json"], [ok({"version": "<a&b>", "x": "\u2028"}), ok({"instances": []}), ok({"licenses": []})])
    s("s show spaces json", ["show", "--json"], [ok(' { "version" : "1" } '), ok('{"instances" : [ ] }'), ok({"licenses": []})])
    s("s show instances wrong type", ["show"], [ok(STATUS), ok({"instances": "x"}), ok(LICS)])
    s("s password user sock", ["password", "on"], sock=False)
    s("s password explicit user sock", ["--socket", "/run/limbo/user.sock", "password", "on"], sock=False)
    s("s password on", ["password", "on"], [ok({"ask_password": True})])
    s("s password off json", ["password", "off", "--json"], [ok({"ask_password": False})])
    s("s password refused", ["password", "on"], [err("403 Forbidden", "root only", "forbidden")])
    s("s password refused json", ["password", "on", "--json"], [err("403 Forbidden", "root only", "forbidden")])
    s("s password maybe", ["password", "maybe"])
    s("s password none", ["password"])
    s("s unknown", ["nope"])
    s("s help", ["--help"])

    # ---- instance ----
    i("i no args", [])
    i("i list", ["list"], [ok([ROW, ROW2])])
    i("i list wrapped", ["list"], [ok({"instances": [ROW2]})])
    i("i list json", ["list", "--json"], [ok({"instances": [ROW2]})])
    i("i list error", ["list"], [err("500 Internal Server Error", "broken", "internal")])
    i("i list error json", ["list", "--json"], [err("500 Internal Server Error", "broken", "internal")])
    i("i list bad", ["list"], [ok("5")])
    i("i list field type", ["list"], [ok([{"name": "a", "disk": {"own_bytes": "x"}}])])
    i("i show", ["show", "lab"], [ok(ROW)])
    i("i show json", ["show", "lab", "--json"], [ok(ROW)])
    i("i show no name", ["show"])
    i("i show bad answer", ["show", "lab"], [ok("not json")])
    i("i start", ["start", "lab"], [ok(ROW)])
    i("i stop", ["stop", "lab"], [ok(ROW2)])
    i("i start refused json", ["start", "lab", "--json"], [err("409 Conflict", "held", "held_by_heimdall")])
    i("i start refused", ["start", "lab"], [err("409 Conflict", "held", "held_by_heimdall")])
    i("i set all", ["set", "lab", "--cpus", "4", "--memory-mb", "4096", "--disk-gb", "64", "--shared-folder", "on",
                    "--clipboard", "text", "--devices", "0000:01:00.0, 5059:4040,,", "--network", "allowlist",
                    "--allow", "1.2.3.4:tcp:443, 10.0.0.0/24:udp:53,,[2001:db8::1]:tcp:22"], [ok(ROW)])
    i("i set none", ["set", "lab"], [ok(ROW)])
    i("i set devices empty", ["set", "lab", "--devices", ""], [ok(ROW)])
    i("i set negative", ["set", "lab", "--cpus", "-1", "--memory-mb=0x10"], [ok(ROW)])
    i("i set network only", ["set", "lab", "--network", "none"], [ok(ROW)])
    i("i set allow alone", ["set", "lab", "--allow", "1.2.3.4:tcp:443"])
    i("i set allow bad", ["set", "lab", "--network", "allowlist", "--allow", "1.2.3.4"])
    i("i set allow port", ["set", "lab", "--network", "allowlist", "--allow", "1.2.3.4:tcp:https"])
    i("i set allow sign", ["set", "lab", "--network", "allowlist", "--allow", "a:b:+5,:x:-1"], [ok(ROW)])
    i("i set html", ["set", "lab", "--clipboard", "<text>&"], [ok(ROW)])
    i("i set bad int", ["set", "lab", "--cpus", "two"])
    i("i free-space yes", ["free-space", "lab", "--yes"], [ok({"freed_bytes": 123456})])
    i("i free-space typed", ["free-space", "lab"], [ok({"freed_bytes": 1})], stdin=b"  yes \nmore\n")
    i("i free-space no", ["free-space", "lab"], stdin=b"no\n")
    i("i free-space eof", ["free-space", "lab"], stdin=b"yes")
    i("i free-space empty", ["free-space", "lab"])
    i("i free-space devnull", ["free-space", "lab"], stdin=None)
    i("i free-space json", ["free-space", "lab", "--yes", "--json"], [ok({"freed_bytes": 2})])
    files = {"m.json": MANIFEST, "bad.json": '{"name":"lab"}', "unknown.json": MANIFEST.replace('"os"', '"clipbaord":"x","os"'),
             "dir.json/": None}
    i("i add", ["add", "m.json"], [ok(ROW)], env={"SUDO_USER": "alice"}, files=files)
    i("i add owner", ["add", "m.json", "--owner", "bob"], [ok(ROW)], env={"SUDO_USER": "alice"}, files=files)
    i("i add pkexec root", ["add", "m.json"], [ok(ROW)], env={"PKEXEC_UID": "0"}, files=files)
    i("i add pkexec bad", ["add", "m.json"], [ok(ROW)], env={"PKEXEC_UID": "abc"}, files=files)
    i("i add pkexec unknown", ["add", "m.json"], [ok(ROW)], env={"PKEXEC_UID": "987654"}, files=files)
    i("i add nobody", ["add", "m.json"], [ok(ROW)], files=files)
    i("i add missing", ["add", "nope.json"], files=files)
    i("i add invalid", ["add", "bad.json"], files=files)
    i("i add unknown field", ["add", "unknown.json"], files=files)
    i("i add dir", ["add", "dir.json"], files=files)
    i("i add refused json", ["add", "m.json", "--json"], [err("403 Forbidden", "root only", "forbidden")], files=files)
    i("i remove", ["remove", "lab", "--delete-disk"], [ok({"removed": "lab"})])
    i("i remove keep", ["remove", "lab"], [ok({"removed": "lab", "freed_bytes": 0})])
    i("i remove 307", ["remove", "lab"], [redirect("307 Temporary Redirect", "/v1/instances/lab2"), ok({"removed": "lab2"})])
    i("i remove 301", ["remove", "lab"], [redirect("301 Moved Permanently", "/v1/instances/lab2"), ok({"removed": "lab2"})])
    i("i unknown", ["frob", "x"])
    i("i start user sock", ["start", "lab"], sock=False) if not os.path.exists("/run/limbo") else None
    i("i explicit user sock", ["--socket", "/run/limbo/user.sock", "list"], sock=False) if not os.path.exists("/run/limbo") else None
    i("i start escape", ["start", "%zz"], sock=False)
    i("i start escape user sock", ["--socket", "/run/limbo/user.sock", "start", "%zz"], sock=False)

    # ---- license ----
    lic("l no args", [])
    lic("l list", ["list"], [ok(LICS)])
    lic("l list json", ["list", "--json"], [ok(LICS)])
    lic("l list keys any case", ["list"], [ok({"Licenses": [{"ID": "x", "NAME": "n", "masked": "m", "assigned": ["a"]}]})])
    lic("l list bad", ["list"], [ok({"licenses": [{"id": 1}]})])
    lic("l add", ["add", "--name", "Windows 11 Pro, old PC"], [ok({"id": "l-3"})], stdin=b"ABCDE-12345-FGHIJ\n")
    lic("l add spaces", ["add", "--name", "x"], [ok({"id": "l-3"})], stdin="\u00a0 KEY \u2003\n".encode())
    lic("l add bytes", ["add"], [ok({"id": "l-3"})], stdin=b"K\xff\xfeY<&>\n")
    lic("l add long", ["add"], [ok({"id": "l-3"})], stdin=b"k" * 300)
    lic("l add cut rune", ["add"], [ok({"id": "l-3"})], stdin=b"k" * 255 + "\u00e9".encode())
    lic("l add devnull", ["add"], [ok({"id": "l-3"})], stdin=None)
    lic("l add extra arg", ["add", "x"])
    lic("l add refused", ["add"], [err("400 Bad Request", "not a key", "bad_request")], stdin=b"x\n")
    lic("l remove", ["remove", "l-1"], [ok({"removed": "l-1"})])
    lic("l reveal", ["reveal", "l-1"], [ok({"key": "ABCDE"})])
    lic("l reveal text", ["reveal", "l-1"], [ok("  plain\ttext \n")])
    lic("l assign", ["assign", "l-1", "win11"], [ok({"ok": True})])
    lic("l unassign json", ["unassign", "l-1", "win11", "--json"], [ok({"ok": True})])
    lic("l assign short", ["assign", "l-1"])
    lic("l remove refused", ["remove", "l-9"], [err("404 Not Found", "no such license", "license_unknown")])
    lic("l remove refused json", ["remove", "l-9", "--json"], [err("404 Not Found", "no such license", "license_unknown")])
    lic("l unknown", ["what"])

    # ---- exchange ----
    xf = {"files": [{"path": "report.txt", "size": 2048}, {"path": "we\u00efrd \"name\"\x01", "size": 5 << 20}], "unlisted": 2}
    x("x no args", [])
    x("x list no guest", ["list"])
    x("x list", ["list", "lab"], [ok(xf)])
    x("x list json", ["list", "lab", "--json"], [ok(xf)])
    x("x list empty", ["list", "lab"], [ok({"files": [], "unlisted": 0})])
    x("x list bad", ["list", "lab"], [ok({"files": "x"})])
    x("x list refused", ["list", "lab"], [err("404 Not Found", "no outbox", "no_exchange")])
    x("x unknown", ["frob", "lab"])
    x("x take short", ["take", "lab", "a"])
    body = b"hello from the guest\n"
    good = resp(body, headers=(f"X-Limbo-Sha256: {SHA_A}", "X-Limbo-Scan: clean"))
    x("x take", ["take", "lab", "report.txt", "out.txt"], [good])
    x("x take json", ["take", "lab", "report.txt", "./sub/../out.txt", "--json"], [good], files={"sub/": None})
    x("x take exists", ["take", "lab", "report.txt", "out.txt"], [good], files={"out.txt": "mine"})
    x("x take symlink", ["take", "lab", "report.txt", "out.txt"], [good], files={"out.txt@": "target"})
    x("x take no dir", ["take", "lab", "report.txt", "missing/out.txt"], [good])
    x("x take damaged", ["take", "lab", "report.txt", "out.txt"], [resp(body, headers=("X-Limbo-Sha256: 00",))])
    x("x take no sha", ["take", "lab", "report.txt", "out.txt"], [resp(body)])
    x("x take truncated", ["take", "lab", "report.txt", "out.txt"],
      [b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nX-Limbo-Sha256: " + SHA_A.encode() + b"\r\n\r\nhello"])
    x("x take chunked", ["take", "lab", "report.txt", "out.txt"],
      [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Limbo-Sha256: " + SHA_A.encode() + b"\r\n\r\n6\r\nhello \r\nf\r\nfrom the guest\n\r\n0\r\n\r\n"])
    x("x take chunked bad", ["take", "lab", "report.txt", "out.txt"],
      [b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nhello X\r\n"])
    x("x take close delimited", ["take", "lab", "report.txt", "out.txt"],
      [b"HTTP/1.1 200 OK\r\nX-Limbo-Sha256: " + SHA_A.encode() + b"\r\n\r\n" + body])
    x("x take refused", ["take", "lab", "virus.exe", "out.exe"], [err("409 Conflict", "ClamAV found Eicar", "infected")])
    x("x take refused json", ["take", "lab", "virus.exe", "out.exe", "--json"], [err("409 Conflict", "ClamAV found Eicar", "infected")])
    x("x take refused text", ["take", "lab", "a", "b"], [resp("nope", "404 Not Found")])
    x("x take refused empty json", ["take", "lab", "a", "b", "--json"], [resp("", "404 Not Found")])
    x("x take 204", ["take", "lab", "a", "b"], [resp("", "204 No Content")])
    x("x take 301", ["take", "lab", "a", "b"], [redirect("301 Moved Permanently", "/v1/exchange/lab/take2"), good])
    x("x take 307", ["take", "lab", "a", "b"], [redirect("307 Temporary Redirect", "/v1/exchange/lab/take2"), good])
    x("x take escape", ["take", "%zz", "a", "b"])
    x("x take hangup", ["take", "lab", "a", "b"], [HANGUP])
    x("x take socket missing", ["--socket", "{D}/none", "take", "lab", "a", "b"], sock=False)
    x("x take scan html", ["take", "lab", "a", "b", "--json"],
      [resp(body, headers=(f"X-Limbo-Sha256: {SHA_A}", "X-Limbo-Scan: <clean&ok>"))])
    return [c for c in cs if c]


HOST_KEY = "ssh-ed25519 " + "A" * 68
WIN_HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtq1lTZ8bS0bYpDn3m0Yy3uKQ0o4m6F1rYqJcVv8hJX limbo-win"


def mf(**over):
    """A manifest (JSON text) from MANIFEST with fields replaced (None drops one)."""
    m = json.loads(MANIFEST)
    for k, v in over.items():
        if v is None:
            m.pop(k, None)
        else:
            m[k] = v
    return json.dumps(m)


WIN = mf(name="win", os="windows", clipboard="text", access={"user": "analyst"},
         app={"name": "Notepad", "exec": "C:\\Windows\\notepad.exe"},
         windows={"iso": "{W}/win.iso", "license_file": "{W}/lic.txt"})


def local_cases():
    """The commands that read a manifest and the files here (cli/local.rs): no socket."""
    cs = []

    def L(name, cmd, args, files=None, env=None, stdin=b"", norm=None, prep=None, rs_check=None, rs_own=(), rs_args=None):
        cs.append({"name": name if cmd in ("report", "seed") else "m " + name[2:], "cmd": cmd, "args": list(args), "answers": [],
                   "env": env or {}, "stdin": stdin, "files": files or {}, "norm": norm or [], "prep": prep, "rs_check": rs_check,
                   "rs_own": list(rs_own), "rs_args": list(rs_args or args)})

    lin = {"m.json": MANIFEST}
    pinned = {"m.json": mf(clipboard="text", provision={"host_key": HOST_KEY})}
    L("l no command", None, [])
    L("l version", "version", [])
    L("l version args", "version", ["x", "--bogus"])
    for cmd in ("validate", "plan", "address", "frobnicate", ""):
        L(f"l {cmd} no manifest", cmd, [])
        L(f"l {cmd} missing file", cmd, ["nope.json"])
        L(f"l {cmd} folder", cmd, ["d"], {"d/": ""})
        L(f"l {cmd} help", cmd, ["-h"])
        L(f"l {cmd} bad flag", cmd, ["--bogus", "m.json"], lin)
        L(f"l {cmd} ok", cmd, ["m.json"], lin)
    L("l validate flags", "validate", ["-state-dir", "s", "--iso=x", "-i-know", "--seconds", "5", "-check", "-identity", "k", "m.json"], lin)
    L("l validate after positional", "validate", ["m.json", "--bogus"], lin)
    L("l validate dashdash", "validate", ["--", "-m.json"], {"-m.json": MANIFEST})
    L("l validate seconds bad", "validate", ["--seconds", "x", "m.json"], lin)
    L("l validate seconds range", "validate", ["--seconds", "99999999999999999999", "m.json"], lin)
    L("l validate flag no value", "validate", ["m.json", "-state-dir"][::-1], lin)
    L("l validate bool value", "validate", ["-check=maybe", "m.json"], lin)
    L("l validate state-dir empty value", "validate", ["-state-dir=", "m.json"], lin)
    for n, doc in enumerate([
        "", "{", "[]", "null", "{} {}", MANIFEST + " trailing", MANIFEST + "{", '{"name": 5}', '{"nmae": "x"}',
        mf(name="Bad Name"), mf(os="macos"), mf(image=None), mf(cpus=-1), mf(memory_mb=1 << 40),
        mf(network={"mode": "allowlist", "allow": [{"addr": "192.0.2.0/24", "port": 443, "proto": "tcp"}]}),
        mf(network={"mode": "allowlist", "allow": [{"addr": "not-an-ip"}]}),
        mf(network={"mode": "internet-only"}), mf(network={"mode": "bridge"}),
        mf(clipboard="text"), mf(clipboard="all"), mf(disposable=True), mf(exchange_dir="/tmp/x", exchange_writable=True),
        mf(provision={"host_key": "ssh-rsa AAAA"}), mf(provision={"host_key": HOST_KEY + " with comment"}),
        mf(devices={"usb": ["1234:abcd"]}, disposable=True), mf(devices={"pci": ["0000:01:00.0"]}, disposable=True),
        mf(devices={"usb": ["zz"]}), mf(console_log="/tmp/c.log"), mf(disk_gb=5000), mf(subnet=7),
        WIN, mf(name="w\u00e9b"), "\ufeff" + MANIFEST, '{"name": "a\\u0000b"}',
    ]):
        L(f"l validate doc {n}", "validate", ["m.json"], {"m.json": doc})
        L(f"l plan doc {n}", "plan", ["m.json"], {"m.json": doc})
    L("l plan pinned", "plan", ["m.json"], pinned)
    L("l plan pinned identity", "plan", ["--identity", "/k", "m.json"], pinned)
    L("l plan state-dir", "plan", ["-state-dir", "/var/lib/elsewhere/../st", "m.json"], pinned)
    L("l plan state env", "plan", ["m.json"], pinned, env={"LIMBO_STATE_DIR": "rel/state"})
    L("l plan no home", "plan", ["m.json"], pinned, env={"HOME": None})
    L("l plan home slash", "plan", ["m.json"], pinned, env={"HOME": "/x/y/"})
    L("l plan home dot", "plan", ["m.json"], pinned, env={"HOME": "."})
    L("l plan help home", "plan", ["-help"], env={"HOME": "/h"})
    L("l plan disposable", "plan", ["m.json"], {"m.json": mf(disposable=True, clipboard="text", provision={"host_key": HOST_KEY})})
    L("l plan win no files", "plan", ["m.json"], {"m.json": WIN})
    L("l plan win iso only", "plan", ["m.json"], {"m.json": WIN, "win.iso": "iso"})
    L("l plan win empty lic", "plan", ["m.json"], {"m.json": WIN, "win.iso": "iso", "lic.txt": ""})
    L("l plan win lic folder", "plan", ["m.json"], {"m.json": WIN, "win.iso": "iso", "lic.txt/": ""})
    L("l plan win both", "plan", ["m.json"], {"m.json": WIN, "win.iso": "iso", "lic.txt": "key"})
    L("l plan win iso link", "plan", ["m.json"], {"m.json": WIN, "real.iso": "iso", "win.iso@": "real.iso", "lic.txt": "key"})
    L("l plan win clip off", "plan", ["m.json"], {"m.json": WIN.replace('"clipboard": "text"', '"clipboard": "off"'),
                                                  "win.iso": "iso", "lic.txt": "key"})
    L("l plan win unattended key", "plan", ["m.json"], {"m.json": mf(
        name="win2", os="windows", access={"user": "analyst"}, app={"name": "a,b", "exec": "x y"},
        windows={"iso": "{W}/win.iso", "license_file": "{W}/lic.txt"}, provision={"host_key": WIN_HOST_KEY}),
        "win.iso": "iso", "lic.txt": "key"})
    L("l plan allowlist", "plan", ["m.json"], {"m.json": mf(network={"mode": "allowlist", "allow": [
        {"addr": "192.0.2.10", "port": 443, "proto": "tcp"}, {"addr": "2001:db8::/32", "proto": "udp", "port": 53},
        {"addr": "198.51.100.0/24", "port": 22}]})})
    L("l plan usb", "plan", ["m.json"], {"m.json": mf(devices={"usb": ["1234:abcd"]}, disposable=True)})
    subs = {"lab": 7, "other": 9, "BAD": 3, "big": 300}
    st = ".local/state/limbo/subnets.json"
    L("l address not up", "address", ["m.json"], lin)
    L("l address up", "address", ["m.json"], {"m.json": MANIFEST, st: json.dumps(subs)})
    L("l address state-dir", "address", ["--state-dir", "s", "m.json"], {"m.json": MANIFEST, "s/subnets.json": '{"lab": 254}'})
    L("l address zero", "address", ["m.json"], {"m.json": MANIFEST, st: '{"lab": 0}'})
    L("l address dup", "address", ["m.json"], {"m.json": MANIFEST, st: '{"lab": 4, "lab": 5}'})
    L("l address float", "address", ["m.json"], {"m.json": MANIFEST, st: '{"lab": 4.0}'})
    L("l address bad json", "address", ["m.json"], {"m.json": MANIFEST, st: '{"lab": 4'})
    L("l address wrong type", "address", ["m.json"], {"m.json": MANIFEST, st: '{"lab": 4, "x": "y"}'})
    L("l address array", "address", ["m.json"], {"m.json": MANIFEST, st: "[1]"})
    L("l address folder", "address", ["m.json"], {"m.json": MANIFEST, st + "/": ""})
    L("l address env", "address", ["m.json"], {"m.json": MANIFEST, "e/subnets.json": '{"lab": 33}'}, env={"LIMBO_STATE_DIR": "e"})
    L("l frobnicate state", "frobnicate", ["-state-dir", "x", "m.json"], lin)
    L("l plan non-utf8 manifest", "plan", ["m.json"], {"m.json": mf(app={"name": "W", "exec": "a\u00ffb"})})
    report_cases(L)
    seed_cases(L)
    return cs


def ev(t, kind, guest="lab", **detail):
    e = {"time": t, "kind": kind, "guest": guest}
    if detail:
        e["detail"] = detail
    return json.dumps(e)


LONG_CMD = "echo " + "\u00e9" * 50 + " && " + "x" * 40
EVENTS = "\n".join([
    ev("2026-11-01T10:00:00Z", "guest.start"),
    ev("2026-11-01T09:00:00+02:00", "guest.define"),
    "",
    "   \t",
    "not json",
    '{"time": "2026-11-01T10:00:00Z", "kind": ""}',
    '{"time": "2026-11-01T10:00:00Z", "guest": "lab"}',
    '{"time": "yesterday", "kind": "guest.stop"}',
    '{"time": "2026-11-01T10:00:00Z", "kind": "guest.stop", "detail": {"n": 1}}',
    '{"time": "2026-11-01T10:05:00,5Z", "KIND": "guest.stop", "Guest": "lab", "extra": [1]}\r',
    '{"time": "2026-11-01T10:06:00Z", "kind": "policy.apply", "guest": "lab", "detail": null}',
    '{"time": "2026-11-01T10:07:00Z", "kind": "x", "kind": "policy.remove", "guest": "lab", "detail": {"a": "1", "a": "2"}} ',
    ev("2026-11-02T08:00:00Z", "run.start", "r-1", command="nmap -sV 198.51.100.0/24 | tee `out` *bold* [link](x) <b>"),
    ev("2026-11-02T08:01:00Z", "run.end", "r-1", status="done", exit_code="0"),
    ev("2026-11-02T08:02:00Z", "run.start", "r-2", command=LONG_CMD),
    ev("2026-11-02T08:03:00Z", "run.end", "r-2", status="timeout"),
    ev("2026-11-02T08:04:00Z", "run.start", "r-3", command=""),
    ev("2026-11-02T08:05:00Z", "run.end", "r-3", status="failed", exit_code="2"),
    ev("2026-11-02T08:06:00Z", "run.start", "r-4"),
    ev("2026-11-02T08:07:00Z", "run.end", "r-9", status="done"),
    ev("2026-11-02T08:08:00Z", "run.start", "r-1", command="again"),
    ev("2026-11-03T00:00:00Z", "image.rejected", "", reason="weekly check: changed", path="/var/lib/limbo/images/a.qcow2"),
    ev("2026-11-03T00:01:00Z", "gate.blocked", "w\u00e9b|x", reason="guest is quarantined (q-1, open)"),
    ev("2026-11-03T00:02:00Z", "policy.restrict", "lab", level="restrict", note="tab\there\nnewline\u0007bell\u202eRLO\u200bzw"),
    ev("2026-11-03T00:03:00Z", "policy.release", "lab"),
    ev("2026-11-03T00:04:00Z", "link.down", "lab", why="x" * 170),
    ev("2026-11-03T00:05:00Z", "link.up", "lab", why="\u00e9" * 100),
    ev("2026-10-01T00:00:00Z", "guest.start", "old"),
    ev("0001-01-01T00:00:00Z", "guest.start", "zero"),
    ev("2026-11-03T00:06:00Z", "net.flow", "other", dst="192.0.2.1", bytes="12"),
]) + "\n"


def qrec(id, guest, status, opened, **more):
    r = {"id": id, "guest": guest, "reason": "port scan from guest", "source": "heimdall:limbo-guest", "level": "isolate",
         "status": status, "opened": opened}
    r.update(more)
    return json.dumps(r, indent=2)


QDIR = ".local/state/limbo/quarantine/"
RECS = {
    QDIR + "q-1.json": qrec("q-1", "lab", "open", "2026-11-03T00:00:00Z",
                            evidence={"zeta": "last", "alpha": "first `x` | y", "mid": "tab\there"},
                            advisory=[{"source": "sarina", "time": "2026-11-03T01:00:00+02:00",
                                       "text": "looks like nmap\n```\n# not a heading\n````x\u0007\u202e\n\n"}]),
    QDIR + "q-2.json": qrec("q-2", "w\u00e9b", "safe", "2026-11-02T00:00:00Z",
                            verdict={"value": "safe", "by": "alice", "note": "fine <ok>", "time": "2026-11-02T03:00:00Z"}),
    QDIR + "q-3.json": qrec("q-3", "lab", "dangerous", "2026-11-01T00:00:00Z",
                            verdict={"value": "dangerous", "by": "bob", "note": "", "time": "2026-11-01T05:00:00-05:00"},
                            advisory=[{"source": "a", "time": "2026-11-01T00:00:00Z", "text": ""},
                                      {"source": "b`b", "time": "2026-11-01T00:00:01Z", "text": "````````"}]),
    QDIR + "q-4.json": qrec("q-4", "other", "closed", "2026-10-01T00:00:00Z"),
    QDIR + "q-5.json": qrec("q-5", "other", "stra\u00dfe-\u1f80-\u0149", "2026-09-01T00:00:00Z"),
    QDIR + "notes.txt": "ignored",
    QDIR + "sub.json/": "",
}
ST = ".local/state/limbo/"


def report_cases(L):
    """limbo report: the event log and the quarantine records here, rendered."""
    gen = [(r"Generated \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\.", "Generated NOW.")]
    rel = gen + [(r"since \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\.", "since REL.")]
    full = dict(RECS, **{ST + "events.jsonl": EVENTS})
    L("report empty", "report", [], norm=gen)
    L("report full", "report", [], full, norm=gen)
    L("report guest", "report", ["--guest", "lab"], full, norm=gen)
    L("report guest md", "report", ["-guest=w\u00e9b|x"], full, norm=gen)
    L("report guest none", "report", ["--guest", "nobody"], full, norm=gen)
    for s in ["2026-11-02", "2026-11-03", "2000-01-01", "2026-02-29", "2024-02-29", "2026-13-01", "2026-1-01", "20261-01-01",
              "0000-01-01", "2026-11-02x", "7d", "3650d", "1d", "0d", "-1d", "+2d", " 3d", "\t4d", "\n5d", "\r\n5d", "5xd",
              "99999999999999999999d", "106752d", "24h", "1h30m", "1.5h", ".5h", "1.h", "0", "-24h", "+24h", "0h", "1\u00b5s",
              "1\u03bcs", "1us", "5", "h", "", "d", "1e3h", "9223372036854775807ns", "9223372036854775808ns", "2562047h",
              "2562048h", "1.00000000000000000001h", "\u3000" + "2d", "1d2"]:
        L(f"report since {s!r}", "report", ["--since", s], full, norm=gen if re.fullmatch(r"\d{4}-\d\d-\d\d", s) else rel)
    L("report since then guest", "report", ["--since", "2026-11-02", "--guest", "lab"], full, norm=gen)
    L("report out", "report", ["--out", "r.md"], full, norm=gen)
    L("report out exists", "report", ["--out", "r.md"], dict(full, **{"r.md": "old"}), norm=gen)
    L("report out folder", "report", ["--out", "d"], dict(full, **{"d/": ""}), norm=gen)
    L("report out missing dir", "report", ["--out", "no/r.md"], full, norm=gen)
    L("report positional", "report", ["extra", "--guest", "lab"], full, norm=gen)
    L("report bad flag", "report", ["--bogus"], full, norm=gen)
    L("report help", "report", ["-h"], full, norm=gen)
    L("report flag no value", "report", ["--since"], full, norm=gen)
    L("report state-dir", "report", ["--state-dir", "s"], {"s/events.jsonl": EVENTS}, norm=gen)
    L("report state env", "report", [], {"e/events.jsonl": EVENTS}, env={"LIMBO_STATE_DIR": "e"}, norm=gen)
    L("report state empty", "report", ["--state-dir", ""], {"events.jsonl": EVENTS}, norm=gen)
    L("report events folder", "report", [], {ST + "events.jsonl/": ""}, norm=gen)
    L("report events link loop", "report", [], {ST + "events.jsonl@": "events.jsonl"}, norm=gen)
    L("report state is file", "report", ["--state-dir", "f"], {"f": "x"}, norm=gen)
    L("report quarantine is file", "report", [], {ST + "quarantine": "x"}, norm=gen)
    L("report corrupt record", "report", [], {QDIR + "q-9.json": "{"}, norm=gen)
    L("report corrupt record type", "report", [], {QDIR + "q-9.json": '{"id": 5}'}, norm=gen)
    L("report record bad time", "report", [], {QDIR + "q-9.json": '{"id": "q", "opened": "x"}'}, norm=gen)
    L("report record link to folder", "report", [], {QDIR + "d/": "", QDIR + "l.json@": "d"}, norm=gen)
    L("report record dup id", "report", [], {QDIR + "a.json": qrec("q", "a", "open", "2026-11-01T00:00:00Z"),
                                              QDIR + "b.json": qrec("q", "b", "safe", "2026-11-02T00:00:00Z")}, norm=gen)
    L("report bytes in log", "report", [], {ST + "events.jsonl": b'{"time":"2026-11-01T00:00:00Z","kind":"k\xff\xe2\x82","guest":"g\xc3"}\n'
                                             + b'{"time":"2026-11-01T00:00:01Z","kind":"run.start","guest":"r","detail":{"command":"'
                                             + b"\xe2\x82\xac" * 30 + b'"}}\n'}, norm=gen)
    big = '{"time":"2026-11-01T00:00:00Z","kind":"k","guest":"g","detail":{"x":"%s"}}'
    pad = len(big) - 2
    for n, extra in [("fits", (1 << 20) - 1), ("one over", 1 << 20)]:
        line = big % ("y" * (extra - pad))
        L(f"report line {n}", "report", [], {ST + "events.jsonl": ev("2026-11-01T00:00:00Z", "a") + "\n" + line + "\n"}, norm=gen)
        L(f"report last line {n}", "report", [], {ST + "events.jsonl": line[:-1] + "}"}, norm=gen)
    L("report last line at limit", "report", [], {ST + "events.jsonl": big % ("y" * ((1 << 20) - pad))}, norm=gen)
    L("report last line under limit", "report", [], {ST + "events.jsonl": big % ("y" * ((1 << 20) - 1 - pad))}, norm=gen)
    L("report no home", "report", [], env={"HOME": None}, norm=gen)


def analyze_cases():
    """limbo analyze: the sample copied into an inbox here, the run asked for and polled (every 3 s) on the socket."""
    cs = []
    norm = [(r"\.incoming-\d+", ".incoming-N")]
    base = {"inbox/": "", "sample.bin": "MZ\x00 not really a program\n"}

    def A(name, args, answers=(), files=None, sock=True, inbox=True):
        pre = ["--inbox", "{W}/inbox"] if inbox else []
        c = C(name, pre + list(args), answers, files=dict(base, **(files or {})), sock=sock)
        cs.append(dict(c, cmd="analyze", norm=norm))

    go = ok({"id": "r00000001", "status": "running"}, "202 Accepted")
    done = ok({"id": "r00000001", "status": "done", "stdout": "== triage\nPE32 executable\n", "stderr": "warn: stripped\n",
               "exit_code": 0})
    A("an no args", [], sock=False, inbox=False)
    A("an too many", ["a", "b", "c"])
    A("an bad flag", ["--bogus", "sample.bin"])
    A("an help", ["-h"])
    A("an flag after file", ["sample.bin", "--json"], [go, done])
    A("an missing file", ["nope.bin"])
    A("an file is folder", ["inbox"])
    A("an inbox missing flag", ["--inbox", "{W}/nowhere", "sample.bin"], inbox=False)
    A("an inbox is file", ["--inbox", "{W}/sample.bin", "sample.bin"], inbox=False)
    A("an inbox slash", ["--inbox", "{W}/inbox/", "sample.bin"], [err("400 Bad Request", "no such profile")], inbox=False)
    A("an socket missing", ["--socket", "{D}/none", "sample.bin"], sock=False)
    A("an refused", ["sample.bin"], [err("400 Bad Request", "profile_unknown: no profile \"x\"", "profile_unknown")])
    A("an refused no error", ["sample.bin"], [ok({"id": ""}, "202 Accepted")])
    A("an refused number", ["sample.bin"], [ok({"error": 1.5e21}, "409 Conflict")])
    A("an refused map", ["sample.bin"], [ok({"error": {"b": [1, "x", None], "a": True}}, "409 Conflict")])
    A("an 200 with id", ["sample.bin"], [ok({"id": "r1"})])
    A("an 202 id number", ["sample.bin"], [ok({"id": 5}, "202 Accepted")])
    A("an 202 array", ["sample.bin"], [ok([{"id": "r1"}], "202 Accepted")])
    A("an 202 bad json", ["sample.bin"], [ok('{"id": "r1"', "202 Accepted")])
    A("an 202 empty", ["sample.bin"], [resp("", "202 Accepted")])
    A("an 202 trailing", ["--timeout", "-400", "sample.bin"], [ok('{"id": "r1"} garbage', "202 Accepted")])
    A("an 202 dup id", ["--timeout", "-400", "sample.bin"], [ok('{"id": "r1", "id": "r2"}', "202 Accepted")])
    A("an hangup", ["sample.bin"], [HANGUP])
    A("an post 307", ["--timeout=-400", "sample.bin"], [redirect("307 Temporary Redirect", "/v1/sample-runs2"), go])
    A("an post 301", ["--timeout=-400", "sample.bin"], [redirect("301 Moved Permanently", "/v1/sample-runs2"), go])
    A("an past deadline", ["--timeout", "-400", "-profile", "p<1>&", "sample.bin", "cat sample | xxd <x> & echo é"], [go])
    A("an done", ["sample.bin"], [go, done])
    A("an done json", ["--json", "sample.bin"], [go, done])
    A("an running then done", ["sample.bin"], [go, go, done])
    A("an error", ["sample.bin"], [go, ok({"status": "failed", "stdout": "", "error": "boot_failed: the guest did not boot"})])
    A("an error json", ["-json", "sample.bin"], [go, ok({"status": "failed", "error": "boot_failed"})])
    A("an stdout kinds", ["sample.bin"], [go, ok({"status": "done", "stdout": {"z": 1, "a": [True, None, 2.5e-7]}, "stderr": 7})])
    A("an no stdout", ["sample.bin"], [go, ok({"status": "done"})])
    A("an result not json", ["sample.bin"], [go, resp("<html>oops</html>", "500 Internal Server Error")])
    A("an result not json json", ["--json", "sample.bin"], [go, resp("<html>oops</html>", "500 Internal Server Error")])
    A("an result status number", ["sample.bin"], [go, ok({"status": 1, "stdout": "x"})])
    A("an result hangup", ["sample.bin"], [go, HANGUP])
    A("an not finished", ["--timeout", "-398", "sample.bin"], [go, go, go])
    A("an id escape", ["sample.bin"], [ok({"id": "%zz"}, "202 Accepted")])
    A("an id query", ["sample.bin"], [ok({"id": "a b?c=d#e"}, "202 Accepted"), done])
    A("an command arg", ["--profile", "decompile", "--timeout", "60", "sample.bin", "strings -n 8 sample"], [go, done])
    return cs


FAKE_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtq1lTZ8bS0bYpDn3m0Yy3uKQ0o4m6F1rYqJcVv8hJX"
# Fakes for the programs seed runs (never the real ones: a real key pair or ISO differs on every run). Files ending in
# "*" are made executable.
FAKE_KEYGEN = r"""#!/bin/sh
PATH=/usr/bin:/bin
f=; c=
while [ $# -gt 0 ]; do
  case "$1" in -f) f=$2; shift ;; -C) c=$2; shift ;; esac
  shift
done
priv='-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n'
# as ssh-keygen: the private key owner-only, the public one 0644
umask 077
case "$FAKE_KEYGEN" in
  fail) echo "Saving key \"$f\" failed: Permission denied"; echo "to stderr" >&2; exit 3 ;;
  nopub) printf -- "$priv" > "$f"; exit 0 ;;
  onefield) printf -- "$priv" > "$f"; echo "onefield" > "$f.pub"; exit 0 ;;
  notopenssh) printf -- '-----BEGIN PRIVATE KEY-----\nx\n' > "$f" ;;
  *) printf -- "$priv" > "$f" ;;
esac
umask 022
printf '%s %s\n' "PUBKEY" "$c" > "$f.pub"
""".replace("PUBKEY", FAKE_PUB)
# What it packs, after the label: a folder's files (Go's limbo gave the folder), or each file named, at the CD's root
# under its own name (the Rust limbo names them, LIM-34)
FAKE_XORRISO = r"""#!/bin/sh
PATH=/usr/bin:/bin
o=; d=; v=
while [ $# -gt 0 ]; do
  case "$1" in -o) o=$2; shift ;; -V) v=$2; shift ;; -as|mkisofs|-J|-r) ;; *) d="$d $1" ;; esac
  shift
done
if [ "$FAKE_XORRISO" = fail ]; then echo "xorriso : FAILURE : Cannot write '$o'"; echo "and to stderr" >&2; exit 5; fi
(echo "label $v"
 for p in $d; do
   if [ -d "$p" ]; then (cd "$p" && for x in *; do printf '%s %s\n' "$x" "$(wc -c < "$x")"; done)
   else printf '%s %s\n' "${p##*/}" "$(wc -c < "$p")"; fi
 done) > "$o"
"""


def seed_cd_check(iso, label, names):
    """LIM-34: the Rust limbo's seed CD is 0600 and holds exactly `names`, as the fake xorriso lists what it packed (Go's
    packed the whole folder, the private key file too, into a CD made under the umask)."""
    def check(work, stdout):
        p = os.path.join(work, iso)
        bad = []
        mode = stat.S_IMODE(os.lstat(p).st_mode)
        if mode != 0o600:
            bad.append(f"the CD is {mode:o}, not 600")
        lines = open(p).read().splitlines()
        if lines[:1] != [f"label {label}"] or [x.split(" ")[0] for x in lines[1:]] != list(names):
            bad.append(f"the CD holds {lines}")
        return bad
    return check


def private_keys(work):
    """The cases' own private keys owner-only, as ssh-keygen makes them (the Rust limbo makes a looser one 0600 with a
    note, LIM-34; seed.rs's tests check that)."""
    p = os.path.join(work, "out", "ssh_host_ed25519_key")
    if os.path.isfile(p) and not os.path.islink(p):
        os.chmod(p, 0o600)


def seed_cases(L):
    """limbo seed: the host key pair (fake ssh-keygen), the cloud-init files or the Windows answer file, the CD (fake
    xorriso)."""
    bins = {"bin/ssh-keygen*": FAKE_KEYGEN, "bin/xorriso*": FAKE_XORRISO, "kg/ssh-keygen*": FAKE_KEYGEN, "empty/": ""}
    env = {"PATH": "{W}/bin"}
    pw = [(r"\A[a-km-zA-HJ-NP-Z2-9]{20}\n\Z", "PW\n"), (r"<Value>[a-km-zA-HJ-NP-Z2-9]{20}</Value>", "<Value>PW</Value>"),
          (r"(autounattend\.xml|limbo-setup\.ps1) \d+\n", r"\1\n")]  # their sizes on the CD: LIM-53 (INTENDED) changes both
    lin = dict(bins, **{"m.json": MANIFEST})
    pinned = dict(bins, **{"m.json": mf(provision={"ssh_public_key": "ssh-ed25519 AAAAkey me@host", "host_key": FAKE_PUB + " limbo-lab"})})
    other_pin = dict(bins, **{"m.json": mf(provision={"ssh_public_key": "ssh-ed25519 AAAAkey me@host",
                                                       "host_key": "ssh-ed25519 " + "B" * 68})})
    lin_key = dict(bins, **{"m.json": mf(provision={"ssh_public_key": "ssh-ed25519 AAAAkey me@host", "packages": ["nmap", "tcpdump"]},
                                         access={"user": "analyst", "sudo": True})})
    win = mf(name="win", os="windows", access={"user": "analyst"}, app={"name": "Notepad", "exec": "notepad.exe"},
             provision={"ssh_public_key": "ssh-ed25519 AAAAkey me@host"},
             windows={"iso": "{W}/win.iso", "license_file": "{W}/lic.txt"})
    wfiles = dict(bins, **{"m.json": win})

    def S(name, args, files, e=None, norm=None, **k):
        if name.startswith("seed win"):
            # Go knows one machine; the Rust limbo has to be asked for that one (LIM-54), or it seeds a new Windows for UEFI
            files = dict(files, **{"bios.json": files["m.json"].replace('"os"', '"machine": "bios", "os"')})
            k["rs_args"] = ["bios.json" if a == "m.json" else a for a in args]
        L(name, "seed", args, files, env=dict(env, **(e or {})), norm=norm, prep=private_keys, **k)

    S("seed no dir", ["m.json"], lin)
    S("seed three args", ["m.json", "out", "x"], lin)
    S("seed linux no key", ["m.json", "out"], lin)
    S("seed linux", ["m.json", "out"], lin_key)
    S("seed linux pinned", ["m.json", "out"], dict(pinned))
    S("seed linux other pin", ["m.json", "out"], other_pin)
    S("seed linux reuse", ["m.json", "out"], dict(pinned, **{"out/ssh_host_ed25519_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nold\n",
                                                             "out/ssh_host_ed25519_key.pub": "  " + FAKE_PUB + "  old comment \n\n"}))
    S("seed linux reuse no pub", ["m.json", "out"], dict(pinned, **{"out/ssh_host_ed25519_key": "x"}))
    S("seed linux private folder", ["m.json", "out"], dict(pinned, **{"out/ssh_host_ed25519_key/": ""}))
    S("seed linux private link", ["m.json", "out"], dict(pinned, **{"out/ssh_host_ed25519_key@": "nowhere"}))
    S("seed linux keygen fails", ["m.json", "out"], pinned, {"FAKE_KEYGEN": "fail"})
    S("seed linux keygen no pub", ["m.json", "out"], pinned, {"FAKE_KEYGEN": "nopub"})
    S("seed linux keygen one field", ["m.json", "out"], pinned, {"FAKE_KEYGEN": "onefield"})
    S("seed linux keygen not openssh", ["m.json", "out"], dict(lin_key), {"FAKE_KEYGEN": "notopenssh"})
    S("seed linux no keygen", ["m.json", "out"], pinned, {"PATH": "{W}/empty"})
    S("seed linux keygen relative", ["m.json", "out"], pinned, {"PATH": "bin"})
    S("seed linux keygen empty path", ["m.json", "out"], pinned, {"PATH": ""})
    S("seed linux keygen by path entry", ["m.json", "out"], pinned, {"PATH": "{W}/empty:{W}/kg"})
    # the CD's content and mode are the Rust limbo's own (LIM-34): checked there, left out of the comparison
    cd = {"rs_check": seed_cd_check("seed.iso", "cidata", ["user-data", "meta-data"]), "rs_own": ["seed.iso"]}
    S("seed linux iso", ["--iso", "{W}/seed.iso", "m.json", "out"], pinned, **cd)
    S("seed linux iso relative", ["-iso=seed.iso", "m.json", "out"], pinned, **cd)
    S("seed linux iso fails", ["--iso", "seed.iso", "m.json", "out"], pinned, {"FAKE_XORRISO": "fail"})
    S("seed linux no xorriso", ["--iso", "seed.iso", "m.json", "out"], pinned, {"PATH": "{W}/kg"})
    S("seed linux xorriso not executable", ["--iso", "seed.iso", "m.json", "out"], dict(pinned, **{"nx/xorriso": FAKE_XORRISO}),
      {"PATH": "{W}/kg:{W}/nx"})
    S("seed linux dir is file", ["m.json", "f"], dict(pinned, **{"f": "x"}))
    S("seed linux dir nested", ["m.json", "a/b/c"], pinned)
    S("seed linux dir under file", ["m.json", "f/b"], dict(pinned, **{"f": "x"}))
    S("seed linux user-data folder", ["m.json", "out"], dict(pinned, **{"out/user-data/": ""}))
    S("seed linux meta-data folder", ["m.json", "out"], dict(pinned, **{"out/meta-data/": ""}))
    S("seed linux after flags", ["m.json", "out", "--iso", "x.iso"], pinned)
    S("seed win fresh", ["m.json", "out"], wfiles, norm=pw)
    S("seed win fresh iso", ["--iso", "{W}/w.iso", "m.json", "out"], wfiles, norm=pw)
    good = "Pa55word-is-long enough"
    S("seed win password", ["m.json", "out"], dict(wfiles, **{"out/windows-password": "  " + good + "\n\n"}))
    S("seed win password xml", ["m.json", "out"], dict(wfiles, **{"out/windows-password": "<a&b>\"quote\" 'é' ok\n"}))
    S("seed win password short", ["m.json", "out"], dict(wfiles, **{"out/windows-password": "short\n"}))
    S("seed win password control", ["m.json", "out"], dict(wfiles, **{"out/windows-password": "long enough \x01 here\n"}))
    S("seed win password long", ["m.json", "out"], dict(wfiles, **{"out/windows-password": "x" * 128}))
    S("seed win password 127", ["m.json", "out"], dict(wfiles, **{"out/windows-password": "é" * 127}))
    S("seed win password bytes", ["m.json", "out"], dict(wfiles, **{"out/windows-password": b"bytes \xff\xfe in a password"}))
    S("seed win password folder", ["m.json", "out"], dict(wfiles, **{"out/windows-password/": ""}))
    S("seed win cd is file", ["m.json", "out"], dict(wfiles, **{"out/windows-password": good, "out/cd": "x"}))
    S("seed win cd file folder", ["m.json", "out"], dict(wfiles, **{"out/windows-password": good, "out/cd/limbo-setup.ps1/": ""}))
    S("seed win iso", ["--iso", "w.iso", "m.json", "out"], dict(wfiles, **{"out/windows-password": good}), norm=pw)
    S("seed win iso fails", ["--iso", "w.iso", "m.json", "out"], dict(wfiles, **{"out/windows-password": good}), {"FAKE_XORRISO": "fail"})
    S("seed win long name", ["m.json", "out"], dict(bins, **{"m.json": win.replace('"win"', '"abcdefghijkl"'),
                                                             "out/windows-password": good}))
    S("seed win no ssh key", ["m.json", "out"], dict(bins, **{"m.json": mf(
        name="win", os="windows", access={"user": "analyst"}, app={"name": "N", "exec": "n.exe"},
        windows={"iso": "{W}/win.iso", "license_file": "{W}/lic.txt"}), "out/windows-password": good}))
    S("seed win private not a key", ["m.json", "out"], dict(wfiles, **{"out/windows-password": good,
                                                                       "out/ssh_host_ed25519_key": "nothing",
                                                                       "out/ssh_host_ed25519_key.pub": FAKE_PUB}))
    S("seed win pub bytes", ["m.json", "out"], dict(wfiles, **{"out/windows-password": good,
                                                               "out/ssh_host_ed25519_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n\xff\n",
                                                               "out/ssh_host_ed25519_key.pub": FAKE_PUB.encode() + b" c\xffomment\n"}))
    S("seed linux pub bytes", ["m.json", "out"], dict(lin_key, **{"out/ssh_host_ed25519_key": b"-----BEGIN OPENSSH PRIVATE KEY-----\n\xff\n",
                                                                  "out/ssh_host_ed25519_key.pub": FAKE_PUB.encode() + b" c\xffomment\n"}))
    S("seed linux pub bytes in key", ["m.json", "out"], dict(lin_key, **{"out/ssh_host_ed25519_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n",
                                                                         "out/ssh_host_ed25519_key.pub": b"ssh-ed25519 \xff\xfe more"}))


def proofs_prep(records, chmods=(), version=1, raw=None, extra=None):
    """A case's prep: the record file written after the case's files exist, each record with the image's real
    signature (device, inode, size, times) unless it overrides them. records: (image name under img/, sha256 or None for
    the file's own, overrides dict)."""

    def prep(work):
        for rel, mode in chmods:
            if not rel.startswith("st"):
                os.chmod(os.path.join(work, rel), mode)
        imgs = []
        for name, sha, over in records:
            p = os.path.join(work, "img", name) if not name.startswith("/") else name
            try:
                st = os.lstat(p)
                sig = {"dev": st.st_dev, "ino": st.st_ino, "size": st.st_size, "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns}
                own = hashlib.sha256(open(p, "rb").read()).hexdigest() if os.path.isfile(p) else "0" * 64
            except OSError:
                sig, own = {"dev": 1, "ino": 2, "size": 3, "mtime_ns": 4, "ctime_ns": 5}, "0" * 64
            r = {"path": p}
            r.update(sig)
            r.update({"sha256": sha or own, "hashed_at": "2026-03-08T09:30:00Z"})
            r.update(over)
            imgs.append(r)
        doc = raw if raw is not None else json.dumps({"version": version, "images": imgs, **(extra or {})}, indent=2)
        with open(os.path.join(work, "st", "image-proofs.json"), "w") as f:
            f.write(doc)
        for rel, mode in chmods:
            if rel.startswith("st"):
                os.chmod(os.path.join(work, rel), mode)

    return prep


def image_cases():
    """limbo image list | verify. The trusted record is root's: those cases run under `unshare -r` (uid 0 in a user
    namespace, so the files made here are root's), with --state-dir here and --i-know."""
    cs = []
    norm = [(r"\(hashed in [^)]*\)", "(hashed in T)"), (r'"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z"', '"NOW"'),
            (r'"(dev|ino|mtime_ns|ctime_ns)": \d+', r'"\1": N')]

    def I(name, args, files=None, prep=None, env=None, root=True, state=True):
        pre = (["--state-dir", "st"] if state else []) + (["--i-know"] if root and state else [])
        cs.append({"name": name, "cmd": "image", "args": pre + list(args), "answers": [], "env": env or {}, "stdin": b"",
                   "files": dict({"st/": "", "img/": ""}, **(files or {})), "norm": norm, "prep": prep, "userns": root})

    imgs = {"img/a.qcow2": "base image a\n", "img/b.qcow2": "b" * 3000, "img/c.qcow2": "c", "img/e.qcow2": "e",
            "img/f@": "a.qcow2", "img/g/": "", "img/sub/h.qcow2": "h", "img/big.qcow2": "x" * (5 << 20)}
    good = [("a.qcow2", None, {}), ("big.qcow2", None, {"hashed_at": "2026-11-01T08:59:59Z"})]
    every = good + [
        ("b.qcow2", None, {"mtime_ns": 1, "hashed_at": "2026-11-01T09:00:00Z"}),
        ("c.qcow2", None, {"refused_at": "2026-11-02T00:00:00Z", "found": "f" * 64, "hashed_at": "2026-07-01T23:59:00+00:00"}),
        ("d.qcow2", None, {"hashed_at": "2025-12-31T23:30:00Z"}),
        ("e.qcow2", None, {}), ("f", None, {}), ("g", None, {}), ("sub/h.qcow2", None, {})]
    chm = [("img/e.qcow2", 0o664), ("img/sub", 0o775)]
    I("image no args", [], root=False)
    I("image two args", ["list", "verify"], root=False)
    I("image bogus", ["frob"], root=False)
    I("image bad flag", ["--bogus", "list"], root=False)
    I("image help", ["-h"], root=False)
    I("image list missing", ["list"])
    I("image list missing user", ["list"], root=False)
    I("image list not root's", ["list"], imgs, proofs_prep(good), root=False)
    I("image list root no i-know", ["--state-dir", "st", "list"], state=False)
    I("image list root daemon folder by env", ["list", "--i-know"], env={"LIMBO_STATE_DIR": "{W}/st"}, state=False)
    I("image list", ["list"], imgs, proofs_prep(every, chm))
    for tz in ["UTC", "America/New_York", ":Asia/Kolkata", "", "Bogus/Zone", "<+03>-3", "EST5EDT", "/usr/share/zoneinfo/Australia/Lord_Howe",
               ":/usr/share/zoneinfo/Pacific/Chatham", "/etc/localtime", "/nowhere", "{W}/img/a.qcow2", "../../../../usr/share/zoneinfo/Europe/Paris",
               "Europe/London", "America/Sao_Paulo", None]:
        I(f"image list TZ {tz!r}", ["list"], imgs, proofs_prep(every, chm), env={"TZ": tz} if tz is not None else {})
    I("image list empty", ["list"], imgs, proofs_prep([]))
    I("image list images null", ["list"], imgs, proofs_prep([], raw='{"version": 1, "images": null}'))
    for n, (raw, extra) in enumerate([
            ("", None), ("{", None), ("[]", None), ('{"version": 2, "images": []}', None), ('{"version": 1}', None),
            ('{"version": 1, "images": []} {}', None), ('{"version": 1, "images": []}\n\n  ', None), ('{"version": "1"}', None),
            ('{"version": 1, "images": [{"dev": "x"}]}', None), ('{"version": 1, "images": [{"path": "/a", "size": 1.5}]}', None),
            ('{"version": 1, "images": [{"path": "/a", "Dev": -1}]}', None), ('{"version": 1, "bogus": 1}', None),
            ('{"version": 1, "images": [{"path": "a", "sha256": "' + "0" * 64 + '", "size": 1, "hashed_at": "2026-01-01T00:00:00Z"}]}', None),
            ('{"version": 1, "images": [{"path": "/a/../b", "sha256": "' + "0" * 64 + '", "size": 1, "hashed_at": "2026-01-01T00:00:00Z"}]}', None),
            ('{"version": 1, "images": [{"path": "/a", "sha256": "' + "A" * 64 + '", "size": 1, "hashed_at": "2026-01-01T00:00:00Z"}]}', None),
            ('{"version": 1, "images": [{"path": "/a", "sha256": "' + "0" * 64 + '", "size": -1, "hashed_at": "2026-01-01T00:00:00Z"}]}', None),
            ('{"version": 1, "images": [{"path": "/a", "sha256": "' + "0" * 64 + '", "size": 1}]}', None),
            ('{"version": 1, "images": [{"path": "/a", "sha256": "' + "0" * 64 + '", "size": 1, "hashed_at": "2026-01-01T00:00:00Z", "found": "x"}]}', None),
            ('{"version": 1, "images": [{"path": "/a", "sha256": "' + "0" * 64 + '", "size": 1, "hashed_at": "2026-01-01T00:00:00Z", "found": "' + "1" * 64 + '"}]}', None),
            ('{"version": 1, "images": [{"path": "/a", "sha256": "' + "0" * 64 + '", "size": 1, "hashed_at": "2026-01-01T00:00:00Z"}, {"path": "/a", "sha256": "' + "0" * 64 + '", "size": 1, "hashed_at": "2026-01-01T00:00:00Z"}]}', None),
            ('{"version": 1, "images": [' + ",".join(['{"path": "/a%d", "sha256": "%s", "size": 1, "hashed_at": "2026-01-01T00:00:00Z"}' % (i, "0" * 64) for i in range(1001)]) + ']}', None),
            (" " * ((1 << 20) + 1), None)]):
        I(f"image list damaged {n}", ["list"], imgs, proofs_prep([], raw=raw))
    I("image list record group-writable", ["list"], imgs, proofs_prep(good, [("st/image-proofs.json", 0o664)]))
    I("image list folder group-writable", ["list"], imgs, proofs_prep(good, [("st", 0o775)]))
    I("image list record is folder", ["list"], dict(imgs, **{"st/image-proofs.json/": ""}))
    I("image list record is link", ["list"], dict(imgs, **{"st/real.json": '{"version": 1, "images": []}', "st/image-proofs.json@": "real.json"}))
    I("image list state is file", ["--state-dir", "f", "--i-know", "list"], {"f": "x"}, state=False)
    I("image verify not root", ["verify"], imgs, proofs_prep(good), root=False)
    I("image verify missing", ["verify"])
    I("image verify empty", ["verify"], imgs, proofs_prep([]))
    I("image verify ok", ["verify"], imgs, proofs_prep(good))
    changed = [("a.qcow2", "1" * 64, {}), ("b.qcow2", "2" * 64, {"mtime_ns": 5}),
               ("c.qcow2", "3" * 64, {"refused_at": "2026-11-02T00:00:00Z", "found": hashlib.sha256(b"c").hexdigest()}),
               ("e.qcow2", "4" * 64, {"refused_at": "2026-11-02T00:00:00Z", "found": "5" * 64})]
    I("image verify changed", ["verify"], imgs, proofs_prep(changed))
    I("image verify every kind", ["verify"], imgs, proofs_prep(every, chm))
    I("image verify ignored", ["verify"], imgs, proofs_prep([], raw="{"))
    I("image verify log is folder", ["verify"], dict(imgs, **{"st/events.jsonl/": ""}), proofs_prep(good))
    I("image verify log appended", ["verify"], dict(imgs, **{"st/events.jsonl": '{"time":"2026-01-01T00:00:00Z","kind":"x","guest":""}\n'}),
      proofs_prep(changed))
    I("image verify state folder group-writable", ["verify"], imgs, proofs_prep(changed, [("st", 0o775)]))
    return cs


# The mount namespace doctor and setup run in: Limbo's folders and the sysusers folder replaced by the case's own (an
# empty /etc/limbo here when the host has one), so neither binary reads this computer's profiles or images; and the
# case's fakebin over /usr/bin (an overlay, nothing of the host changed), whose bwrap, pasta and nft doctor looks for
# there: the case's fakes, or whiteouts that hide the host's own. The same over /usr/share, for the UEFI firmware (LIM-54).
NSRUN = r"""#!/bin/sh
if [ -d /etc/limbo ]; then /usr/bin/mount --bind "$NS_ETC" /etc/limbo || exit 97; fi
if [ -d /var/lib/limbo ]; then /usr/bin/mount --bind "$NS_VAR" /var/lib/limbo || exit 97; fi
/usr/bin/mount --bind "$NS_SYSUSERS" /usr/lib/sysusers.d || exit 97
/usr/bin/mount -t overlay overlay -o lowerdir="$NS_SHARE:/usr/share" /usr/share || exit 97
/usr/bin/mount -t overlay overlay -o lowerdir="$NS_FAKEBIN:/usr/bin" /usr/bin || exit 97
exec "$@"
"""


def fake(name, body=""):
    """A fake program: logs its arguments to calls.log, fails with FAKE_FAIL_<name> as its exit status, and prints
    what FAKE_SAY_<name> says (stdout) and FAKE_ERR_<name> (stderr)."""
    var = name.replace("-", "_")
    return (f"#!/bin/sh\necho \"{name} $*\" >> \"$FAKE_LOG\"\n"
            f"[ -n \"$FAKE_SAY_{var}\" ] && echo \"$FAKE_SAY_{var}\"\n"
            f"[ -n \"$FAKE_ERR_{var}\" ] && echo \"$FAKE_ERR_{var}\" >&2\n" + body +
            f"exit ${{FAKE_FAIL_{var}:-0}}\n")


GETENT = fake("getent", 'for g in $FAKE_GROUPS; do [ "$g" = "$2" ] && exit 0; done\nexit 2\n')


def profile(name, image, sha=None, **over):
    m = {"name": name[:12], "os": "linux", "image": {"path": "{W}/img/" + image, "sha256": sha or hashlib.sha256(b"image\n").hexdigest()},
         "disposable": True, "access": {"user": "analyst"}, "app": {"name": "v", "exec": "true"},
         "provision": {"ssh_public_key": "ssh-ed25519 AAAAkey v@host"}}
    m.update(over)
    return json.dumps({"manifest": m, "ssh_identity": "/k", "max_seconds": 60})


def setup_cases():
    """limbo doctor and limbo setup, with fake programs only, as uid 0 in a user and mount namespace of their own."""
    cs = []
    deps = ["virsh", "qemu-img", "qemu-system-x86_64", "dnsmasq", "nft", "ssh", "xorriso"]
    admin = ["pacman", "systemctl", "systemd-sysusers", "groupadd"]
    full = {f"bin/{d}*": fake(d) for d in deps + admin}
    full["bin/getent*"] = GETENT
    # what a new Windows guest needs (LIM-54), which only the Rust limbo knows
    full.update({"bin/swtpm*": fake("swtpm"), "bin/swtpm_setup*": fake("swtpm_setup")})
    # and what some guests need (LIM-73), of which QEMU's parts are this computer's own
    full.update({"bin/waypipe*": fake("waypipe"), "bin/cryptsetup*": fake("cryptsetup")})
    libs = ("/usr/lib", "/usr/lib64", "/usr/lib/x86_64-linux-gnu")
    parts = {p: any(os.path.exists(f"{lib}/qemu/{so}") for lib in libs)
             for p, so in (("qemu-audio-spice", "audio-spice.so"), ("qemu-ui-spice-core", "ui-spice-core.so"))}
    if not all(parts.values()):
        print("QEMU's parts for SPICE are not here, and limbo setup installs them: its cases differ from Go's", file=sys.stderr)
        if REQUIRE_ALL:
            sys.exit("--require-all: audio-spice.so and ui-spice-core.so are missing (qemu-system-modules-spice)")
    only_ours = ("cryptsetup", "edk2-ovmf", "qemu-audio-spice", "qemu-ui-spice-core", "swtpm", "waypipe")
    some = {f"bin/{d}*": fake(d) for d in ["virsh", "nft", "ssh"] + admin}
    some["bin/getent*"] = GETENT
    # the wine cases' fake pasta and nft (LIM-13) and a bwrap that must never run, over /usr/bin: doctor finds all three
    sandbox = {"fakebin/bwrap*": FAKE_WINE, "fakebin/pasta@": "{W}/fakepasta", "fakepasta*": FAKE_PASTA, "fakebin/nft*": FAKE_NFT}
    # none of the three: whiteouts in fakebin hide the host's own
    no_sandbox = {"fakebin/bwrap*": None, "fakebin/pasta@": None, "fakepasta*": None, "fakebin/nft*": None,
                  "fakebin/bwrap~": "", "fakebin/pasta~": "", "fakebin/nft~": ""}
    firmware = {f"share/edk2/x64/OVMF_{f}.4m.fd": "firmware" for f in ("CODE.secboot", "VARS")}
    no_firmware = dict({k: None for k in firmware}, **{"share/edk2~": ""})
    base = {"nsrun": NSRUN, "etc/": "", "var/": "", **firmware, "sysusers/": "", "img/image.qcow2": "image\n", "img/other.qcow2": "other\n",
            **sandbox}
    profiles = {
        "etc/validation/good.json": profile("good", "image.qcow2"),
        "etc/validation/wrong-sum.json": profile("wrong-sum", "other.qcow2"),
        "etc/validation/no-image.json": profile("no-image", "gone.qcow2"),
        "etc/validation/not-disp.json": profile("not-disp", "image.qcow2", disposable=False),
        "etc/validation/windows.json": profile("windows", "image.qcow2", os="windows"),
        "etc/validation/usb.json": profile("usb", "image.qcow2", devices={"usb": ["1234:abcd"]}),
        "etc/validation/broken.json": "{",
        "etc/validation/Bad_Name.json": profile("bad", "image.qcow2"),
        "etc/validation/a-very-long-profile-name.json": profile("long", "other.qcow2"),
        "etc/validation/notes.txt": "x",
        "etc/validation/sub.json/": "",
    }
    groups = "limbo-heimdall limbo-agent limbo-users"

    def firewall_check(said, stdout):
        """LIM-76, LIM-78: what doctor says of this computer's firewall, given what the fake nft `said`: nothing at all, an empty
        ruleset, or one that drops all that comes in or all that is forwarded."""
        here = [l for l in stdout.splitlines() if l.startswith("  NOTE     host firewall ")]
        want = ["couldn't read its rules"] if said is None else []
        if "drop" in (said or ""):
            want = ["inet t in keeps guests from " + ("reaching the internet" if '"forward"' in said else "getting an address")]
        if len(here) != len(want) or any(w not in l for w, l in zip(want, here)):
            return [f"about the firewall: {here}, not {want}"]
        return []

    def windows_check(files, env):
        """LIM-54, LIM-73: a line a package among the dependencies, and what setup has pacman install. Go knows neither, so both are
        left out of the comparison."""
        here = dict(parts, **{"edk2-ovmf": "share/edk2~" not in files})
        lacks = [p for p in only_ours if not here.get(p, f"bin/{p}*" in files)]

        def check(work, stdout):
            bad = []
            if "Runtime dependencies:" in stdout:
                for p in only_ours:
                    if f"\n  {'NOTE' if p in lacks else 'ok  '}     {p} " not in stdout.split("\nSystem:")[0]:
                        bad.append(f"no line for {p}")
                if "\n  NOTE     viewer-image " not in stdout.split("\nSystem:")[0]:
                    bad.append("no line for viewer-image")
                if "bin/nft*" in files:
                    bad += firewall_check((env or {}).get("FAKE_SAY_nft"), stdout)
            log = os.path.join(work, "calls.log")
            for line in open(log).read().splitlines() if os.path.exists(log) else []:
                if line.startswith("pacman ") and [p for p in only_ours if p in line.split()] != lacks:
                    bad.append(f"{lacks} not installed: {line}")
            return bad
        return check

    ours = "|".join(only_ours + ("viewer-image",))
    windows_norm = [(rf"  (ok  |NOTE)     ({ours}) [^\n]*\n", ""), (rf" ({ours})\b", ""),
                    # the firewall of this computer (LIM-76, LIM-78), which Go's doctor does not look at
                    (r"  NOTE     host firewall [^\n]*\n", ""), (r"nft -j -t list ruleset\n", ""),
                    # nor at what happens to a guest's table (LIM-77)
                    (r"nft -c add table inet limbo_doctor [^\n]*\n", ""),
                    # doctor's flag --images (LIM-59), which Go's does not have
                    (r"  -images\n    \t[^\n]*\n", "")]

    def D(name, cmd, args, files, env=None, stdin=b"", ns=True, rs_args=None):
        e = {"PATH": "{W}/bin", "FAKE_LOG": "{W}/calls.log", "NS_ETC": "{W}/etc", "NS_VAR": "{W}/var", "NS_SHARE": "{W}/share",
             "NS_SYSUSERS": "{W}/sysusers", "NS_FAKEBIN": "{W}/fakebin", "FAKE_GROUPS": groups}
        e.update(env or {})
        cs.append({"name": name, "cmd": cmd, "args": list(args), "answers": [], "env": e, "stdin": stdin,
                   "rs_args": list(args if rs_args is None else rs_args),
                   "files": {k: v for k, v in dict(base, **files).items() if v is not None}, "nsrun": ns, "norm": windows_norm,
                   "rs_check": windows_check(files, env)})

    D("doctor all present", "doctor", [], full)
    none = '{"nftables": [{"metainfo": {"json_schema_version": 1}}%s]}'
    chain = ', {"chain": {"family": "inet", "table": "t", "name": "in", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}'
    D("doctor no firewall", "doctor", [], full, {"FAKE_SAY_nft": none % ""})
    D("doctor a firewall that drops", "doctor", [], full, {"FAKE_SAY_nft": none % chain})
    D("doctor a firewall that forwards nothing", "doctor", [], full, {"FAKE_SAY_nft": none % chain.replace('"input"', '"forward"')})
    D("doctor some missing", "doctor", [], some)
    D("doctor nothing", "doctor", [], {"bin/": ""})
    D("doctor no groups", "doctor", [], full, {"FAKE_GROUPS": "limbo-agent limbo-users"})
    D("doctor no getent", "doctor", [], {k: v for k, v in full.items() if "getent" not in k})
    # (the Rust doctor reads the base images only with --images: LIM-59)
    D("doctor profiles", "doctor", [], dict(full, **profiles), rs_args=["--images"])
    D("doctor profiles some missing", "doctor", [], dict(some, **profiles), rs_args=["--images"])
    D("doctor wine on path", "doctor", [], dict(full, **{"bin/wine*": fake("wine")}))
    D("doctor no bwrap pasta nft", "doctor", [], dict(full, **no_sandbox))
    D("doctor some missing no bwrap pasta nft", "doctor", [], dict(some, **no_sandbox))
    D("doctor wine shim link", "doctor", [], dict(full, **{"bin/wine@": "/usr/lib/limbo/bin/wine"}))
    D("doctor wine relative path", "doctor", [], dict(full, **{"bin/wine*": fake("wine")}), {"PATH": "{W}/bin:bin"})
    D("doctor args", "doctor", ["extra", "words"], full)
    D("doctor bad flag", "doctor", ["--bogus"], full)
    D("doctor help", "doctor", ["-h"], full)
    D("doctor path dir entries", "doctor", [], dict(full, **{"bin2/virsh/": ""}), {"PATH": "{W}/bin2:{W}/empty::{W}/bin"})
    D("setup not root", "setup", ["--yes"], full, ns=False)
    D("setup bad flag", "setup", ["--bogus"], full, ns=False)
    D("setup cancelled", "setup", [], full, stdin=b"no\n")
    D("setup cancelled empty", "setup", [], full, stdin=b"")
    D("setup confirmed", "setup", [], full, stdin=b"  Yes please\nmore\n")
    D("setup confirmed upper", "setup", [], full, stdin=b"Y")
    D("setup yes", "setup", ["--yes"], full)
    D("setup yes service", "setup", ["--yes", "--enable-service"], full)
    D("setup install", "setup", ["--yes"], some, {"FAKE_SAY_pacman": "installing"})
    D("setup install, firmware too", "setup", ["--yes"], dict(some, **no_firmware))
    D("doctor nothing for Windows", "doctor", [], dict(some, **no_firmware))
    D("setup install upgrade", "setup", ["-yes", "-upgrade=true", "-enable-service"], some)
    D("setup install no pacman", "setup", ["--yes"], {k: v for k, v in some.items() if "pacman" not in k})
    D("setup pacman fails", "setup", ["--yes"], some, {"FAKE_FAIL_pacman": "1", "FAKE_ERR_pacman": "error: target not found: x"})
    D("setup pacman fails then doctor", "setup", ["--yes"], some, {"FAKE_FAIL_pacman": "130"})
    D("setup groups made", "setup", ["--yes"], full, {"FAKE_GROUPS": "limbo-agent"})
    D("setup groupadd fails", "setup", ["--yes"], full, {"FAKE_GROUPS": "", "FAKE_FAIL_groupadd": "9"})
    D("setup no groupadd", "setup", ["--yes"], {k: v for k, v in full.items() if "groupadd" not in k}, {"FAKE_GROUPS": ""})
    D("setup sysusers", "setup", ["--yes"], dict(full, **{"sysusers/limbo.conf": "g limbo-agent -\n"}))
    D("setup sysusers fails", "setup", ["--yes"], dict(full, **{"sysusers/limbo.conf": "x"}), {"FAKE_FAIL_systemd_sysusers": "1"})
    D("setup systemctl fails", "setup", ["--yes"], full, {"FAKE_FAIL_systemctl": "4"})
    D("setup no systemctl", "setup", ["--yes", "--enable-service"], {k: v for k, v in full.items() if "systemctl" not in k})
    # (without the profiles whose image Go's doctor reads: setup has no --images)
    unread = ("good", "wrong-sum", "a-very-long-profile-name")
    D("setup finished with problems", "setup", ["--yes"],
      dict(full, **{k: v for k, v in profiles.items() if not k.endswith(tuple(f"/{n}.json" for n in unread))}), {"FAKE_GROUPS": ""})
    D("setup reads stdin child", "setup", ["--yes"], full, stdin=b"for the child\n")
    return cs


# The namespace the guest commands run in: as nsrun, plus a tmpfs on /run whose /run/limbo/user.sock is the case's
# scripted socket (a person's launch asks it; never the real daemon's), and with NS_USER a second user namespace that
# makes the command an ordinary user again (uid NS_USER) inside the same mounts.
NSRUN_ACT = r"""#!/bin/sh
if [ -d /etc/limbo ]; then /usr/bin/mount --bind "$NS_ETC" /etc/limbo || exit 97; fi
if [ -d /var/lib/limbo ]; then /usr/bin/mount --bind "$NS_VAR" /var/lib/limbo || exit 97; fi
if [ -n "$NS_OSREL" ]; then /usr/bin/mount --bind "$NS_OSREL" /etc/os-release || exit 97; fi
if [ -n "$NS_SYSUSB" ]; then /usr/bin/mount --bind "$NS_SYSUSB" /sys/bus/usb/devices || exit 97; fi
if [ -n "$NS_SYSPCI" ]; then /usr/bin/mount --bind "$NS_SYSPCI" /sys/bus/pci/devices || exit 97; fi
if [ -n "$NS_BOOTID" ]; then /usr/bin/mount --bind "$NS_BOOTID" /proc/sys/kernel/random/boot_id || exit 97; fi
/usr/bin/mount -t tmpfs -o mode=755 tmpfs /run || exit 97
/usr/bin/mkdir /run/limbo && /usr/bin/ln -s "$NS_SOCK" /run/limbo/user.sock || exit 97
if [ -n "$NS_USER" ]; then exec /usr/bin/unshare -U --map-user="$NS_USER" --map-group="$NS_USER" -- "$@"; fi
exec "$@"
"""


def fake2(name, body=""):
    """fake(), and FAKE_FAILON_<name>: fail (status 1, a line on stderr) when the arguments hold that text."""
    var = name.replace("-", "_")
    return fake(name, f'[ -n "$FAKE_FAILON_{var}" ] && case " $* " in *"$FAKE_FAILON_{var}"*) '
                      f'echo "{name}: failing on $FAKE_FAILON_{var}" >&2; exit 1;; esac\n' + body)


def act_cases():
    """limbo up | down | launch | export | screenshot: fake host programs only (virsh, qemu-img, nft, ufw, ssh,
    waypipe, xfreerdp3 log their arguments and never touch a guest, a firewall or a display), uid 0 in a user and mount
    namespace (or an ordinary uid inside it, NS_USER), the state folder in the case's own folder."""
    cs = []
    deps = ["qemu-system-x86_64", "dnsmasq", "xorriso"]
    progs = {f"bin/{d}*": fake2(d) for d in deps}
    progs["bin/virsh*"] = fake2("virsh", 'case "$3" in screenshot) echo "P6 fake" > "$5";; esac\n')
    progs["bin/qemu-img*"] = fake2("qemu-img", '[ "$1" = convert ] && [ -z "$FAKE_NOOUT" ] && { f=${4#*\'"filename":"\'}; echo "converted ${f%%\'"\'*}" > "$5"; }\n')
    # (without what makes a table one that lasts, LIM-77: tables.rs's tests check that)
    lasting = "-e '^destroy table inet ' -e '^  flags persist;$'"
    progs["bin/nft*"] = fake2("nft", f'[ "$1" = -f ] && /usr/bin/grep -v {lasting} >> "$FAKE_LOG"\n')
    progs["bin/ssh*"] = fake2("ssh", '[ -n "$FAKE_SLEEP_ssh" ] && exec /usr/bin/sleep "$FAKE_SLEEP_ssh"\n')
    for p in ("ufw", "waypipe", "xfreerdp3"):
        progs[f"bin/{p}*"] = fake2(p)
    img = b"QFI\xfb" + struct.pack(">I16xQ", 3, 10 << 30) + bytes(480)  # (an empty qcow2 disk: the Rust limbo looks, LIM-61)
    sha = hashlib.sha256(img).hexdigest()
    lab = mf(image={"path": "{W}/img/base.qcow2", "sha256": sha}, clipboard="text", provision={"host_key": HOST_KEY})
    base = {"nsrun": NSRUN_ACT, "etc/": "", "var/": "", "tmp/": "", "img/base.qcow2": img, "m.json": lab}
    # what differs between two runs by design: event times, the temporary known_hosts name, the image record's
    # file identity (each run's folder is made afresh) and hash time
    norm = [(r'"time":"[^"]*"', '"time":"T"'), (r"limbo-known-hosts-[0-9]+", "limbo-known-hosts-N"),
            (r'"(dev|ino|mtime_ns|ctime_ns)": ?[0-9]+', r'"\1":0'), (r'"(hashed_at|refused_at)": ?"[^"]*"', r'"\1":"T"')]
    # who runs and which networks there are, asked before each start since LIM-62 and LIM-61 (docs/RUST_PORT.md, "Changed since the
    # Go build left"): only the Rust limbo asks, and only in these words; it only asks
    # and qemu-img opens a guest's own disk and nothing else; libvirt gets as an open file what lies where others than root can change
    # it, as / is in these namespaces, and is told that nothing lies below the image (LIM-61, the same list)
    own_disk = r'json:\{"driver":"qcow2","file":\{"driver":"file","filename":"([^"]*)"\},"backing":null\} '
    # a guest that stays is asked for by name before it is defined (is it saved with its memory, and which UUID has libvirt's own
    # definition), and its definition has the UUID of its disk (LIM-60, the same list; run_one looks at the record beside the disk)
    # and ufw lets the answer to a guest's DHCP request out (LIM-79, the same list)
    rs_norm = [(r"(?m)^virsh -c qemu:///system (list|net-list --all) --name\n", ""),
               (r"(?m)^ufw (--force delete )?allow out on lb-\S+ to any port 68 proto udp( comment limbo)?\n", ""),
               (r"(?m)^virsh -c qemu:///system (list --name --inactive --with-managed-save|dumpxml --inactive limbo-lab)\n", ""),
               (r"(?m)^  <uuid>[0-9a-f-]{36}</uuid>\n", ""),
               (r"qemu-img create -u (.*[.]qcow2) 10737418240\b", r"qemu-img create \1"), ("qemu-img resize " + own_disk, r"qemu-img resize -f qcow2 \1 "),
               (r"(virsh -c qemu:///system )dom-fd-associate limbo-lab --name image --pass-fds \d+; start ", r"\1start "),
               (r'(<source file="[^"]*/img/base[.]qcow2") fdgroup="image">', r"\1>"), (r"\n *<backingStore></backingStore>", "")]

    def A(name, cmd, args, files=None, env=None, answers=(), stdin=b"", user=False, state=True, extra=None, rs_args=None, rs_check=None,
          extra_norm=()):
        e = {"PATH": "{W}/bin", "FAKE_LOG": "{W}/calls.log", "NS_ETC": "{W}/etc", "NS_VAR": "{W}/var", "NS_SOCK": "{S}",
             "TMPDIR": "{W}/tmp"}
        if user:
            e["NS_USER"] = "1000"
        e.update(env or {})
        a = (["--state-dir", "{W}/st", "--i-know"] if state else []) + list(args)
        cs.append({"name": "act " + name, "cmd": cmd, "args": a, "answers": list(answers), "env": e, "stdin": stdin,
                   "files": {**base, **(files or {}), **(extra or {})}, "nsrun": True, "pidns": True, "norm": norm + list(extra_norm), "rs_norm": rs_norm,
                   "rs_args": a[:len(a) - len(args)] + list(rs_args or args), "rs_check": rs_check})

    up = {"st/subnets.json": '{"lab": 7}'}
    # ---- up and down ----
    A("up", "up", ["m.json"], progs)
    A("up not as root", "up", ["m.json"], progs, user=True)
    A("up root without i-know", "up", ["--state-dir", "{W}/st", "m.json"], progs, state=False)
    A("up root default state", "up", ["m.json"], progs, state=False)
    A("up missing deps", "up", ["m.json"], {k: v for k, v in progs.items() if "dnsmasq" not in k and "xorriso" not in k})
    A("up no programs", "up", ["m.json"], {"bin/": ""})
    for step in ("net-define", "net-start", "define", "start"):
        A(f"up virsh {step} fails", "up", ["m.json"], progs, {"FAKE_FAILON_virsh": f" {step} "})
    A("up nft fails", "up", ["m.json"], progs, {"FAKE_FAILON_nft": "-f"})
    A("up qemu-img fails", "up", ["m.json"], progs, {"FAKE_FAILON_qemu_img": "create"})
    A("up resize", "up", ["m.json"], progs, extra={"m.json": lab.replace('"os"', '"disk_gb": 40, "os"')})
    A("up resize fails", "up", ["m.json"], progs, {"FAKE_FAILON_qemu_img": "resize"},
      extra={"m.json": lab.replace('"os"', '"disk_gb": 40, "os"')})
    A("up disposable", "up", ["m.json"], progs, extra={"m.json": lab.replace('"os"', '"disposable": true, "os"')})
    A("up wrong image", "up", ["m.json"], progs, extra={"img/base.qcow2": b"changed\n"})
    A("up no image", "up", ["m.json"], progs, extra={"m.json": lab.replace("base.qcow2", "gone.qcow2")})
    A("up held", "up", ["m.json"], dict(progs, **{"st/quarantine/q-1.json": json.dumps(dict(REC, id="q-1", status="open"))}))
    A("up corrupt hold", "up", ["m.json"], dict(progs, **{"st/quarantine/q-1.json": "{"}))
    A("up state is a file", "up", ["m.json"], dict(progs, **{"st": "x"}))
    A("up usb no policy", "up", ["m.json"], progs, extra={"m.json": lab.replace('"os"', '"disposable": true, "devices": {"usb": ["1234:abcd"]}, "os"')})
    A("up exchange not own", "up", ["m.json"], progs, extra={"m.json": lab.replace('"os"', '"exchange_dir": "/tmp/x", "exchange_writable": true, "os"')})
    A("up windows no license", "up", ["m.json"], progs, extra={"m.json": WIN})
    A("up subnets taken", "up", ["m.json"], dict(progs, **{"st/subnets.json": json.dumps({f"g{i}": i for i in range(1, 255)})}))
    A("up subnets corrupt", "up", ["m.json"], dict(progs, **{"st/subnets.json": "{"}))
    A("up twice", "up", ["m.json"], dict(progs, **up))
    A("up bad manifest", "up", ["m.json"], progs, extra={"m.json": "{"})
    A("up one arg", "up", [], progs)
    A("down", "down", ["m.json"], dict(progs, **up))
    A("down not up", "down", ["m.json"], progs)
    # (only the question who runs is answered: without that answer the Rust limbo keeps what belongs to the guest, LIM-62)
    A("down all fail", "down", ["m.json"], dict(progs, **up, **{"bin/virsh*": fake("virsh", 'case "$*" in *" list --name") exit 0 ;; esac\n')}),
      {"FAKE_FAIL_virsh": "1", "FAKE_FAIL_nft": "2", "FAKE_ERR_virsh": "error: no domain"})
    A("down disposable", "down", ["m.json"], dict(progs, **up, **{"st/lab.overlay.qcow2": "ov"}),
      extra={"m.json": lab.replace('"os"', '"disposable": true, "os"')})
    A("down missing deps", "down", ["m.json"], {"bin/virsh*": progs["bin/virsh*"]})
    A("down not as root", "down", ["m.json"], dict(progs, **up), user=True)
    A("down state unwritable", "down", ["m.json"], progs, env={"LIMBO_STATE_DIR": "/proc/x"}, state=False)
    # ---- launch, as root (the state folder's record) and as a person (user.sock) ----
    view = {"state": "running", "running": True, "address": "10.213.7.2"}
    A("launch", "launch", ["m.json"], dict(progs, **up))
    A("launch identity", "launch", ["--identity", "/k/id", "m.json"], dict(progs, **up))
    A("launch fails", "launch", ["m.json"], dict(progs, **up), {"FAKE_FAIL_waypipe": "3"})
    A("launch no waypipe", "launch", ["m.json"], {k: v for k, v in dict(progs, **up).items() if "waypipe" not in k})
    A("launch not up", "launch", ["m.json"], progs)
    A("launch held", "launch", ["m.json"], dict(progs, **up, **{"st/quarantine/q-1.json": json.dumps(dict(REC, id="q-1", status="dangerous"))}))
    A("launch closed hold", "launch", ["m.json"], dict(progs, **up, **{"st/quarantine/q-1.json": json.dumps(dict(REC, id="q-1", status="closed"))}))
    A("launch no pin", "launch", ["m.json"], dict(progs, **up), extra={"m.json": mf(image={"path": "{W}/img/base.qcow2", "sha256": sha}, clipboard="text")})
    A("launch clipboard off", "launch", ["m.json"], dict(progs, **up), extra={"m.json": lab.replace('"clipboard": "text"', '"clipboard": "off"')})
    A("launch windows", "launch", ["m.json"], dict(progs, **{"st/subnets.json": '{"win": 9}', "win.iso": "iso", "lic.txt": "key"}),
      extra={"m.json": WIN})
    winp = json.loads(WIN)
    winp["provision"] = {"host_key": WIN_HOST_KEY}
    winp = json.dumps(winp)
    A("launch windows pinned", "launch", ["m.json"], dict(progs, **{"st/subnets.json": '{"win": 9}', "win.iso": "iso", "lic.txt": "key"}),
      extra={"m.json": winp})
    A("launch windows pinned fails", "launch", ["m.json"], dict(progs, **{"st/subnets.json": '{"win": 9}', "win.iso": "iso", "lic.txt": "key"}),
      {"FAKE_FAIL_xfreerdp3": "131"}, extra={"m.json": winp})
    A("launch check windows pinned", "launch", ["--check", "m.json"], dict(progs, **{"st/subnets.json": '{"win": 9}', "win.iso": "iso", "lic.txt": "key"}),
      extra={"m.json": winp})
    A("launch windows no license", "launch", ["m.json"], dict(progs, **{"st/subnets.json": '{"win": 9}'}), extra={"m.json": WIN})
    A("launch tmp missing", "launch", ["m.json"], dict(progs, **up), {"TMPDIR": "{W}/nope"})
    A("launch tmp slash", "launch", ["m.json"], dict(progs, **up), {"TMPDIR": "{W}/tmp//"})
    A("launch tmp default", "launch", ["m.json"], dict(progs, **up), {"TMPDIR": None})
    A("launch check", "launch", ["--check", "m.json"], dict(progs, **up), {"WAYLAND_DISPLAY": "wayland-9"})
    A("launch check no display", "launch", ["--check", "m.json"], dict(progs, **up))
    A("launch check ssh fails", "launch", ["--check", "m.json"], dict(progs, **up),
      {"FAKE_FAIL_ssh": "255", "FAKE_ERR_ssh": "Host key verification failed. " + "x" * 300})
    A("launch check app missing", "launch", ["--check", "-identity", "/k", "m.json"], dict(progs, **up), {"FAKE_FAILON_ssh": "command -v"})
    A("launch check no ssh no waypipe", "launch", ["--check", "m.json"],
      {k: v for k, v in dict(progs, **up).items() if "ssh" not in k and "waypipe" not in k})
    A("launch check blank app", "launch", ["--check", "m.json"], dict(progs, **up),
      extra={"m.json": lab.replace('"exec": "wireshark"', '"exec": "  "')})
    A("launch check quoted app", "launch", ["--check", "m.json"], dict(progs, **up),
      extra={"m.json": lab.replace('"exec": "wireshark"', '"exec": "it\'s -x"')})
    A("launch check windows", "launch", ["--check", "m.json"], dict(progs, **{"st/subnets.json": '{"win": 9}', "win.iso": "iso", "lic.txt": "key"}),
      extra={"m.json": WIN})
    A("launch check ssh timeout", "launch", ["--check", "m.json"], dict(progs, **up), {"FAKE_SLEEP_ssh": "25"})
    A("launch person", "launch", ["m.json"], progs, answers=[ok(view)], user=True)
    A("launch person check", "launch", ["--check", "m.json"], progs, answers=[ok(view)], user=True)
    A("launch person no daemon", "launch", ["m.json"], progs, answers=[HANGUP], user=True)
    A("launch person refused", "launch", ["m.json"], progs, answers=[err("403 Forbidden", "not your guest")], user=True)
    A("launch person bad json", "launch", ["m.json"], progs, answers=[ok("{")], user=True)
    A("launch person wrong type", "launch", ["m.json"], progs, answers=[ok({"running": "yes"})], user=True)
    A("launch person hold wrong type", "launch", ["m.json"], progs, answers=[ok(dict(view, hold={"id": 5}))], user=True)
    A("launch person held", "launch", ["m.json"], progs, answers=[ok(dict(view, hold={"id": "q-9", "status": "open"}))], user=True)
    A("launch person empty hold", "launch", ["m.json"], progs, answers=[ok(dict(view, hold={}))], user=True)
    A("launch person null hold", "launch", ["m.json"], progs, answers=[ok(dict(view, hold=None))], user=True)
    A("launch person stopped", "launch", ["m.json"], progs, answers=[ok(dict(view, running=False))], user=True)
    A("launch person no address", "launch", ["m.json"], progs, answers=[ok(dict(view, address=""))], user=True)
    for n, addr in enumerate(["10.213.7.2", "10.213.254.2", "10.213.0.2", "10.213.255.2", "10.213.7.3", "10.214.7.2",
                              " 10. 213.\t7.2", "10.213.7.2junk", "+10.213.+7.2", "10.213.07.2", "10.213.7", "10..213.7.2",
                              "10.213.7.2\n", "10.213.\n7.2", "99999999999999999999.213.7.2", "10.213.-7.2", "x", "",
                              "10.213.\r\n7.2", "10.213.\u00a07.2", "\u20281.2.3.4"]):
        A(f"launch person address {n}", "launch", ["m.json"], progs, answers=[ok(dict(view, address=addr))], user=True)
    A("launch person not utf8 id", "launch", ["m.json"], progs, answers=[ok(dict(view, hold={"id": "q\u2028x", "status": "o"}))], user=True)
    # ---- export and screenshot ----
    out = "{W}/out/x.qcow2"
    # (a disk as qemu-img makes it, on the manifest's image: since LIM-61 the Rust limbo looks at that before qemu-img opens it)
    # (Rust gives qemu-img what lies below the disk by the manifest, and not by the disk's own header: the file that it has just checked,
    # as an open one)
    def own(work):
        below = os.path.join(work, "img/base.qcow2").encode()
        return b"QFI\xfb" + struct.pack(">IQI", 3, 104, len(below)) + bytes(84) + below
    disk = {"st/lab.disk.qcow2": own, "out/": ""}
    of = r'"driver":"qcow2","file":\{"driver":"file","filename":"%s"\}'
    norm.append((r"(?m)^(qemu-img convert -O qcow2 )json:\{" + of % "([^\"]*)" + r',"backing":\{' + of % r"/dev/fd/\d+" + r',"backing":null\}\} ', r"\1\2 "))
    A("export", "export", ["m.json", out], dict(progs, **disk), {"FAKE_SAY_virsh": "shut off"})
    # LIM-54: the machine the image was installed on goes with it, one line that Go does not have
    win = lab.replace('"linux"', '"windows"')
    said = ',\n  "machine": "uefi-tpm"\n'
    A("export uefi", "export", ["m.json", out],
      dict(progs, **disk, **{"m.json": win, "uefi.json": win.replace('"os"', '"machine": "uefi-tpm", "os"')}),
      {"FAKE_SAY_virsh": "shut off"}, rs_args=["uefi.json", out], extra_norm=[(',\n  "machine": "uefi-tpm"', "")],
      rs_check=lambda work, stdout: [] if stdout.endswith("}" + said) else [f"it does not say the machine: {stdout}"])
    A("export sudo user", "export", ["m.json", out], dict(progs, **disk), {"FAKE_SAY_virsh": "shut off", "SUDO_UID": "0", "SUDO_GID": "+0"})
    A("export running", "export", ["m.json", out], dict(progs, **disk), {"FAKE_SAY_virsh": "  running  "})
    A("export domstate fails", "export", ["m.json", out], dict(progs, **disk), {"FAKE_FAIL_virsh": "1", "FAKE_SAY_virsh": "running"})
    A("export no virsh", "export", ["m.json", out], {k: v for k, v in dict(progs, **disk).items() if "virsh" not in k})
    A("export exists", "export", ["m.json", out], dict(progs, **disk, **{"out/x.qcow2": "x"}), {"FAKE_SAY_virsh": "shut off"})
    A("export link exists", "export", ["m.json", out], dict(progs, **disk, **{"out/x.qcow2@": "nowhere"}), {"FAKE_SAY_virsh": "shut off"})
    A("export relative", "export", ["m.json", "x.qcow2"], dict(progs, **disk))
    A("export empty out", "export", ["m.json", ""], dict(progs, **disk))
    A("export no disk", "export", ["m.json", out], dict(progs, out=""), {"FAKE_SAY_virsh": "shut off"})
    A("export convert fails", "export", ["m.json", out], dict(progs, **disk), {"FAKE_SAY_virsh": "shut off", "FAKE_FAILON_qemu_img": "convert"})
    A("export convert writes nothing", "export", ["m.json", out], dict(progs, **disk), {"FAKE_SAY_virsh": "shut off", "FAKE_NOOUT": "1"})
    A("export disposable", "export", ["m.json", out], dict(progs, **{"st/lab.overlay.qcow2": own, "out/": ""}), {"FAKE_SAY_virsh": "shut off"},
      extra={"m.json": lab.replace('"os"', '"disposable": true, "os"')})
    A("export not root", "export", ["m.json", out], dict(progs, **disk), user=True)
    A("export without i-know", "export", ["--state-dir", "{W}/st", "m.json", out], dict(progs, **disk), state=False)
    A("export one arg", "export", ["m.json"], progs)
    A("export three args", "export", ["m.json", out, "x"], progs)
    A("export quoted path", "export", ["m.json", "{W}/out/a \"b\".qcow2"], dict(progs, **disk), {"FAKE_SAY_virsh": "shut off"})
    A("screenshot", "screenshot", ["m.json", "{W}/out/s.ppm"], dict(progs, **{"out/": ""}))
    A("screenshot sudo", "screenshot", ["m.json", "{W}/out/s.ppm"], dict(progs, **{"out/": ""}), {"SUDO_UID": "x", "SUDO_GID": "0"})
    A("screenshot fails", "screenshot", ["m.json", "{W}/out/s.ppm"], progs, {"FAKE_FAILON_virsh": "screenshot"})
    A("screenshot no virsh", "screenshot", ["m.json", "{W}/out/s.ppm"], {"bin/": ""})
    A("screenshot relative", "screenshot", ["m.json", "s.ppm"], progs)
    A("screenshot not root", "screenshot", ["m.json", "{W}/out/s.ppm"], progs, user=True)
    A("screenshot one arg", "screenshot", ["m.json"], progs)
    return cs


def passthrough_cases():
    """limbo passthrough status | approve | revoke | clear, as uid 0 in the act namespace with /etc/os-release, the
    host policy, the sysfs device folders (/sys/bus/usb/devices, /sys/bus/pci/devices) and the kernel's boot id
    (/proc/sys/kernel/random/boot_id, for the reboot-needed marker in the state folder) bound over by the case's own:
    neither binary sees a device of this computer. The typed answer comes from a pty (stdin must be a terminal)."""
    cs = []
    usb = {"sysusb/1-1/idVendor": "1234\n", "sysusb/1-1/idProduct": "ABCD\n", "sysusb/1-1/busnum": "77\n",
           "sysusb/1-1/devnum": "5\n", "sysusb/1-1:1.0/": "", "sysusb/2-1/idVendor": "5059\n", "sysusb/2-1/idProduct": "4040\n",
           "sysusb/2-1/busnum": "78\n", "sysusb/2-1/devnum": "9\n", "sysusb/usb1/idVendor": "1d6b\n",
           "sysusb/usb1/idProduct": "0002\n"}
    gpu = "syspci/0000:77:00.0/"
    pci = {gpu + "vendor": "0x10de\n", gpu + "class": "0x120000\n", gpu + "boot_vga": "0\n",
           gpu + "iommu_group/devices/0000:77:00.0/": "", gpu + "iommu_group/devices/0000:77:00.1/": "",
           gpu + "iommu_group/devices/0000:00:01.0/": "", gpu + "drm/card77/": "", gpu + "sound/card77/": "",
           "syspci/0000:77:00.1/class": "0x040300\n", "syspci/0000:77:00.1/iommu_group/devices/0000:77:00.0/": "",
           "syspci/0000:77:00.1/iommu_group/devices/0000:77:00.1/": "", "syspci/0000:00:01.0/class": "0x060400\n",
           "syspci/0000:78:00.0/boot_vga": "1\n", "syspci/0000:78:00.0/iommu_group/devices/0000:78:00.0/": "",
           "syspci/0000:79:00.0/iommu_group/devices/0000:79:00.0/": "", "syspci/0000:79:00.0/iommu_group/devices/0000:79:00.5/": "",
           "syspci/0000:7a:00.0/vendor": "0x1002\n"}
    policy = {"pci_allow": ["0000:77:00.0", "0000:77:00.1", "0000:78:00.0", "0000:79:00.0", "0000:7A:00.0"],
              "usb_allow": ["1234:abcd", "5059:4040", "1d6b:0002"], "usb_standing": ["5059:4040", "dead:beef", "XYZ"]}
    boot, earlier = "6f1c0a52-3c1e-4b8e-9d0a-2b7f4e5c8a11", "0b9e7d24-81f3-4c55-a6e2-93d1c4f7b260"
    base = {"nsrun": NSRUN_ACT, "etc/": "", "var/": "", "osrel": 'NAME="Labyrinth OS"\nID=labyrinth\n', **usb, **pci,
            "etc/host-policy.json": json.dumps(policy), "run/": "", "bootid": boot + "\n"}
    later = "2099-01-02T03:04:05.123456789Z"
    approval = json.dumps({"devices": ["1234:abcd", "0000:77:00.0"], "expires": later, "by": "alice"})
    norm = [(r'"time":"[^"]*"', '"time":"T"'), (r'"expires":"[^"]*"', '"expires":"T"'),
            (r"pproved until [0-9:T-]+", "pproved until D")]

    def P(name, args, files=None, env=None, stdin=b"", state=True, user=False):
        e = {"PATH": "{W}/bin", "NS_ETC": "{W}/etc", "NS_VAR": "{W}/var", "NS_SOCK": "{S}", "NS_OSREL": "{W}/osrel",
             "NS_SYSUSB": "{W}/sysusb", "NS_SYSPCI": "{W}/syspci", "NS_BOOTID": "{W}/bootid", "SUDO_USER": "", "USER": "tester",
             "TZ": "UTC"}
        if user:
            e["NS_USER"] = "1000"
        e.update(env or {})
        a = (["--state-dir", "{W}/st", "--i-know", "--run-dir", "{W}/run"] if state else []) + list(args)
        cs.append({"name": "pass " + name, "cmd": "passthrough", "args": a, "answers": [], "env": e, "stdin": stdin,
                   "files": {**base, **(files or {})}, "nsrun": True, "norm": norm})

    yes = ("pty", b"yes\n")
    P("no args", [])
    P("unknown", ["frob"])
    P("bad flag", ["--bogus", "status"])
    P("help", ["-h"])
    P("not root", ["status"], user=True)
    P("without i-know", ["--state-dir", "{W}/st", "status"], state=False)
    P("default state", ["status"], state=False)
    P("state env", ["--i-know", "status"], env={"LIMBO_STATE_DIR": "{W}/se"}, state=False)
    P("status", ["status"])
    P("status approved", ["status"], {"st/passthrough-approval.json*": approval})
    for tz in ("Europe/Berlin", "America/St_Johns", "Asia/Kathmandu", "", "Nowhere/Else"):
        P(f"status approved tz {tz}", ["status"], {"st/passthrough-approval.json*": approval}, {"TZ": tz})
    P("status approved no TZ", ["status"], {"st/passthrough-approval.json*": approval}, {"TZ": None})
    P("status expired", ["status"], {"st/passthrough-approval.json*": approval.replace("2099", "2001")})
    P("status damaged", ["status"], {"st/passthrough-approval.json*": "{"})
    P("status null devices", ["status"], {"st/passthrough-approval.json*": json.dumps({"expires": later, "by": "b"})})
    P("status approval folder", ["status"], {"st/passthrough-approval.json/": ""})
    P("status blocked", ["status"], {"run/passthrough.blocked": "x"})
    P("status default run dir", ["--state-dir", "{W}/st", "--i-know", "status"], state=False)
    P("status lykanos", ["status"], {"osrel": "ID='LykanOS'\n"})
    P("status no os id", ["status"], {"osrel": "NAME=x\n"})
    P("status no policy", ["status"], {"etc/host-policy.json": "{"})
    P("status empty standing", ["status"], {"etc/host-policy.json": json.dumps({"usb_allow": ["1234:abcd"]})})
    P("revoke", ["revoke"], {"st/passthrough-approval.json": approval}, {"SUDO_USER": "bob"})
    P("revoke none", ["revoke"])
    P("revoke empty folder", ["revoke"], {"st/passthrough-approval.json/": ""})
    P("revoke full folder", ["revoke"], {"st/passthrough-approval.json/x": "y"})
    P("revoke log unwritable", ["revoke"], {"st/events.jsonl/": ""})
    P("clear", ["clear"], {"run/passthrough.blocked": "x"})
    P("clear none", ["clear"])
    P("clear full folder", ["clear"], {"run/passthrough.blocked/x": "y"})
    # the state folder's marker: it counts in the boot it names (or when that cannot be proven otherwise)
    this = "boot_id %s\ndevice 0000:77:00.0 is bound to \"vfio-pci\" after teardown\n" % boot
    for name, body, bootid in [("this boot", this, None), ("earlier boot", this.replace(boot, earlier), None),
                               ("no boot named", "boot_id unknown\nx\n", None), ("old form", "x\n", None),
                               ("empty", "", None), ("boot id empty", this.replace(boot, earlier), ""),
                               ("boot id damaged", this.replace(boot, earlier), "not-a-boot-id\n"),
                               ("upper case", this.replace(boot, earlier.upper()), None)]:
        f = {"st/passthrough.blocked": body}
        if bootid is not None:
            f["bootid"] = bootid
        P("status state marker " + name, ["status"], f)
        P("approve state marker " + name, ["approve", "1234:abcd"], f, stdin=yes)
    P("status state marker folder", ["status"], {"st/passthrough.blocked/": ""})
    P("status both markers", ["status"], {"st/passthrough.blocked": this, "run/passthrough.blocked": "x\n"})
    P("clear state marker", ["clear"], {"st/passthrough.blocked": this})
    P("clear both markers", ["clear"], {"st/passthrough.blocked": this, "run/passthrough.blocked": "x\n"})
    P("clear state full folder", ["clear"], {"st/passthrough.blocked/x": "y", "run/passthrough.blocked": "x\n"})
    P("clear both full folders", ["clear"], {"st/passthrough.blocked/x": "y", "run/passthrough.blocked/x": "y"})
    P("clear no state", ["--state-dir", "", "--i-know", "--run-dir", "{W}/run", "clear"], {"run/passthrough.blocked": "x\n"},
      state=False)
    P("approve nothing", ["approve"], stdin=yes)
    P("approve not a terminal", ["approve", "1234:abcd"], stdin=b"yes\n")
    P("approve dev null", ["approve", "1234:abcd"], stdin=None)
    P("approve usb", ["approve", "1234:abcd"], stdin=yes)
    P("approve usb sudo user", ["approve", "1234:abcd"], {"bin/": ""}, {"SUDO_USER": "carol"}, stdin=yes)
    P("approve usb no", ["approve", "1234:abcd"], stdin=("pty", b"no\n"))
    P("approve usb YES", ["approve", "1234:abcd"], stdin=("pty", b"  YES  \n"))
    P("approve usb spaces", ["approve", "1234:abcd"], stdin=("pty", b"\t yes \n"))
    P("approve two usb flags after", ["approve", "1234:abcd", "5059:4040", "--minutes", "90"], stdin=yes)
    P("approve gpu", ["approve", "0000:77:00.0", "0000:77:00.1"], stdin=yes)
    P("approve gpu and usb", ["--minutes=5", "approve", "0000:77:00.0", "0000:77:00.1", "1234:abcd"], stdin=yes)
    P("approve gpu one function", ["approve", "0000:77:00.0"], stdin=yes)
    for m in ("0", "-5", "120", "121", "1099511627776", "153722867280912930", "0x10", "x"):
        P(f"approve minutes {m}", ["approve", "--minutes", m, "1234:abcd"], stdin=yes)
    P("approve blocked", ["approve", "1234:abcd"], {"run/passthrough.blocked": "x"}, stdin=yes)
    P("approve not listed", ["approve", "0000:01:00.0"], stdin=yes)
    P("approve usb upper", ["approve", "1234:ABCD"], stdin=yes)
    P("approve usb not listed", ["approve", "aaaa:bbbb"], stdin=yes)
    P("approve usb unplugged", ["approve", "1d6b:0003"], {"etc/host-policy.json": json.dumps({"usb_allow": ["1d6b:0003"]})}, stdin=yes)
    P("approve usb hub", ["approve", "1d6b:0002"], stdin=yes)
    P("approve usb driver busy", ["approve", "1234:abcd"], {"sysusb/1-1:1.0/driver@": "/sys/bus/usb/drivers/usbhid"}, stdin=yes)
    P("approve usb driver usbfs", ["approve", "1234:abcd"], {"sysusb/1-1:1.0/driver@": "/sys/bus/usb/drivers/usbfs"}, stdin=yes)
    P("approve mixed busy", ["approve", "0000:77:00.0", "0000:77:00.1", "1234:abcd"], {"sysusb/1-1:1.0/driver@": "/x/cdc_acm"}, stdin=yes)
    P("approve boot vga", ["approve", "0000:78:00.0"], stdin=yes)
    P("approve shared group", ["approve", "0000:79:00.0"], stdin=yes)
    P("approve no group", ["approve", "0000:7a:00.0"], stdin=yes)
    P("approve gone", ["approve", "0000:7b:00.0"], {"etc/host-policy.json": json.dumps({"pci_allow": ["0000:7b:00.0"]})}, stdin=yes)
    P("approve lykanos", ["approve", "1234:abcd"], {"osrel": "ID=lykanos\n"}, stdin=yes)
    P("approve other os", ["approve", "1234:abcd"], {"osrel": "ID=arch\n"}, stdin=yes)
    P("approve no policy", ["approve", "1234:abcd"], {"etc/host-policy.json": "[]"}, stdin=yes)
    P("approve replaces", ["approve", "5059:4040"], {"st/passthrough-approval.json": approval}, stdin=yes)
    P("approve state unwritable", ["approve", "1234:abcd"], {"st/passthrough-approval.json.tmp/": ""}, stdin=yes)
    P("approve no state", ["--state-dir", "", "--i-know", "--run-dir", "{W}/run", "approve", "1234:abcd"], stdin=yes, state=False)
    return cs


# The made-up host limbo wine runs on: Limbo's fakes over /usr/bin (bwrap, wine, wineserver; an overlay, nothing of the
# host changed), a /dev holding only the usual nodes and made-up graphics nodes (each /dev/null bound over a name), a
# made-up /sys and /opt, a /tmp of its own whose X11 socket folder is the case's, and an /etc of the case's own (its
# accounts, its /etc entries; ld.so.cache from the host so programs still load). With NS_USER, an ordinary uid again.
NSRUN_WINE = r"""#!/bin/sh
W="$NS_W"
B="${W%/*}"
# the binary under test, reachable at one path once /tmp is the namespace's own
/usr/bin/touch "$B/limbo-under-test" && /usr/bin/mount --bind "$1" "$B/limbo-under-test" || exit 97
shift
set -- "$B/limbo-under-test" "$@"
/usr/bin/mount -t overlay overlay -o lowerdir="$W/fakebin:/usr/bin" /usr/bin || exit 97
for n in null zero full random urandom tty; do /usr/bin/mount --bind /dev/$n "$W/dev/$n" || exit 97; done
for n in $NS_CHARDEVS; do /usr/bin/mount --bind /dev/null "$W/dev/$n" || exit 97; done
/usr/bin/mount --rbind "$W/dev" /dev || exit 97
/usr/bin/mount --rbind "$W/sys" /sys || exit 97
if [ -d /opt ]; then /usr/bin/mount --rbind "$W/opt" /opt || exit 97; fi
/usr/bin/mount --bind /etc "$W/realetc" || exit 97
/usr/bin/mount --rbind "$B" /mnt || exit 97
/usr/bin/mount -t tmpfs -o mode=1777 tmpfs /tmp || exit 97
/usr/bin/mkdir -p "$B" /tmp/.X11-unix || exit 97
/usr/bin/mount --rbind /mnt "$B" || exit 97
/usr/bin/mount --bind "$W/x11" /tmp/.X11-unix || exit 97
/usr/bin/mount --rbind "$W/etc" /etc || exit 97
cd "$W/$NS_CWD" || exit 97
if [ -n "$NS_PWD" ]; then export PWD="$NS_PWD"; fi
if [ -n "$NS_USER" ]; then exec /usr/bin/unshare -U --map-user="$NS_USER" --map-group="$NS_USER" -- "$@"; fi
exec "$@"
"""

# The fake bwrap: logs its arguments, the environment it was given and the data files on its descriptors, then acts
# as the sandbox would by what the case's fake.ctl says (the started byte on descriptor 4, the prefix made, output,
# Wine's trace lines, the program's changes to its prefix (a script of the case's, RUN_SCRIPT), an exit status, a stop
# request sent to limbo and the answer read from descriptor 3). It never starts anything. A data file is read through
# /proc/self/fd: dash (Debian's sh) takes only one digit in a redirection, and the user-mode networks' sandboxes have a
# tenth descriptor.
FAKE_BWRAP = r"""#!/bin/sh
L={W}/calls.log
[ -f {W}/fake.ctl ] && . {W}/fake.ctl
step=run
case "$*" in *"wineboot --init"*) step=create;; *"winecfg -v"*) step=windows;; esac
{
  echo "== bwrap ($step)"
  for a in "$@"; do printf ' [%s]\n' "$a"; done
  echo " env:"
  /usr/bin/env | /usr/bin/sort | /usr/bin/grep -v -e '^PWD=' -e '^SHLVL=' -e '^_=' -e '^OLDPWD=' | /usr/bin/sed 's/^/  /'
  prev=
  for a in "$@"; do
    if [ "$prev" = --ro-bind-data ]; then echo " fd $a:"; /usr/bin/od -An -tx1 "/proc/self/fd/$a"; fi
    prev=$a
  done
} >> "$L"
if [ "$NOSTART" = "$step" ]; then echo "bwrap: Creating new namespace failed: Operation not permitted" >&2; exit ${NOSTART_EXIT:-1}; fi
printf x >&4
exec 4>&-
for last in "$@"; do :; done
if [ "${STOP_STEP:-run}" = "$step" ]; then
  if [ -n "$STOP" ]; then kill -$STOP $PPID; read -r line <&3; echo " stop pipe: $line" >> "$L"; exit ${STOP_EXIT:-0}; fi
  if [ -n "$STOP2" ]; then kill -$STOP2 $PPID; /usr/bin/sleep 0.5; kill -$STOP2 $PPID; exec /usr/bin/sleep 20; fi
  if [ -n "$STOP_IGNORE" ]; then kill -TERM $PPID; exec /usr/bin/sleep 20; fi
fi
case $step in
create)
  if [ -n "$CREATE_FAIL" ]; then echo "wine: could not load kernel32.dll, status c0000135" >&2; exit $CREATE_FAIL; fi
  printf '#arch=%s\n' "$WINEARCH" > "$WINEPREFIX/system.reg"
  echo "wineboot: prefix made, winecfg -v $last";;
windows)
  if [ -n "$WINDOWS_FAIL" ]; then exit $WINDOWS_FAIL; fi
  echo "winecfg -v $last";;
run)
  if [ -n "$RUN_SCRIPT" ]; then /usr/bin/sh "$RUN_SCRIPT"; fi
  if [ -n "$RUN_OUT" ]; then echo "$RUN_OUT"; fi
  if [ -n "$RUN_ERR" ]; then echo "$RUN_ERR" >&2; fi
  if [ -n "$RUN_TRACE" ]; then
    printf '1234.567:0020:0024:trace:loaddll:build_module Loaded L"C:\\\\windows\\\\system32\\\\kernel32.dll"\nthe program says hello\n0024:err:ole:CoGetClassObject class not registered\n0028:trace:winsock:connect x\n' >&2
  fi
  if [ -n "$RUN_STDIN" ]; then echo " stdin:" >> "$L"; /usr/bin/cat >> "$L"; fi
  exit ${RUN_EXIT:-0};;
esac
"""

FAKE_WINE = "#!/bin/sh\necho \"$0 must never run here: $*\" >> {W}/calls.log\nexit 99\n"

# LIM-13's user-mode networks: a fake pasta and nft that only write down what they were given (the filter on standard
# input) into net.log, which Go never makes; nothing is connected anywhere. /usr/bin/pasta is a link to the fake, not the
# fake itself: where AppArmor has a profile for pasta (Ubuntu, with passt installed) it attaches to whatever runs from
# that path and would not let the shell read a script there; through the link, the file that runs is the case's own.
FAKE_PASTA = "#!/bin/sh\necho \"pasta $*\" >> {W}/net.log\nexit 0\n"
FAKE_NFT = "#!/bin/sh\necho \"nft $*\" >> {W}/net.log\n/usr/bin/cat >> {W}/net.log\nexit 0\n"


def xauth_entry(family, addr, num, name, data):
    b = family.to_bytes(2, "big")
    for f in (addr, num, name, data):
        b += len(f).to_bytes(2, "big") + f
    return b


def wine_cases():
    """limbo wine on a made-up host (NSRUN_WINE): --dry-run first, then runs with the fake bwrap; as an ordinary user
    (uid 1000 in a nested user namespace) unless the case is about root."""
    cs = []
    pw = "root:x:0:0:root:/root:/bin/sh\nada:x:1000:1000:Ada,,,:/home/ada:/bin/sh\nnobody:x:65534:65534::/:/bin/false\n"
    gr = "root:x:0:\nada:x:1000:\nnobody:x:65534:\n"
    xa = (xauth_entry(256, b"fakehost", b"5", b"MIT-MAGIC-COOKIE-1", b"0123456789abcdef")
          + xauth_entry(256, b"fakehost", b"0", b"MIT-MAGIC-COOKIE-1", b"other display")
          + xauth_entry(0, b"\x7f\x00\x00\x01", b"5", b"MIT-MAGIC-COOKIE-1", b"over the network"))
    drm = "sys/devices/pci0000:00/0000:00:02.0/drm/"
    base = {
        "nsrun": NSRUN_WINE, "fakebin/bwrap*": FAKE_BWRAP, "fakebin/wine*": FAKE_WINE, "fakebin/wineserver*": FAKE_WINE,
        "fakebin/pasta@": "{W}/fakepasta", "fakepasta*": FAKE_PASTA, "fakebin/nft*": FAKE_NFT,
        **{f"dev/{n}": "" for n in ("null", "zero", "full", "random", "urandom", "tty", "nvidia0", "nvidiactl",
                                    "nvidia-modeset", "nvidia-uvm", "ntsync", "nvidiafoo")},
        "dev/fd@": "/proc/self/fd", "dev/dri/card1": "", "dev/dri/renderD128": "", "dev/dri/by-path/": "", "dev/nvidia-caps/": "",
        "sys/class/drm/card1@": "../../devices/pci0000:00/0000:00:02.0/drm/card1",
        "sys/class/drm/renderD128@": "../../devices/pci0000:00/0000:00:02.0/drm/renderD128",
        drm + "card1/": "", drm + "renderD128/": "", "sys/devices/system/cpu/": "", "sys/dev/char/": "",
        "sys/module/nvidia/": "", "sys/module/nvidia_drm/": "", "opt/fakegpu/lib/": "",
        "etc/passwd": pw, "etc/group": gr, "etc/ld.so.cache@": "{W}/realetc/ld.so.cache",
        # the host's alternatives (Debian's /usr/bin links through them), for the fakes' own commands
        "etc/alternatives@": "{W}/realetc/alternatives",
        "etc/localtime@": "/usr/share/zoneinfo/UTC", "etc/fonts/": "", "etc/ssl/": "", "etc/nsswitch.conf": "", "etc/pulse/": "",
        "etc/alsa/": "", "etc/vulkan/icd.d/fake.json": json.dumps({"ICD": {"library_path": "/opt/fakegpu/lib/libfake.so"}}),
        "etc/vulkan/icd.d/other.json": '{"ICD":{"library_path":"libnvidia.so.0"}}', "etc/resolv.conf": "", "etc/hosts": "",
        "realetc/": "", "x11/X5=": "", "xdg/wayland-1=": "", "xdg/pulse/native=": "", "xdg/pipewire-0=": "",
        "home/.Xauthority": xa, "home/.config/pulse/cookie": b"\x01\x02cookie",
        "games/prog.exe": b"MZ a made-up program\n", "games/sub/": "", "data/file.txt": "x\n", "fake.ctl": "",
    }
    # what differs between two runs by design: times, run folders' names, the lock's pid, durations
    norm = [(r'"time":"[^"]*"', '"time":"T"'), (r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", "RUNID"),
            (r'"(started|ended|updated)": ?"[^"]*"', r'"\1":"T"'), (r'"seconds":"[^"]*"', '"seconds":"S"'),
            (r"\A[0-9]+\n\Z", "PID\n")]
    pfx = "home/.local/share/limbo/wine/"

    def Wc(name, args, files=None, env=None, stdin=b"", user=True, cwd="", ctl="", prep=None, dry=False, rs_extra=(),
           rs_check=None, extra_norm=()):
        e = {"PATH": "/usr/bin", "HOME": "{W}/home", "USER": "ada", "XDG_RUNTIME_DIR": "{W}/xdg", "WAYLAND_DISPLAY": "wayland-1",
             "DISPLAY": ":5", "NS_W": "{W}", "NS_CWD": cwd, "NS_CHARDEVS": "nvidia0 nvidiactl nvidia-modeset nvidia-uvm ntsync",
             "DXVK_HUD": "fps", "GITHUB_TOKEN": "not-for-the-sandbox", "WINEDEBUG": "-all"}
        if user:
            e["NS_USER"] = "1000"
        e.update(env or {})
        f = {**base, **(files or {})}
        if ctl:
            f["fake.ctl"] = ctl
        a = (["--dry-run"] if dry else ["--state-dir", "{W}/st"]) + list(args)
        c = {"name": "wine " + name, "cmd": "wine", "args": a, "answers": [], "env": e, "stdin": stdin,
             "files": {k: v for k, v in f.items() if v is not None}, "nsrun": True, "norm": norm + list(extra_norm), "prep": prep}
        if rs_extra:
            # an option the Go build never had: the Rust limbo alone gets it, and everything else must stay Go's
            c["rs_args"] = a[:len(a) - len(args)] + list(rs_extra) + list(args)
            c["rs_check"] = rs_check
        cs.append(c)

    def D(name, args, files=None, env=None, **k):
        Wc("dry " + name, args, files, env, dry=True, **k)

    prof = "home/.config/limbo/wine/"
    # ---- the dry run: the sandbox, the steps, every refusal before a run ----
    D("default", ["--", "notepad.exe"])
    D("as root", ["--", "notepad.exe"], user=False)
    D("no program", [])
    D("program and args", ["--share", "{W}/games", "--", "{W}/games/prog.exe", "a", "b c", "it's", ""])
    D("relative share and program", ["--share", "games", "--", "games/prog.exe"])
    D("program outside", ["--", "{W}/games/prog.exe"])
    D("program missing outside", ["--", "{W}/games/missing.exe"])
    D("network headless", ["--network", "--headless", "--", "x"])
    D("no gpu no x11", ["--no-gpu", "--no-x11", "--no-audio", "--", "x"])
    D("no display", ["--no-display", "--", "x"])
    D("env", ["--env", "DXVK_ASYNC=1", "--env", "LD_PRELOAD=/usr/lib/x.so", "--env", "EMPTY=", "--", "x"])
    D("env reserved", ["--env", "WINEPREFIX=/x", "--", "x"])
    D("env not a pair", ["--env", "NOEQUALS", "--", "x"])
    D("windows arch", ["--windows", "win7", "--arch", "win32", "--", "x"])
    D("windows bad", ["--windows", "win12", "--", "x"])
    D("arch bad", ["--arch", "arm64", "--", "x"])
    D("prefix bad", ["--prefix", "Bad", "--", "x"])
    D("prefix", ["--prefix", "game", "--", "x"])
    D("trace", ["--trace", "--", "x"])
    D("shares", ["--share", "{W}/games", "--share-rw", "{W}/data", "--share", "{W}/games/sub", "--", "x"])
    D("share twice", ["--share", "{W}/games", "--share-rw", "{W}/games", "--", "x"])
    D("share home", ["--share", "{W}/home", "--", "x"])
    D("share ssh", ["--share", "{W}/home/.ssh", "--", "x"], {"home/.ssh/": ""})
    D("share missing", ["--share", "{W}/nothing", "--", "x"])
    D("share dev", ["--share", "/dev/dri", "--", "x"])
    D("profile", ["--prefix", "game", "--", "x"], {prof + "game.json": json.dumps(
        {"share": ["~/../games"], "share_rw": ["{W}/data"], "env": {"DXVK_HUD": "full", "MANGOHUD": "1"}, "network": "host",
         "gpu": False, "windows": "win81", "trace": True})})
    D("profile program", ["--prefix", "game"], {prof + "game.json": json.dumps(
        {"share": ["{W}/games"], "program": "{W}/games/prog.exe", "args": ["-x", "y z"]})})
    D("profile program null args", ["--prefix", "game"], {prof + "game.json": '{"program":"notepad"}'})
    D("profile broken", ["--prefix", "game", "--", "x"], {prof + "game.json": "{"})
    D("profile unknown field", ["--prefix", "game", "--", "x"], {prof + "game.json": '{"netwrk":"host"}'})
    D("profile relative share", ["--prefix", "game", "--", "x"], {prof + "game.json": '{"share":["games"]}'})
    D("profile writable by others", ["--prefix", "game", "--", "x"], {prof + "game.json": "{}"},
      prep=lambda w: os.chmod(os.path.join(w, prof, "game.json"), 0o666))
    D("profile flags cannot widen", ["--prefix", "game", "--", "x"], {prof + "game.json": '{"display":false,"audio":false,"x11":false}'})
    D("prefix exists", ["--windows", "win11", "--", "x"], {pfx + "default/system.reg": "#arch=win64\n"})
    D("prefix exists no windows", ["--", "x"], {pfx + "default/system.reg": "#arch=win64\n"})
    D("prefix being made", ["--", "x"], {pfx + "default/system.reg": "#arch=win64\n", pfx + ".default.creating": ""})
    D("no display host", ["--", "x"], env={"DISPLAY": None, "WAYLAND_DISPLAY": None})
    D("wayland absolute", ["--", "x"], env={"WAYLAND_DISPLAY": "{W}/xdg/wayland-1", "XDG_RUNTIME_DIR": "relative"})
    D("display variants unix", ["--", "x"], env={"DISPLAY": "unix:5.0"})
    D("display over network", ["--", "x"], env={"DISPLAY": "fakehost:5"})
    D("display no socket", ["--", "x"], env={"DISPLAY": ":7"})
    D("xauthority env", ["--", "x"], {"xa2": xauth_entry(65535, b"", b"", b"M", b"wild")}, env={"XAUTHORITY": "{W}/xa2"})
    D("xauthority missing", ["--", "x"], env={"XAUTHORITY": "{W}/nothing"})
    D("pulse server env", ["--", "x"], {"cookie2": b"c2"}, env={"PULSE_SERVER": "unix:{W}/xdg/pulse/native", "PULSE_COOKIE": "{W}/cookie2"})
    D("pulse server elsewhere", ["--", "x"], env={"PULSE_SERVER": "tcp:fakehost:4713"})
    D("pipewire only", ["--", "x"], {"xdg/pulse/native=": None})
    D("no runtime dir", ["--", "x"], env={"XDG_RUNTIME_DIR": None})
    D("no gpu host", ["--", "x"], {"dev/dri/card1": None, "dev/dri/renderD128": None, "sys/module/nvidia/": None,
                                   "sys/module/nvidia_drm/": None}, env={"NS_CHARDEVS": ""})
    D("no dri folder", ["--", "x"], {"dev/dri/card1": None, "dev/dri/renderD128": None, "dev/dri/by-path/": None})
    D("etc variants", ["--network", "--", "x"], {"etc/localtime@": None, "etc/localtime": "TZif", "etc/ssl/": None,
                                                 "etc/gai.conf": "", "etc/services": "", "etc/vulkan/icd.d/fake.json": "["})
    D("localtime relative link", ["--", "x"], {"etc/localtime@": "../usr/share/zoneinfo/UTC"})
    D("localtime outside usr", ["--", "x"], {"etc/localtime@": "/opt/zone"})
    D("no localtime", ["--", "x"], {"etc/localtime@": None})
    D("root dirs", ["--", "x"], user=False, env={"USER": "root"})
    D("no account", ["--", "x"], {"etc/passwd": "root:x:0:0::/root:/bin/sh\n"}, env={"USER": None})
    D("account from env", ["--", "x"], {"etc/passwd": "root:x:0:0::/root:/bin/sh\n"}, env={"USER": "zed"})
    D("home relative", ["--", "x"], env={"HOME": "rel"})
    D("no home", ["--", "x"], {"etc/passwd": "root:x:0:0::/root:/bin/sh\n"}, env={"HOME": None})
    D("group missing", ["--", "x"], {"etc/group": "root:x:0:\n"})
    D("passwd odd lines", ["--", "x"], {"etc/passwd": "# comment\n  \n+ada:x:1000:1000::/x:/bin/sh\nada:x:x:1000::/y:/bin/sh\n"
                                                      "  bea:x:1000:1000:B:/home/bea:/bin/sh  \r\n"})
    D("xdg dirs", ["--", "x"], env={"XDG_DATA_HOME": "{W}/xdgdata", "XDG_CACHE_HOME": "relative", "XDG_CONFIG_HOME": "{W}/cfg/"})
    D("cwd in share", ["--share", "{W}/games", "--", "x"], cwd="games")
    D("cwd pwd link", ["--share", "{W}/games", "--", "x"], {"gameslink@": "games"}, cwd="games", env={"NS_PWD": "{W}/gameslink"})
    D("cwd pwd wrong", ["--", "x"], cwd="games", env={"NS_PWD": "{W}/data"})
    D("shim default", ["--shim", "--", "x"])
    D("shim prefix", ["--shim", "--", "x"], env={"WINEPREFIX": "{W}/home/.local/share/limbo/wine/steam"})
    D("shim elsewhere", ["--shim", "--", "x"], env={"WINEPREFIX": "{W}/home/.wine"})
    D("shim with prefix", ["--shim", "--prefix", "x", "--", "x"])
    D("shim no program", ["--shim"])
    D("bad flag", ["--bogus"])
    D("help", ["-h"])
    D("flag value missing", ["--share"])
    D("flags after program", ["--", "x", "--network"])
    D("no dashes", ["notepad", "--network"])

    # ---- runs with the fake bwrap ----
    made = {pfx + "default/system.reg": "#arch=win64\n",
            pfx + ".default.json": '{"arch":"win64","windows":"win10","updated":"2026-11-08T10:00:00Z"}\n'}
    Wc("first run", ["--", "notepad.exe", "/x"])
    Wc("exit status", ["--", "x"], made, ctl="RUN_EXIT=3\n")
    Wc("output and stdin", ["--", "x"], made, stdin=b"typed in\n", ctl="RUN_OUT='to stdout'\nRUN_ERR='to stderr'\nRUN_STDIN=1\n")
    Wc("existing prefix", ["--", "x"], made)
    Wc("windows changed", ["--windows", "win7", "--", "x"], made)
    Wc("windows same", ["--windows", "win10", "--", "x"], made)
    Wc("windows no record", ["--windows", "win7", "--", "x"], {pfx + "default/system.reg": "#arch=win64\n"})
    Wc("windows step fails", ["--windows", "win7", "--", "x"], made, ctl="WINDOWS_FAIL=2\n")
    Wc("create fails", ["--", "x"], ctl="CREATE_FAIL=5\n")
    Wc("create fails win32", ["--arch", "win32", "--", "x"], ctl="CREATE_FAIL=1\n")
    Wc("create win32", ["--arch", "win32", "--windows", "winxp", "--", "x"])
    Wc("arch mismatch", ["--arch", "win32", "--", "x"], made)
    Wc("arch unknown in prefix", ["--arch", "win32", "--", "x"], {pfx + "default/system.reg": "no arch line\n"})
    Wc("being made again", ["--", "x"], {**made, pfx + ".default.creating": ""})
    Wc("not started", ["--", "x"], made, ctl="NOSTART=run\n")
    Wc("not started status", ["--", "x"], made, ctl="NOSTART=run\nNOSTART_EXIT=8\n")
    Wc("create not started", ["--", "x"], ctl="NOSTART=create\n")
    Wc("windows not started", ["--windows", "win7", "--", "x"], made, ctl="NOSTART=windows\n")
    Wc("trace", ["--trace", "--", "x"], made, ctl="RUN_TRACE=1\n")
    Wc("trace untraced", ["--", "x"], made, ctl="RUN_TRACE=1\n")
    Wc("stop term", ["--", "x"], made, ctl="STOP=TERM\nSTOP_EXIT=0\n")
    Wc("stop int", ["--", "x"], made, ctl="STOP=INT\nSTOP_EXIT=130\n")
    Wc("stop hup", ["--", "x"], made, ctl="STOP=HUP\n")
    Wc("stop twice kills", ["--", "x"], made, ctl="STOP2=INT\n")
    Wc("stop while making", ["--", "x"], ctl="STOP=TERM\nSTOP_STEP=create\nSTOP_EXIT=0\n")
    Wc("stop ignored", ["--", "x"], made, ctl="STOP_IGNORE=1\n")
    Wc("as root", ["--", "x"], user=False)
    Wc("no bwrap", ["--", "x"], {"fakebin/bwrap*": None, "fakebin/bwrap": "not executable\n"})
    Wc("no wine", ["--", "x"], {"fakebin/wine*": None, "fakebin/wine": "not executable\n"})
    Wc("bwrap without interpreter", ["--", "x"], {"fakebin/bwrap*": "echo not a script\n"})
    Wc("prefix busy", ["--", "x"], made, prep=hold_lock(pfx + ".default.lock", b"4242\n"))
    Wc("state unwritable", ["--state-dir", "{W}/stfile", "--", "x"], {"stfile": "a file"})
    Wc("default state", ["--", "x"], made)
    Wc("state from env", ["--", "x"], made, env={"LIMBO_STATE_DIR": "{W}/st-env"})
    Wc("share refused", ["--share", "{W}/home/.ssh", "--", "x"], {"home/.ssh/": ""})
    # (the event holds the beginning of the error, and LIM-82's wording ends elsewhere)
    Wc("program outside", ["--", "{W}/games/prog.exe"], extra_norm=[(r'(so Wine can\'t find it\. Share its folder read-only)[^"\n]*"', r'\1"')])
    Wc("shim refused", ["--shim", "--", "x"], env={"WINEPREFIX": "/elsewhere/.wine"})
    Wc("shim", ["--shim", "--", "x", "y"], made)
    Wc("shim named prefix", ["--shim", "--", "x"], env={"WINEPREFIX": "{W}/home/.local/share/limbo/wine/steam"})
    Wc("profile refused", ["--prefix", "game", "--", "x"], {prof + "game.json": '{"network":"internet-only"}'})
    Wc("profile program", ["--prefix", "game"], {prof + "game.json": json.dumps(
        {"share": ["{W}/games"], "program": "{W}/games/prog.exe", "args": ["-x", "y z"], "env": {"DXVK_ASYNC": "1"}})})
    Wc("hashed program", ["--share", "{W}/games", "--share-rw", "{W}/data", "--", "{W}/games/prog.exe", "arg"], made)
    Wc("cwd in share", ["--share", "{W}/games", "--", "x"], made, cwd="games")
    Wc("program in drive c", ["--", "C:\\Program Files\\App\\app.exe"],
       {**made, pfx + "default/drive_c/Program Files/App/app.exe": b"MZ app\n"})
    Wc("event log full", ["--", "x"], {"st/events.jsonl@": "/dev/full"})
    Wc("prefix is a link", ["--", "x"], {pfx + "default@": "{W}/data"})
    Wc("prefix root is a file", ["--", "x"], {"home/.local/share/limbo/wine": "x"})
    Wc("cache is a link", ["--", "x"], {"home/.cache/limbo/wine@": "{W}/data"})
    # older run folders, named as runs are (pruneRuns takes them) but with a suffix the RUNID normalisation leaves alone, so
    # each one is compared by name rather than folded into the new run's RUNID
    Wc("run folders pruned", ["--", "x"], {**made, **{f"st/wine-runs/2026010{i}T000000Z-old0000{i}/run.json": "{}" for i in range(3)}})

    # ---- --evidence (LIM-13, 2026-12-01; docs/RUST_PORT.md "Changed since the Go build left") ----
    # The Go build never had it, so the Rust limbo alone gets --evidence and Go runs the same case without it: with the
    # record's evidence summary, wine.start's evidence=on and the dry run's line taken out of both outputs (Go writes
    # none of them) and evidence.json left out of the files, everything must be Go's; evidence_check reads what the Rust
    # run wrote. The fake sandbox's run changes the prefix by the case's change.sh, the same for both.
    ev_norm = [(r',\n  "evidence": \{[^}]*\}', ""), (r'"evidence":"on",', ""), (r"# evidence: [^\n]*\n", "")]
    hive = "WINE REGISTRY Version 2\n;; All keys relative to \\\\{root}\n\n#arch=win64\n\n{keys}"
    sys_before = hive.format(root="Machine", keys='[Software\\\\Wine] 1700000000\n#time=1da0000000000000\n"Version"="win10"\n')
    sys_after = sys_before + ('\n[System\\\\CurrentControlSet\\\\Services\\\\Updater] 1700000999\n'
                              '"ImagePath"=str(2):"C:\\\\users\\\\ada\\\\dropped\\\\tool.exe"\n"Start"=dword:00000002\n')
    run_key = "[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1700000000\n"
    user_before = hive.format(root="User\\\\S-1-5-21-0-0-0-1000",
                              keys=run_key + '"Keep"="C:\\\\keep.exe"\n\n[Software\\\\Old] 1700000000\n"x"="y"\n')
    user_after = hive.format(root="User\\\\S-1-5-21-0-0-0-1000",
                             keys=run_key + '"Keep"="C:\\\\keep.exe"\n"Updater"="C:\\\\dropped\\\\tool.exe"\n')
    ev_prefix = {pfx + ".default.json": made[pfx + ".default.json"], pfx + "default/system.reg": sys_before,
                 pfx + "default/user.reg": user_before, pfx + "default/userdef.reg": "WINE REGISTRY Version 2\n",
                 pfx + "default/dosdevices/c:@": "../drive_c", pfx + "default/drive_c/old.txt": "old\n",
                 pfx + "default/drive_c/keep.txt": "keep\n", "sys-after.reg": sys_after, "user-after.reg": user_after,
                 "change.sh": ('P="$WINEPREFIX"\n/usr/bin/mkdir -p "$P/drive_c/dropped"\n'
                               "printf 'MZ dropped\\n' > \"$P/drive_c/dropped/tool.exe\"\n"
                               '/usr/bin/rm "$P/drive_c/old.txt"\nprintf \'kept, and longer\\n\' > "$P/drive_c/keep.txt"\n'
                               '/usr/bin/ln -s /home "$P/drive_c/homelink"\n'
                               '/usr/bin/cp {W}/sys-after.reg "$P/system.reg"\n/usr/bin/cp {W}/user-after.reg "$P/user.reg"\n')}
    changed_ctl = "RUN_SCRIPT={W}/change.sh\n"
    D("evidence", ["--", "x"], rs_extra=["--evidence"], extra_norm=ev_norm,
      rs_check=evidence_check(dry="# evidence: the prefix's files and registry before and after the run"))
    Wc("evidence", ["--", "x"], ev_prefix, ctl=changed_ctl, rs_extra=["--evidence"], extra_norm=ev_norm, rs_check=evidence_check(
        added=[("drive_c/dropped", "folder", None), ("drive_c/dropped/tool.exe", "file", hashlib.sha256(b"MZ dropped\n").hexdigest()),
               ("drive_c/homelink", "link", "/home")],
        removed=["drive_c/old.txt"], changed=["drive_c/keep.txt", "system.reg", "user.reg"],
        keys_added=[("system.reg", "System\\CurrentControlSet\\Services\\Updater")], keys_removed=[("user.reg", "Software\\Old")],
        values=[("system.reg", "System\\CurrentControlSet\\Services\\Updater", "ImagePath", "added",
                 'str(2):"C:\\\\users\\\\ada\\\\dropped\\\\tool.exe"'),
                ("system.reg", "System\\CurrentControlSet\\Services\\Updater", "Start", "added", "dword:00000002"),
                ("user.reg", "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Updater", "added", '"C:\\\\dropped\\\\tool.exe"')]))
    Wc("evidence nothing changed", ["--", "x"], ev_prefix, rs_extra=["--evidence"], extra_norm=ev_norm, rs_check=evidence_check())
    Wc("evidence sandbox not started", ["--", "x"], ev_prefix, ctl="NOSTART=run\n" + changed_ctl, rs_extra=["--evidence"],
       extra_norm=ev_norm, rs_check=evidence_check())
    Wc("evidence stopped", ["--", "x"], ev_prefix, ctl="STOP=TERM\nSTOP_EXIT=0\n", rs_extra=["--evidence"], extra_norm=ev_norm,
       rs_check=evidence_check())
    Wc("evidence prefix made", ["--", "x"], {"change.sh": ev_prefix["change.sh"].replace("/usr/bin/rm ", "/usr/bin/rm -f "),
                                            "sys-after.reg": sys_after, "user-after.reg": user_after},
       ctl=changed_ctl, rs_extra=["--evidence"], extra_norm=ev_norm, rs_check=evidence_check(
           added=[("drive_c", "folder", None), ("drive_c/dropped", "folder", None),
                  ("drive_c/dropped/tool.exe", "file", hashlib.sha256(b"MZ dropped\n").hexdigest()),
                  ("drive_c/homelink", "link", "/home"), ("drive_c/keep.txt", "file", hashlib.sha256(b"kept, and longer\n").hexdigest()),
                  ("user.reg", "file", hashlib.sha256(user_after.encode()).hexdigest())],
           changed=["system.reg"], keys_added=None, values=None, hives={"user.reg": "made during the run"}))
    Wc("evidence setup fails", ["--", "x"], ctl="CREATE_FAIL=5\n", rs_extra=["--evidence"], extra_norm=ev_norm,
       rs_check=evidence_check(none=True))

    # ---- --internet and --allow (LIM-13, 2026-12-02; docs/RUST_PORT.md "Changed since the Go build left") ----
    # Go never had them, so the Rust limbo alone gets the option and Go runs the same case with no network: with the
    # network's name, the namespace options (Go's --unshare-net, the Rust --uid/--gid), the Rust sandbox's own resolv.conf
    # and hosts (its last two data files), the dry run's filter and pasta lines, wine.start's allow and the record's allow
    # taken out of both outputs, everything must be Go's; net_check reads what the Rust limbo gave the fake pasta and nft
    # (net.log) and wrote. Only addresses, never names: a name would be looked up on this computer's resolver.
    hexs = lambda b: " ".join("%02x" % c for c in b[:16])
    net_norm = [(r"# network (internet|allow): the sandbox's own network[^\n]*\n(#   [^\n]*\n)*# pasta: [^\n]*\n", ""),
                (r"# network (internet|allow);", "# network none;"), (r"--unshare-net \\\n", ""), (r"--[ug]id \d+ \\\n", ""),
                (r"--ro-bind-data \d+ /etc/(resolv\.conf|hosts) \\\n", ""),
                (r"# descriptor \d+ becomes /etc/(resolv\.conf|hosts):\n(#   [^\n]*\n)*", ""),
                (r" \[--unshare-net\]\n", ""), (r" \[--[ug]id\]\n \[\d+\]\n", ""),
                (r" \[--ro-bind-data\]\n \[\d+\]\n \[/etc/(resolv\.conf|hosts)\]\n", ""),
                (r" fd \d+:\n (%s|%s|%s)[^\n]*\n( [0-9a-f]{2}( [0-9a-f]{2})*\n)*" % (
                    hexs(b"nameserver 10.0.2.3\n"), hexs(b"# no name server: "), hexs(b"127.0.0.1\tlocalhost\n")), ""),
                (r'"network":( ?)"(internet|allow)"', r'"network":\1"none"'), (r'"allow":"[^"]*",', ""),
                (r'(?s)\n    "allow": \[.*?\n    \],', "")]
    D("internet", ["--", "x"], rs_extra=["--internet"], extra_norm=net_norm,
      rs_check=net_check(dry=["# network internet: the sandbox's own network through pasta", "#       ip daddr 10.0.0.0/8 drop",
                              "--tcp-ns none --udp-ns none", "--dns-forward 10.0.2.3", "--uid 1000 \\\n--gid 1000 \\\n",
                              "# descriptor 9 becomes /etc/resolv.conf:\n#   nameserver 10.0.2.3\n"]))
    D("allow", ["--", "x"], rs_extra=["--allow", "updates.example.com:443,198.51.100.7"], extra_norm=net_norm,
      rs_check=net_check(dry=["#       # updates.example.com:443: its addresses, resolved when the run starts",
                              "#       ip daddr 198.51.100.7 accept", "#   # no name server"]))
    Wc("internet", ["--", "x"], made, rs_extra=["--internet"], extra_norm=net_norm, rs_check=net_check(
        network="internet", runs=1, rules=["policy drop;", "ip daddr 10.0.2.3 udp dport 53 accept", "ip daddr 172.16.0.0/12 drop",
                                           "ip daddr 100.64.0.0/10 drop", "meta nfproto ipv4 accept"],
        pasta=["--tcp-ports none --udp-ports none --tcp-ns none --udp-ns none", "--no-map-gw", "--dns-forward 10.0.2.3"]))
    Wc("allow", ["--", "x"], made, rs_extra=["--allow", "198.51.100.7:443", "--allow", "203.0.113.9"], extra_norm=net_norm,
       rs_check=net_check(network="allow", runs=1, allow={"198.51.100.7:443": ["198.51.100.7"], "203.0.113.9": ["203.0.113.9"]},
                          rules=["ip daddr 198.51.100.7 tcp dport 443 accept", "ip daddr 198.51.100.7 udp dport 443 accept",
                                 "ip daddr 203.0.113.9 accept"], no_rules=["dport 53", "nfproto ipv4 accept"],
                          pasta=["--tcp-ns none"], no_pasta=["--dns-forward"]))
    Wc("internet prefix made", ["--", "x"], rs_extra=["--internet"], extra_norm=net_norm,
       rs_check=net_check(network="internet", runs=2, rules=["policy drop;"]))
    return cs


def net_check(dry=None, network=None, runs=0, rules=(), no_rules=(), pasta=(), no_pasta=(), allow=None):
    """What the Rust limbo's --internet or --allow must have done: the dry run's lines, or the filters given to nft and
    the options given to pasta (net.log, one of each a sandbox), the record's network and allow list and wine.start's.
    Returns the problems."""
    def check(work, stdout):
        if dry is not None:
            return [f"the dry run does not say {d!r}" for d in dry if d not in stdout]
        bad = []
        log = open(os.path.join(work, "net.log")).read() if os.path.exists(os.path.join(work, "net.log")) else ""
        nfts, pastas = log.count("nft -f -\n"), [line for line in log.splitlines() if line.startswith("pasta ")]
        if nfts != runs or len(pastas) != runs:
            bad.append(f"{nfts} filters and {len(pastas)} pastas for {runs} sandboxes: {log}")
        bad += [f"the filter lacks {r!r}" for r in rules if r not in log]
        bad += [f"the filter has {r!r}" for r in no_rules if r in log]
        bad += [f"pasta lacks {p!r}: {pastas}" for p in pasta if not all(p in x for x in pastas)]
        bad += [f"pasta has {p!r}: {pastas}" for p in no_pasta if any(p in x for x in pastas)]
        run = sorted(os.listdir(os.path.join(work, "st", "wine-runs")))[-1]
        rec = json.load(open(os.path.join(work, "st", "wine-runs", run, "run.json")))
        got = rec["allowed"].get("network"), {a["entry"]: a["addresses"] for a in rec["allowed"].get("allow", [])} or None
        if got != (network, allow):
            bad.append(f"run.json allowed: {got} (want {(network, allow)})")
        starts = [json.loads(line)["detail"] for line in open(os.path.join(work, "st", "events.jsonl")) if '"wine.start"' in line]
        want = [(network, ",".join(allow) if allow else None)]
        if [(d.get("network"), d.get("allow")) for d in starts] != want:
            bad.append(f"wine.start: {starts} (want {want})")
        return bad
    return check


def evidence_check(dry=None, none=False, added=(), removed=(), changed=(), keys_added=(), keys_removed=(), values=(), hives=None):
    """What the Rust limbo's --evidence must have written: the dry run's line, or the run's evidence.json (each list as
    given, in order; None: not checked), the record's summary and wine.start's evidence=on. Returns the problems."""
    def check(work, stdout):
        bad = []
        if dry is not None:
            return [] if dry in stdout else [f"the dry run does not say {dry!r}"]
        runs = sorted(os.listdir(os.path.join(work, "st", "wine-runs")))
        run = os.path.join(work, "st", "wine-runs", runs[-1])
        rec = json.load(open(os.path.join(run, "run.json")))
        evf = os.path.join(run, "evidence.json")
        if none:
            return [f"evidence written though the run never started: {os.listdir(run)}"] if os.path.exists(evf) or "evidence" in rec else []
        ev = json.load(open(evf))
        if ev.get("label") != "untrusted":
            bad.append(f"label {ev.get('label')!r}")
        f, reg = ev["files"], ev["registry"]
        got = {"added": [(e["path"], e["kind"], e.get("sha256") or e.get("target")) for e in f["added"]["list"]],
               "removed": [e["path"] for e in f["removed"]["list"]], "changed": [e["path"] for e in f["changed"]["list"]],
               "keys_added": [(e["hive"], e["key"]) for e in reg["keys_added"]["list"]],
               "keys_removed": [(e["hive"], e["key"]) for e in reg["keys_removed"]["list"]],
               "values": [(e["hive"], e["key"], e["name"], e["change"], e.get("value")) for e in reg["values_changed"]["list"]]}
        want = {"added": added, "removed": removed, "changed": changed, "keys_added": keys_added, "keys_removed": keys_removed,
                "values": values}
        for k, w in want.items():
            if w is not None and got[k] != [tuple(x) if isinstance(x, (list, tuple)) else x for x in w]:
                bad.append(f"{k}: {got[k]} (want {list(w)})")
        states = {h["file"]: h.get("note", h["state"]) for h in reg["hives"]}
        for h, note in (hives or {}).items():
            if states.get(h) != note:
                bad.append(f"hive {h}: {states.get(h)!r} (want {note!r})")
        if not f["compared"] or any(h["state"] == "not compared" for h in reg["hives"]):
            bad.append(f"not compared: {f.get('note')} {reg['hives']}")
        s = rec.get("evidence", {})
        counts = {"file": evf, "files_added": f["added"]["count"], "files_removed": f["removed"]["count"],
                  "files_changed": f["changed"]["count"], "keys_added": reg["keys_added"]["count"],
                  "keys_removed": reg["keys_removed"]["count"], "values_changed": reg["values_changed"]["count"]}
        if s != counts:
            bad.append(f"run.json's evidence {s} (want {counts})")
        starts = [json.loads(line) for line in open(os.path.join(work, "st", "events.jsonl")) if '"wine.start"' in line]
        if [x["detail"].get("evidence") for x in starts] != ["on"]:
            bad.append(f"wine.start: {starts}")
        return bad
    return check


_held = []


def hold_lock(rel, body):
    """A prep that holds the prefix's lock as another limbo wine would (flock, its pid written), for both runs."""
    def prep(work):
        import fcntl
        p = os.path.join(work, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        f = open(p, "wb")
        f.write(body)
        f.flush()
        fcntl.flock(f, fcntl.LOCK_EX)
        while _held:
            _held.pop().close()
        _held.append(f)
    return prep


class Server:
    """The scripted socket: records requests, answers from the case's list in order."""

    def __init__(self, path, answers):
        self.path = path
        self.answers = list(answers)
        self.requests = []
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(16)
        self.stop = False
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        conn.settimeout(10)
        buf = b""
        try:
            while True:
                while b"\r\n\r\n" not in buf:
                    d = conn.recv(65536)
                    if not d:
                        return
                    buf += d
                head, buf = buf.split(b"\r\n\r\n", 1)
                lines = head.split(b"\r\n")
                method, target, version = (lines[0].split(b" ", 2) + [b"", b""])[:3]
                hdrs = {}
                names = []
                for ln in lines[1:]:
                    k, _, v = ln.partition(b":")
                    k = k.decode("latin-1").strip().lower()
                    hdrs.setdefault(k, v.strip().decode("latin-1"))
                    names.append(k)
                n = int(hdrs.get("content-length", "0") or 0)
                while len(buf) < n:
                    d = conn.recv(65536)
                    if not d:
                        break
                    buf += d
                body, buf = buf[:n], buf[n:]
                self.requests.append({
                    "method": method.decode("latin-1"), "target": target.decode("latin-1"), "version": version.decode("latin-1"),
                    "host": hdrs.get("host"), "content-length": hdrs.get("content-length"), "referer": hdrs.get("referer"),
                    "transfer-encoding": hdrs.get("transfer-encoding"), "authorization": hdrs.get("authorization"),
                    "other headers": sorted(set(names) - {"host", "content-length", "referer", "transfer-encoding", "authorization",
                                                          "user-agent", "accept-encoding"}),
                    "body": body.decode("utf-8", "backslashreplace"),
                })
                a = self.answers.pop(0) if self.answers else resp("no answer scripted", "599 Script Ended")
                if a == HANGUP:
                    return
                conn.sendall(a)
                # one answer per connection (resp() says `Connection: close`): the client opens a new one
                return
        except OSError:
            return
        finally:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()

    def close(self):
        self.stop = True
        self.sock.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass


# limbo net watch in a user and network namespace of its own (root there, nobody outside; loopback only): the real nft
# loads log rules for Limbo's NFLOG group, the command starts, then the case's traffic goes out on loopback and is
# logged to it with guests' prefixes. Never the host's network or the daemon's group.
NSRUN_NET = r"""#!/bin/sh
/usr/bin/ip link set lo up || exit 97
if [ -n "$NS_RULES" ]; then "$NS_NFT" -f "$NS_RULES" || exit 97; fi
"$@" &
pid=$!
/usr/bin/sleep 1
if [ -n "$NS_TRAFFIC" ]; then "$NS_PY" -I "$NS_TRAFFIC" || exit 97; fi
if [ -n "$NS_KILL" ]; then /usr/bin/sleep 0.5; kill -s "$NS_KILL" "$pid" 2>/dev/null || echo "nsrun: ended before the signal" >&2; fi
wait "$pid"
"""

NET_RULES = """table inet difftest {
  chain out {
    type filter hook output priority 0; policy accept;
    udp dport 9 log prefix "limbo:office:h" group 7213
    udp dport 10 log prefix "limbo:office:d" group 7213
    udp dport 11 log prefix "limbo:web:a" group 7213
    tcp dport 12 log prefix "limbo:web:d" group 7213
    udp dport 13 log prefix "other:x:a" group 7213
    udp dport 14 log prefix "limbo:v6:a" group 7213
  }
}
"""

NET_TRAFFIC = """import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for port in (9, 10, 11, 13):
    for host in ("127.0.0.1", "127.0.0.2", "127.0.0.3"):
        for _ in range(3):
            s.sendto(b"x", (host, port))
for host in ("127.0.0.1", "127.0.0.4"):
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t.settimeout(0.2)
    try:
        t.connect((host, 12))
    except OSError:
        pass
    t.close()
for i in range(25):
    s.sendto(b"x", ("127.0.1.%d" % (i + 1), 10))
s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s6.sendto(b"x", ("::1", 14))
"""


def net_cases():
    """limbo net watch: argument errors as anyone; binding the group without the right to (an ordinary user); then in a
    user and network namespace with real nft rules and loopback traffic: the events, a time limit, SIGTERM and SIGINT,
    a limit that wraps. Times in the lines are normalised (the time now)."""
    cs = []
    nft = next((p for p in ("/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft") if os.access(p, os.X_OK)), None)
    # nft's log statement needs the nft_log module, which a user namespace cannot load (CI loads it; rust.yml)
    logs = nft is not None and subprocess.run(["unshare", "-rn", nft, "-f", "-"], input=NET_RULES.encode(),
                                              capture_output=True).returncode == 0
    if not logs and REQUIRE_ALL:
        sys.exit("--require-all: nft cannot load log rules in a user and network namespace (nft_log loaded?)")
    if not logs:
        print("nft cannot load log rules here (no nft, or no nft_log module): the net watch cases run with no packets",
              file=sys.stderr)

    def N(name, args, ns=True, traffic=True, kill="", rules=True):
        rules, traffic = rules and logs, traffic and logs
        e = {}
        files = {}
        if ns:
            files = {"nsrun": NSRUN_NET, "rules.nft": NET_RULES, "traffic.py": NET_TRAFFIC}
            e = {"NS_NFT": nft or "/nonexistent/nft", "NS_PY": sys.executable,
                 "NS_RULES": "{W}/rules.nft" if rules else "", "NS_TRAFFIC": "{W}/traffic.py" if traffic else "",
                 "NS_KILL": kill}
        cs.append({"name": "net " + name, "cmd": "net", "args": list(args), "answers": [], "env": e, "stdin": b"",
                   "files": files, "netns": ns, "norm": [(r'"time":"[^"]*"', '"time":"T"')]})

    N("no args", [], ns=False)
    N("unknown", ["frob"], ns=False)
    N("two words", ["watch", "now"], ns=False)
    N("bad seconds", ["watch", "--seconds", "x"], ns=False)
    N("help", ["-h"], ns=False)
    N("unknown flag", ["--frob", "watch"], ns=False)
    N("not root", ["watch", "--seconds", "1"], ns=False)
    N("watch", ["watch", "--seconds", "3"])
    N("watch seconds first", ["--seconds=3", "watch"])
    N("watch quiet", ["watch", "--seconds", "2"], traffic=False)
    N("watch no rules", ["watch", "--seconds", "2"], rules=False)
    N("watch sigterm", ["watch"], kill="TERM")
    N("watch sigint", ["watch", "--seconds", "0"], kill="INT")
    N("watch negative seconds", ["watch", "--seconds", "-5"], kill="TERM")
    N("watch seconds wrap", ["watch", "--seconds", "9223372036854775807"], kill="TERM")
    N("watch seconds wrap 2", ["watch", "--seconds", "9300000000"], kill="TERM")
    return cs


# limbo capture: the made-up USB devices bound over /sys/bus/usb/devices, a /dev of the namespace's own (the usual nodes
# and an empty file at each /dev/usbmonN of NS_USBMON), and usbmon_fake (rust/limbo/examples/usbmon_fake.rs) answering
# the one ioctl that reads usbmon from the case's script; every other call reaches the kernel. Never a device of this
# computer, never the real usbmon.
NSRUN_CAP = r"""#!/bin/sh
/usr/bin/mount --bind "$NS_SYSUSB" /sys/bus/usb/devices || exit 97
/usr/bin/mount -t tmpfs -o mode=755 tmpfs /run || exit 97
/usr/bin/mkdir /run/dev || exit 97
for n in null zero full random urandom; do /usr/bin/touch /run/dev/$n && /usr/bin/mount --bind /dev/$n /run/dev/$n || exit 97; done
for n in $NS_USBMON; do /usr/bin/touch /run/dev/usbmon$n || exit 97; done
/usr/bin/mount --rbind /run/dev /dev || exit 97
if [ -n "$NS_USER" ]; then exec /usr/bin/unshare -U --map-user="$NS_USER" --map-group="$NS_USER" -- "$@"; fi
if [ -n "$NS_FAKE" ]; then exec "$NS_FAKE" "$NS_SCRIPT" "$NS_LOG" -- "$@"; fi
exec "$@"
"""

USBMON_FAKE = None  # set by main: the usbmon_fake binary
REQUIRE_ALL = False  # set by main: --require-all


def mon_hdr(bus, dev, sec=1700000000, usec=250000, cap=0, urb=None, typ=b"S", ep=0x81, id=0x1234):
    """struct mon_bin_hdr (64 bytes) as hex."""
    import struct
    h = struct.pack("<QcBBBHcc", id, typ, 3, ep, dev, bus, b"-", b"<") + struct.pack("<qiiII", sec, usec, 0, cap if urb is None else urb, cap)
    h += b"\0" * 8 + struct.pack("<iiII", 0, 0, 0, 0)
    assert len(h) == 64
    return h.hex()


def capture_cases():
    """limbo capture: every refusal before a recording (arguments, root, the manifest, the output, --seconds, the device
    not plugged in or twice, two buses, no usbmon and the modprobe it runs, an output that exists), then recordings from
    a script: the device's events and another device's on the same bus (never written), empty, short and oversized data,
    a header claiming more than was captured, times before 1970 and with negative microseconds, EINTR and EAGAIN, an
    error mid-way, SIGINT and SIGTERM, the hand-over to SUDO_UID. The pcap files are compared byte for byte (hashed)."""
    cs = []
    usb = {"sysusb/1-1/idVendor": "1234\n", "sysusb/1-1/idProduct": "ABCD\n", "sysusb/1-1/busnum": "77\n",
           "sysusb/1-1/devnum": "5\n", "sysusb/1-1:1.0/": "", "sysusb/2-1/idVendor": "5059\n", "sysusb/2-1/idProduct": "4040\n",
           "sysusb/2-1/busnum": "78\n", "sysusb/2-1/devnum": "9\n", "sysusb/3-1/idVendor": "5059\n",
           "sysusb/3-1/idProduct": "4041\n", "sysusb/3-1/busnum": "77\n", "sysusb/3-1/devnum": "6\n",
           "sysusb/usb1/idVendor": "1d6b\n", "sysusb/usb1/idProduct": "0002\n", "sysusb/usb1/busnum": "+77\n",
           "sysusb/usb1/devnum": "x\n"}
    one = mf(disposable=True, devices={"usb": ["1234:abcd"]})

    def K(name, args, files=None, env=None, script=None, usbmon="77", fake=True, user=False):
        e = {"PATH": "{W}/bin", "NS_SYSUSB": "{W}/sysusb", "NS_USBMON": usbmon, "SUDO_UID": "", "SUDO_GID": "",
             "FAKE_LOG": "{W}/calls.log"}
        f = {"nsrun": NSRUN_CAP, "m.json": one, "bin/modprobe*": fake_mod, **usb, **(files or {})}
        if script is not None:
            f["usbmon.script"] = script
        if fake and USBMON_FAKE:
            e.update({"NS_FAKE": USBMON_FAKE, "NS_SCRIPT": "{W}/usbmon.script", "NS_LOG": "{W}/usbmon.log"})
            f.setdefault("usbmon.script", "")
        if user:
            e["NS_USER"] = "1000"
        e.update(env or {})
        cs.append({"name": "capture " + name, "cmd": "capture", "args": list(args), "answers": [], "env": e,
                   "stdin": b"", "files": f, "nsrun": True})

    fake_mod = fake("modprobe")
    out = "{W}/out.pcap"
    K("no manifest", [])
    K("one arg", ["m.json"])
    K("three args", ["m.json", out, "x"])
    K("missing manifest", ["nope.json", out])
    K("not root", ["m.json", out], user=True)
    K("no usb", ["n.json", out], {"n.json": mf()})
    K("relative output", ["m.json", "out.pcap"])
    K("empty output", ["m.json", ""])
    for sec in ("0", "3601", "-1", "x", "1e3"):
        K(f"seconds {sec}", ["--seconds", sec, "m.json", out])
    K("not plugged in", ["n.json", out], {"n.json": mf(disposable=True, devices={"usb": ["dead:beef"]})})
    K("plugged in twice", ["m.json", out], {"sysusb/4-1/idVendor": "1234\n", "sysusb/4-1/idProduct": "abcd\n",
                                             "sysusb/4-1/busnum": "79\n", "sysusb/4-1/devnum": "2\n"})
    K("twice but one unreadable", ["--seconds", "1", "m.json", out], {"sysusb/4-1/idVendor": "1234\n", "sysusb/4-1/idProduct": "abcd\n",
                                                    "sysusb/4-1/busnum": "79\n", "sysusb/4-1/devnum": "two\n"})
    K("two buses", ["n.json", out], {"n.json": mf(disposable=True, devices={"usb": ["1234:abcd", "5059:4040"]})})
    K("no usbmon", ["--seconds", "1", "m.json", out], usbmon="")
    K("no usbmon modprobe fails", ["--seconds", "1", "m.json", out], env={"FAKE_FAIL_modprobe": "1"}, usbmon="")
    K("output exists", ["m.json", out], {"out.pcap": "old"})
    K("output folder missing", ["m.json", "{W}/no/out.pcap"])
    if not USBMON_FAKE:
        print("no usbmon_fake (cargo build --release --example usbmon_fake): the capture recordings are left out", file=sys.stderr)
        return cs
    K("quiet", ["--seconds", "1", "m.json", out])
    ev = lambda *a, **k: "event " + mon_hdr(*a, **k)
    K("events", ["--seconds", "1", "m.json", out], script="\n".join([
        ev(77, 5, cap=8) + " 0102030405060708", ev(77, 6, cap=4) + " deadbeef", ev(78, 5, cap=2) + " 0a0b",
        ev(77, 5, typ=b"C") + " -", ev(77, 5, cap=3, urb=64) + " 616263", ev(77, 5, sec=-5, usec=-1, cap=1) + " ff",
        ev(77, 5, usec=2500000, cap=0) + " -", "errno 4", "errno 11", ev(77, 5, cap=70000) + " " + "ab" * 70000,
        ev(77, 5, cap=10) + " " + "cd" * 4, ev(77, 5, sec=1 << 40, cap=1) + " 01"]) + "\n")
    K("two devices one bus", ["--seconds", "1", "n.json", out],
      {"n.json": mf(disposable=True, devices={"usb": ["1234:abcd", "5059:4041"]})},
      script="\n".join([ev(77, 5, cap=1) + " 01", ev(77, 6, cap=1) + " 02", ev(77, 7, cap=1) + " 03"]) + "\n")
    K("error mid-way", ["--seconds", "1", "m.json", out], script=ev(77, 5, cap=1) + " 01\nerrno 5\n" + ev(77, 5, cap=1) + " 02\n")
    K("no such device", ["--seconds", "1", "m.json", out], script="errno 19\n")
    K("sigint", ["--seconds", "30", "m.json", out], script=ev(77, 5, cap=1) + " 01\nsignal 2\n")
    K("sigterm", ["--seconds", "30", "m.json", out], script=ev(77, 5, cap=1) + " 01\nsignal 15\n")
    K("sudo user", ["--seconds", "1", "m.json", out], env={"SUDO_UID": "0", "SUDO_GID": "0"})
    K("sudo user unmapped", ["--seconds", "1", "m.json", out], env={"SUDO_UID": "1000", "SUDO_GID": "1000"})
    return cs


def make_files(work, files):
    for name, content in files.items():
        p = os.path.join(work, name.rstrip("/@*=~"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if name.endswith("/"):
            os.makedirs(p, exist_ok=True)
        elif name.endswith("~"):
            # an overlay whiteout (a 0/0 character device, which an ordinary user may make): hides the lower layers' file
            os.mknod(p, stat.S_IFCHR, os.makedev(0, 0))
        elif name.endswith("@"):
            os.symlink(content.replace("{W}", work), p)
        elif name.endswith("="):
            # a unix socket nobody listens on (Probe only looks at the file's type)
            sk = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sk.bind(p)
            sk.close()
        elif isinstance(content, bytes) or callable(content):
            with open(p, "wb") as f:
                f.write(content(work) if callable(content) else content)
        else:
            with open(p, "w") as f:
                f.write(content.replace("{W}", work))
        if name.endswith("*"):
            os.chmod(p, 0o755)


# What Limbo changed on purpose after the Go build left (docs/RUST_PORT.md "Changed since the Go build left"; the same
# list as rust/limbo/tests/common/mod.rs INTENDED): the Go limbo's text on the left is read as the right in both outputs.
INTENDED = [
    # no guest has a channel for a guest agent (LIM-68, 2026-12-29)
    ('    <channel type="unix">\n      <target type="virtio" name="org.qemu.guest_agent.0"></target>\n    </channel>\n', ""),
    # network mode sinkhole (2026-11-18, docs/SINKHOLE.md)
    ("must be none, allowlist or internet-only", "must be none, allowlist, internet-only or sinkhole"),
    ("none, internet-only, or allowlist with at least one", "none, internet-only, sinkhole, or allowlist with at least one"),
    ("--network none|internet-only|allowlist ", "--network none|internet-only|sinkhole|allowlist "),
    ("set (root): none, internet-only, or allowlist (with --allow)", "set (root): none, internet-only, sinkhole, or allowlist (with --allow)"),
    ("use a sealed profile with allow_sample (no network,", "use a sealed profile with allow_sample (network none or sinkhole,"),
    # limbo report --plain (LIM-23, 2026-11-25, docs/RUST_PORT.md): the report's flag list names it
    ("    \twrite to this file instead of stdout\n  -since string", "    \twrite to this file instead of stdout\n  -plain\n    \tthe timeline in plain words, one sentence an event\n  -since string"),
    # limbo analyze --pcap (LIM-57, 2026-12-29, docs/RUST_PORT.md): the command's usage and flag list name it
    ("limbo analyze [--profile P] [--timeout S] [--json] FILE", "limbo analyze [--profile P] [--timeout S] [--json] [--pcap OUT] FILE"),
    ("print the whole result as JSON\n  -profile string",
     "print the whole result as JSON\n  -pcap string\n    \tkeep the guest's network traffic in this new file, for Wireshark\n  -profile string"),
    # limbo settings defaults (LIM-22 and YGG-139, 2026-11-25, docs/RUST_PORT.md): the settings command's usage names it
    ("limbo settings password on|off (root)\n", "limbo settings password on|off (root) | limbo settings defaults CPUS MEMORY_MB (root)\n"),
    # limbo instance snapshots (LIM-21, 2026-12-01, docs/RUST_PORT.md): the instance command's usage and its --yes name them
    ("| free-space NAME [--yes] | add MANIFEST",
     "| free-space NAME [--yes] | snapshots NAME | snapshot NAME | restore NAME ID [--yes] | forget-snapshot NAME ID [--yes] | add MANIFEST"),
    ("free-space: do not ask", "free-space, restore, forget-snapshot: do not ask"),
    # limbo instance set --color (LIM-74, 2026-12-30, docs/RUST_PORT.md): the flag list names it (the usage with the next one)
    ("set: off|text\n  -cpus", "set: off|text\n  -color string\n    \tset (root): the frame of its windows on the desktop: blue, teal, green, yellow, orange, red, pink, purple, or auto (goes by the name)\n  -cpus"),
    # limbo instance set --start-snapshots (LIM-56, 2026-12-28, docs/RUST_PORT.md): the instance command's usage and flag list name it
    ("--allow A:tcp:443,...] | free-space NAME", "--allow A:tcp:443,...] [--start-snapshots off|1-5] [--color COLOR|auto] | free-space NAME"),
    ('user.sock otherwise (default "/run/limbo/user.sock")\n  -yes\n    \tfree-space',
     'user.sock otherwise (default "/run/limbo/user.sock")\n  -start-snapshots string\n    \tset: a snapshot before each start, and how many of '
     "these are kept (1 to 5), or off; those taken by hand always stay\n  -yes\n    \tfree-space"),
    # limbo instance start --no-network (LIM-37, 2026-12-02, docs/RUST_PORT.md): the instance command's usage and flag list name it
    ("| start NAME | stop NAME |", "| start NAME [--no-network] | stop NAME |"),
    ("(with --allow); from the guest's next start\n  -owner string",
     "(with --allow); from the guest's next start\n  -no-network\n    \tstart: this start only, with no network at all (a member of "
     "limbo-users needs no password for it, unless the guest gets devices or a shared folder it can write to)\n  -owner string"),
    # limbo instance open and shortcut (LIM-45, 2026-12-13, docs/RUST_PORT.md): the instance command's usage and flag list name them
    ("limbo instance list | show NAME | start NAME",
     "limbo instance list | show NAME | open NAME | shortcut NAME [--label TEXT] [--remove] | start NAME"),
    ("(grows only)\n  -json\n    \tprint the server's JSON answer\n  -memory-mb int\n",
     "(grows only)\n  -json\n    \tprint the server's JSON answer\n  -label string\n    \tshortcut: its name in the app list (default: Windows for a Windows "
     "guest, else the instance's name)\n  -memory-mb int\n"),
    ("(default: the sudo user)\n  -shared-folder string\n",
     "(default: the sudo user)\n  -remove\n    \tshortcut: delete it instead\n  -shared-folder string\n"),
    # limbo wine --evidence (LIM-13, 2026-12-01, docs/RUST_PORT.md): the wine command's flag list names it
    ("in the program's environment (repeatable)\n  -headless\n",
     "in the program's environment (repeatable)\n  -evidence\n    \trecord what the program changed in its prefix (files added, removed, "
     "changed; registry keys and values) in the run's folder\n  -headless\n"),
    # limbo wine --internet and --allow (LIM-13, 2026-12-02, docs/RUST_PORT.md): the flag list names them, and the network
    # errors name the four modes (a profile's and the sandbox's; raw on the terminal, escaped in the event log)
    ("(Windows programs with Wine, inside a sandbox)\n  -arch string\n",
     "(Windows programs with Wine, inside a sandbox)\n  -allow value\n    \tHOST[:PORT],... a network of the sandbox's own through pasta that reaches only these (repeatable)\n  -arch string\n"),
    ("    \tno display and no sound: console programs in the background\n  -network\n",
     "    \tno display and no sound: console programs in the background\n  -internet\n    \ta network of the sandbox's own through pasta: the internet, not this computer's networks or its local services\n  -network\n"),
    ('network must be "none" or "host" (finer network rules are not built yet)', 'network must be "none", "internet", "allow", or "host"'),
    ('network must be "none" or "host"', 'network must be "none", "internet", "allow", or "host"'),
    ('network must be \\"none\\" or \\"host\\" (finer network rules are not built yet)',
     'network must be \\"none\\", \\"internet\\", \\"allow\\", or \\"host\\"'),
    ('network must be \\"none\\" or \\"host\\"', 'network must be \\"none\\", \\"internet\\", \\"allow\\", or \\"host\\"'),
    # limbo wine --dxvk and --vkd3d-proton, and limbo wine-tools (LIM-9, 2026-12-02, docs/RUST_PORT.md): the wine command's
    # flag list names them, and limbo's usage the fetch
    ("    \tprint the sandbox and the steps; change nothing\n  -env value\n",
     "    \tprint the sandbox and the steps; change nothing\n  -dxvk\n    \tDXVK (Direct3D 8 to 11 through Vulkan) in the prefix, "
     "from the release limbo wine-tools fetch keeps\n  -env value\n"),
    ("(processes, DLLs, network use, services) in the run's folder\n  -windows string\n",
     "(processes, DLLs, network use, services) in the run's folder\n  -vkd3d-proton\n    \tVKD3D-Proton (Direct3D 12 through "
     "Vulkan) in the prefix, from the release limbo wine-tools fetch keeps\n  -windows string\n"),
    ("| limbo wine [options] -- PROGRAM [ARGS]\n", "| limbo wine [options] -- PROGRAM [ARGS] | limbo wine-tools fetch [dxvk] [vkd3d-proton]\n"),
    # limbo virtio-win fetch and limbo seed --virtio-win (LIM-55, 2026-12-25, docs/RUST_PORT.md): limbo's usage names the fetch;
    # the two flags stand behind a line that ends in this run's folder, so they are left out of ours
    ("| limbo wine-tools fetch [dxvk] [vkd3d-proton]\n", "| limbo wine-tools fetch [dxvk] [vkd3d-proton] | limbo virtio-win fetch\n"),
    ("  -virtio-win string\n    \tseed: also put the VirtIO drivers for Windows on the seed CD, from this virtio-win CD (limbo "
     "virtio-win fetch)\n  -virtio-win-sha256 string\n    \tseed: that CD's SHA-256, if it isn't the CD that limbo virtio-win "
     "fetch downloads\n", ""),
    # limbo's usage names limbo forget (LIM-34, 2026-12-22, docs/RUST_PORT.md) limbo disks (LIM-71, 2026-12-30) and limbo new and limbo viewer (LIM-72 and LIM-73, the same day) and limbo harmless (LIM-75 and LIM-80, 2026-12-31)
    ("| limbo passthrough ... | limbo analyze FILE", "| limbo passthrough ... | limbo forget NAME [--delete-disk] | limbo disks [remove FILE] | limbo analyze FILE"),
    ("<manifest> [args] | limbo serve | limbo quarantine", "<manifest> [args] | limbo new [DISTRIBUTION [NAME]] | limbo viewer [setup|remove] | limbo view [--internet] FILE | limbo harmless [--text] FILE | limbo serve | limbo quarantine"),
]
# An answer file without a license has an empty key, and limbo seed says what Setup then installs and that only root can look
# for a license; the first-logon script begins with the end of the automatic sign-in, which Go's text does not have, so it is
# left out of ours (its lines end in CRLF). LIM-53, docs/RUST_PORT.md
INTENDED += [
    ("        <AcceptEula>true</AcceptEula>\n      </UserData>",
     "        <AcceptEula>true</AcceptEula>\n        <ProductKey>\n          <Key></Key>\n          <WillShowUI>OnError</WillShowUI>\n"
     "        </ProductKey>\n      </UserData>"),
    ("no license is assigned to this guest: its Windows installs without a product key (an evaluation edition)",
     "couldn't check whether a license is assigned to this guest (this needs an administrator: run it with sudo). Without one, "
     "Windows Setup installs the first edition on its ISO, without a product key. On Microsoft's ordinary ISO that is Home, which "
     "doesn't have Remote Desktop, so limbo launch can't open it"),
    (r"""# the automatic sign-in was for this script alone: off for good, and its password out of the registry, before anything that
# takes long or may be cut off (LIM-53)
$logon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -Path $logon -Name AutoAdminLogon -Value '0'
Remove-ItemProperty -Path $logon -Name DefaultPassword, AutoLogonCount -ErrorAction SilentlyContinue

""".replace("\n", "\r\n"), ""),
]
# limbo doctor reports pasta and nft (LIM-13, 2026-12-02, docs/RUST_PORT.md): two lines after bubblewrap's, which Go's
# output does not have, so the pairs are keyed on bubblewrap's line and the one after it (wine's): the doctor and setup
# cases' made-up hosts have bubblewrap, pasta and nft, or none of the three
DOCTOR_NET_FOUND = ("  ok       pasta (passt; the network of the sandbox's own for --internet and --allow)\n"
                    "  ok       nft (the filter of that network)\n")
DOCTOR_NET_MISSING = ("  NOTE     pasta (passt) is not installed: limbo wine --internet and --allow refuse to run without it "
                      "(sudo pacman -S passt)\n"
                      "  NOTE     nft is not installed: limbo wine --internet and --allow refuse to run without it "
                      "(sudo pacman -S nftables)\n")
INTENDED += [(bw + wine, bw + net + wine)
             for bw, net in (("Wine run is in)\n", DOCTOR_NET_FOUND), ("(sudo pacman -S bubblewrap)\n", DOCTOR_NET_MISSING))
             for wine in ("  ok       wine\n", "  NOTE     Wine is not installed")]


def normalize(data, norm, go):
    """The case's (pattern, replacement) pairs applied: what differs between two runs by design (the time now)."""
    for old, new in INTENDED:
        data = data.replace(old.encode(), new.encode())
    if go:
        data = in_our_words(data)
    for pat, rep in norm:
        data = re.sub(pat.encode(), rep.encode(), data)
    return data


def snapshot(work, norm, go):
    out = {}
    for root, dirs, fnames in os.walk(work):
        # os.walk descends in readdir order, which on ext4 (the CI runner) follows a hash of the name: two folders whose
        # normalised paths are equal (run folders, RUNID) would then win in a random order. Sorted, it is the same order
        # for both binaries on any filesystem.
        dirs.sort()
        for n in sorted(dirs + fnames):
            p = os.path.join(root, n)
            rel = os.path.relpath(p, work)
            if norm:
                rel = normalize(rel.encode(), norm, go).decode()
            st = os.lstat(p)
            if os.path.islink(p):
                out[rel] = "link -> " + os.readlink(p)
            elif os.path.isdir(p):
                out[rel] = "dir %o" % (st.st_mode & 0o7777)
            elif stat.S_ISSOCK(st.st_mode):
                out[rel] = "socket"
            elif stat.S_ISCHR(st.st_mode):
                out[rel] = "char %d" % st.st_rdev
            else:
                with open(p, "rb") as f:
                    out[rel] = "file %o %s" % (st.st_mode & 0o7777, hashlib.sha256(normalize(f.read(), norm, go)).hexdigest()[:16])
    return out


# a random UUID (RFC 9562, version 4)
UUID4 = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"


def run_one(binary, case, base, rust=False):
    work = os.path.join(base, "w")
    sockp = os.path.join(base, "s")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    make_files(work, case["files"])
    if case.get("prep"):
        case["prep"](work)
    srv = Server(sockp, case["answers"])
    args = [a.replace("{S}", sockp).replace("{D}", base).replace("{W}", work)
            for a in (case.get("rs_args", case["args"]) if rust else case["args"])]
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": work, "USER": "tester"}
    env.update({k: v.replace("{W}", work).replace("{S}", sockp) if isinstance(v, str) else v for k, v in case["env"].items()})
    env = {k: v for k, v in env.items() if v is not None}
    argv = [binary] + ([case["cmd"]] if case["cmd"] is not None else []) + args
    if case.get("nsrun"):
        # uid 0 in a user and mount namespace, Limbo's folders replaced by the case's (nsrun; never real root)
        # (pidns: with processes of its own, because the Rust limbo looks at a guest's files from process 1's root: LIM-61)
        own = ["-pf", "--mount-proc", "--kill-child"] if case.get("pidns") else []
        argv = [shutil.which("unshare") or "/usr/bin/unshare", "-rm", *own, "/bin/sh", os.path.join(work, "nsrun")] + argv
    if case.get("netns"):
        # uid 0 in a user and network namespace (loopback only): the NFLOG group is the namespace's own
        argv = [shutil.which("unshare") or "/usr/bin/unshare", "-rn", "/bin/sh", os.path.join(work, "nsrun")] + argv
    if case.get("userns"):
        # uid 0 in a user namespace: the files made here are root's there (no real root)
        argv = [shutil.which("unshare") or "/usr/bin/unshare", "-r"] + argv
    norm = case.get("norm", []) + (case.get("rs_norm", []) + [ONE_SOCKET] if rust else [])
    stdin = case["stdin"]
    master = None
    try:
        if isinstance(stdin, tuple):
            # a terminal: the answer is typed into a pty before the command starts
            import pty
            master, slave = pty.openpty()
            os.write(master, stdin[1])
            try:
                p = subprocess.run(argv, cwd=work, env=env, stdin=slave, capture_output=True, timeout=30)
            finally:
                os.close(slave)
        elif stdin is None:
            with open(os.devnull, "rb") as dn:
                p = subprocess.run(argv, cwd=work, env=env, stdin=dn, capture_output=True, timeout=30)
        else:
            p = subprocess.run(argv, cwd=work, env=env, input=stdin, capture_output=True, timeout=30)
        res = {"stdout": normalize(p.stdout, norm, not rust).decode("utf-8", "backslashreplace"),
               "stderr": normalize(p.stderr, norm, not rust).decode("utf-8", "backslashreplace"),
               "exit": p.returncode}
        if rust and case.get("rs_check"):
            try:
                res["check"] = case["rs_check"](work, p.stdout.decode("utf-8", "backslashreplace"))
            except Exception as e:  # what the check reads is missing or malformed
                res["check"] = [f"{type(e).__name__}: {e}"]
    except subprocess.TimeoutExpired:
        res = {"stdout": "", "stderr": "TIMEOUT", "exit": -1}
    finally:
        srv.close()
        if master is not None:
            os.close(master)
    res["requests"] = srv.requests
    res["files"] = snapshot(work, norm, not rust)
    if rust:
        # the lock the Rust limbo's starts hold (LIM-39, docs/RUST_PORT.md): empty and root's alone, or it is a difference
        # (and the log of the fake programs where a refused start only asked libvirt something, which is left out of it: LIM-62)
        nothing = hashlib.sha256(b"").hexdigest()[:16]
        left_out = [("starts.lock", "file 600 " + nothing), ("calls.log", "file 644 " + nothing)]
        res["files"] = {k: v for k, v in res["files"].items() if (os.path.basename(k), v) not in left_out}
        # the UUID of a guest's disk, in a file beside it (LIM-60, the same list): root's alone, and the one of the definition
        for k in [k for k in res["files"] if k.endswith(".disk.qcow2.uuid")]:
            uuid = open(os.path.join(work, k)).read()
            xml = os.path.join(work, k.removesuffix(".disk.qcow2.uuid") + ".domain.xml")
            if (res["files"][k].startswith("file 600 ") and re.fullmatch(UUID4 + "\n", uuid)
                    and (not os.path.exists(xml) or f"\n  <uuid>{uuid.strip()}</uuid>\n" in open(xml).read())):
                del res["files"][k]
        if case["cmd"] == "export":
            # it looks at the manifest's image too, and writes down what that was, as a start does (LIM-61)
            res["files"] = {k: v for k, v in res["files"].items() if not k.startswith("st/image-proofs.json")}
    if case.get("rs_check"):
        # the Rust limbo's evidence, checked above; Go never writes it; and the files the case's check reads (rs_own)
        res["files"] = {k: v for k, v in res["files"].items()
                        if not k.endswith("/evidence.json") and k != "net.log" and k not in case.get("rs_own", ())}
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--go", required=True)
    ap.add_argument("--rs", required=True)
    ap.add_argument("--out", help="scratch folder (short: the socket lives in it); default a new one in the temp folder")
    ap.add_argument("--only", default="", help="run only the cases whose name contains this")
    ap.add_argument("--show", action="store_true", help="print each case's Go result")
    ap.add_argument("--require-all", action="store_true",
                    help="fail unless nft can load log rules (net watch's packets) and usbmon_fake is there (CI)")
    ap.add_argument("--usbmon-fake", help="rust/limbo/examples/usbmon_fake built (default: examples/usbmon_fake beside --rs)")
    a = ap.parse_args()
    go, rs = os.path.abspath(a.go), os.path.abspath(a.rs)
    global USBMON_FAKE
    fk = os.path.abspath(a.usbmon_fake or os.path.join(os.path.dirname(rs), "examples", "usbmon_fake"))
    USBMON_FAKE = fk if os.access(fk, os.X_OK) else None
    global REQUIRE_ALL
    REQUIRE_ALL = a.require_all
    if REQUIRE_ALL and not USBMON_FAKE:
        sys.exit(f"--require-all: no usbmon_fake at {fk}")
    base = a.out or tempfile.mkdtemp(prefix="lcd")
    os.makedirs(base, exist_ok=True)
    if len(os.path.join(base, "s")) >= 100:
        sys.exit(f"{base}: too long for a socket path")
    os.umask(0o022)
    cs = [c for c in cases() + local_cases() + analyze_cases() + image_cases() + setup_cases() + act_cases() + passthrough_cases()
          + wine_cases() + net_cases() + capture_cases() if a.only in c["name"]]
    bad = 0
    comparisons = 0
    for c in cs:
        g = run_one(go, c, base)
        r = run_one(rs, c, base, rust=True)
        if (c.get("nsrun") or c.get("netns")) and 97 in (g["exit"], r["exit"]):
            # nsrun's own failure: the namespace was not made, so nothing was compared
            bad += 1
            print(f"NAMESPACE FAILED {c['name']}: go {g['stderr'][-300:]!r} rs {r['stderr'][-300:]!r}")
            continue
        diffs = [k for k in ("stdout", "stderr", "exit", "requests", "files") if g[k] != r[k]]
        comparisons += 5
        if c.get("rs_check"):
            comparisons += 1
            if r.get("check") is None or r["check"]:
                diffs.append("check")
        if a.show:
            print(f"== {c['name']}: {json.dumps(g, indent=1, ensure_ascii=False)}")
        if diffs:
            bad += 1
            print(f"DIFF {c['name']}: {' '.join(c['args'])}")
            for k in diffs:
                if k == "check":
                    print(f"  the Rust limbo's own output (no Go side): {r.get('check', 'not checked: ' + r['stderr'][-300:])}")
                    continue
                print(f"  {k}:\n    go: {json.dumps(g[k], ensure_ascii=False)}\n    rs: {json.dumps(r[k], ensure_ascii=False)}")
    shutil.rmtree(os.path.join(base, "w"), ignore_errors=True)
    print(f"{len(cs)} cases, {comparisons} comparisons (stdout, stderr, exit status, requests, files): "
          + ("NO DIFFERENCE" if bad == 0 else f"{bad} cases differ"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
