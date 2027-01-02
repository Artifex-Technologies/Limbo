#!/usr/bin/env python3
"""The Go and the Rust `limbo serve` on the same scripted socket traffic, compared.

Each daemon runs unprivileged inside its own user, mount, network and process namespace (`unshare -rmnpf`): root there,
nobody outside. (Processes of its own because the Rust daemon looks at a guest's files from process 1's root: LIM-61.)
/etc/limbo is a private bind mount of an empty folder (no host policy), the network namespace has only loopback, and
every program Limbo runs (virsh, qemu-img, nft, ssh, xorriso, ufw, clamscan, ...) is a fake on PATH that records its
arguments and input. Nothing touches the host's libvirt, firewall, /var/lib/limbo or /etc/limbo.

The same script of requests goes to admin.sock, control.sock, agent.sock and user.sock of each daemon: instances,
Settings-page changes, holds and verdicts, licenses, the exchange outbox with a ClamAV hit, validation, bundle and
sample runs and their failures, the containment lock, the password switch, and NFLOG packets from nft rules inside the
namespace. Then the answers, events.jsonl, the commands the fakes saw and the state files are normalised (times, ids,
pids, the scratch folder) and compared. Memory (VmRSS, PSS, threads) and CPU (idle and during the script) are read
from /proc for both.

    python3 -I rust/parity/daemon-differential.py --go GO_LIMBO --rs LIMBO_RS --out DIR [--idle 60]

Then the passthrough phase (not with --from-host): the reboot-needed marker across restarts of the daemon, on a made-up
host (os-release, one PCI device in a sysfs folder of the test's own, the boot id: each bound over the real one inside
the namespace; nothing of this computer's hardware is seen or touched; the fake virsh moves the device's driver link).
Before it, the stopped-guests phase (not with --from-host either): a guest that powered itself off while the daemon was
away, which only the Rust daemon tears down at its start (LIM-39), so each daemon is checked against what it must do.

Exit status 0 when the two agree.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import resource
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))

SHA_PAD = "0" * 64

FAKE = r"""#!/bin/bash
# a fake host program: records what it was asked, behaves just enough
R="__ROOT__"
me=$(basename "$0")
{ printf '%s' "$me"; for a in "$@"; do printf ' %s' "$a"; done; printf '\n'; } >> "$R/tools.log"
case "$me" in
  nft)
    if [ "$1" = "-f" ]; then sed 's/^/  | /' >> "$R/tools.log"; fi ;;
  virsh)
    shift 2
    mkdir -p "$R/virsh/defined" "$R/virsh/running"
    # a start with files that are given as open ones (LIM-61, only the Rust limbo): two commands of virsh in one argument
    case "$1" in dom-fd-associate*) set -- start "${1##*; start }" ;; esac
    case "$1" in
      define) n=$(sed -n 's:.*<name>\(.*\)</name>.*:\1:p' "$2" | head -1); touch "$R/virsh/defined/$n" ;;
      start) [ -e "$R/virsh/defined/$2" ] || { echo "error: failed to get domain '$2'" >&2; exit 1; }; touch "$R/virsh/running/$2"
        # the passthrough phase's device: libvirt (managed='yes') moves it to vfio-pci for the guest
        [ -L "$R/hw/pci/0000:03:00.0/driver" ] && ln -sfn vfio-pci "$R/hw/pci/0000:03:00.0/driver" ;;
      destroy) [ -e "$R/virsh/libvirts-words" ] && [ ! -e "$R/virsh/running/$2" ] && {
          echo "error: Requested operation is not valid: domain is not running" >&2; exit 1; }
        [ -e "$R/virsh/running/$2" ] || { echo "error: domain is not running" >&2; exit 1; }; rm -f "$R/virsh/running/$2"
        # ... and gives it back to its driver, unless the phase says the card did not come back
        [ -L "$R/hw/pci/0000:03:00.0/driver" ] && [ ! -e "$R/hw/stuck" ] && ln -sfn nouveau "$R/hw/pci/0000:03:00.0/driver" ;;
      undefine) [ -e "$R/virsh/defined/$2" ] || { echo "error: failed to get domain '$2'" >&2; exit 1; }; rm -f "$R/virsh/defined/$2" ;;
      dominfo) [ -e "$R/virsh/defined/$2" ] || { echo "error: failed to get domain '$2'" >&2; exit 1; } ;;
      list) [ -e "$R/virsh/unreachable" ] && { echo "error: failed to connect to the hypervisor" >&2; exit 1; }
        case " $* " in
          *" --inactive "*) for n in $(ls "$R/virsh/defined"); do [ -e "$R/virsh/running/$n" ] || echo "$n"; done ;;
          *) ls "$R/virsh/running" ;;
        esac ;;
    esac ;;
  qemu-img)
    if [ "$1" = "create" ]; then
      # (the Rust limbo's has -u, and the size at the end: LIM-61)
      if [ "$2" = "-u" ]; then out="${@: -2:1}"; base="$6"; else out="${@: -1}"; base="$5"; fi
      python3 -I -c 'import struct,sys; b=sys.argv[2].encode(); h=b"QFI\xfb"+struct.pack(">I",3)+struct.pack(">Q",104)+struct.pack(">I",len(b))+b"\0"*4+struct.pack(">Q",10<<30)+b"\0"*(104-32)+b; open(sys.argv[1],"wb").write(h)' "$out" "$base"
    fi ;;
  xorriso)
    while [ $# -gt 0 ]; do [ "$1" = "-o" ] && { head -c 32769 /dev/zero; printf CD001; } > "$2"; shift; done ;;
  ssh)
    cmd="${@: -1}"
    [ "$cmd" = "true" ] && exit 0
    if [ -t 0 ]; then sum=none; else sum=$(sha256sum | cut -c1-16); fi
    echo "  | stdin $sum" >> "$R/tools.log"
    case "$cmd" in
      *fail-ssh*) echo "ssh: connect to host port 22: Connection refused" >&2; exit 255 ;;
      *big-output*) head -c 100000 /dev/zero | tr '\0' 'y'; exit 0 ;;
      *binary-output*) printf 'a\x01b\x1b[31mc\xff\xfed\n'; echo warn >&2; exit 0 ;;
      *exit\ 3*) echo partial; exit 3 ;;
      *slow-command*) echo started; exec sleep 30 ;;
      *) echo "ran: ${cmd:0:60}"; echo "stdin: $sum"; exit 0 ;;
    esac ;;
  clamscan)
    f="${@: -1}"
    if grep -q EICAR "$f"; then echo "$f: Eicar-Signature FOUND"; exit 1; fi
    exit 0 ;;
esac
exit 0
"""

TOOLS = ["virsh", "qemu-img", "qemu-system-x86_64", "dnsmasq", "nft", "ssh", "xorriso", "ufw", "clamscan"]


def qcow2(size_gib):
    import struct
    h = b"QFI\xfb" + struct.pack(">I", 3) + b"\0" * 16 + struct.pack(">Q", size_gib << 30)
    return h + b"\0" * (128 - len(h))


def write(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(path, mode)


def build_tree(root, images):
    """The folders a daemon starts from (every file the test's, so root's inside the namespace)."""
    if os.path.exists(root):
        shutil.rmtree(root)
    os.makedirs(root)
    for d, m in [("bin", 0o755), ("state", 0o700), ("run", 0o755), ("profiles", 0o755), ("instances", 0o755),
                 ("licenses", 0o700), ("etc-limbo", 0o755), ("inbox", 0o700), ("limbo", 0o755),
                 ("limbo/exchange", 0o700), ("limbo/exchange/office", 0o700), ("keys", 0o700)]:
        os.makedirs(os.path.join(root, d), exist_ok=True)
        os.chmod(os.path.join(root, d), m)
    for t in TOOLS:
        write(os.path.join(root, "bin", t), FAKE.replace("__ROOT__", root), 0o755)
    write(os.path.join(root, "etc-limbo", "settings.json"), '{\n  "ask_password": false\n}\n', 0o644)
    write(os.path.join(root, "keys", "id_ed25519"), "not a key", 0o600)
    img = os.path.join(images, "base.qcow2")
    sha = hashlib.sha256(open(img, "rb").read()).hexdigest()
    key = os.path.join(root, "keys", "id_ed25519")

    def profile(name, extra_manifest="", extra="", sha_=None, image=None, disposable=True):
        man = ('{"name":"p","os":"linux","disposable":%s,"image":{"path":"%s","sha256":"%s"},'
               '"access":{"user":"vet","sudo":true},"app":{"name":"Shell","exec":"bash"},'
               '"provision":{"ssh_public_key":"ssh-ed25519 AAAAC3Nza vet@limbo","packages":["nmap"]}%s}') % (
            "true" if disposable else "false", image or img, sha_ or sha, extra_manifest)
        write(os.path.join(root, "profiles", name + ".json"),
              '{"manifest":%s,"ssh_identity":"%s","max_seconds":120%s}' % (man, key, extra), 0o644)

    profile("arch-update", extra=',"allow_bundle":true')
    profile("sealed", extra_manifest=',"access":{"user":"vet"}', extra=',"allow_sample":true')
    profile("netted", extra_manifest=',"network":{"mode":"internet-only"}')
    profile("broken", extra=',"surprise":1')
    profile("kept", disposable=False)
    profile("noimage", image=os.path.join(images, "missing.qcow2"))
    profile("mismatch", sha_="1" * 64)
    write(os.path.join(root, "profiles", "Bad_Name.json"), "{}", 0o644)
    write(os.path.join(root, "limbo", "exchange", "office", "report.txt"), "quarterly numbers\n", 0o644)
    write(os.path.join(root, "limbo", "exchange", "office", "eicar.txt"), "X5O EICAR-STANDARD-ANTIVIRUS-TEST-FILE\n", 0o644)
    write(os.path.join(root, "limbo", "exchange", "office", "sub", "notes.md"), "# notes\n", 0o644)
    write(os.path.join(root, "limbo", "exchange", "office", "bad\x01name.txt"), "x", 0o644)
    write(os.path.join(root, "inbox", "sample.bin"), b"MZ\x90\x00 sample", 0o600)
    return sha


def manifest(img, sha, name="office", extra=""):
    return ('{"name":"%s","os":"linux","image":{"path":"%s","sha256":"%s"},"access":{"user":"analyst"},'
            '"app":{"name":"LibreOffice","exec":"soffice"},"disk_gb":20%s}') % (name, img, sha, extra)


def script(img, sha):
    """(socket, method, path, body, wait-for-run). {run} in a path is the last run started."""
    m = manifest(img, sha)
    tar = base64.b64encode(b"main.py\0" + b"print('hi')\n" * 4).decode()
    s = [
        ("user", "GET", "/v1/status", ""),
        ("user", "GET", "/v1/settings", ""),
        # the switch is root's: on user.sock the path answers another method only (405, as integration-quarantine.sh expects)
        ("user", "POST", "/v1/settings", '{"ask_password":false}'),
        ("admin", "POST", "/v1/instances", '{"manifest":%s,"owner":""}' % m),
        ("admin", "POST", "/v1/instances", '{"manifest":%s,"owner":""}' % m),
        ("admin", "POST", "/v1/instances", '{"manifest":%s,"owner":"Not A User"}' % manifest(img, sha, "lab2")),
        ("admin", "POST", "/v1/instances", '{"manifest":%s}' % manifest(img, sha, "lab3", ',"disposable":true')),
        ("admin", "POST", "/v1/instances", '{"manifest":%s}' % manifest(img, sha, "r1234abcd")),
        ("admin", "POST", "/v1/instances", '{"manifest":{"name":"x","bogus":1}}'),
        ("admin", "POST", "/v1/instances", '{"owner":"a"}'),
        ("user", "GET", "/v1/instances", ""),
        ("user", "POST", "/v1/instances/office/settings", '{"cpus":2,"memory_mb":2048,"clipboard":"text"}'),
        ("user", "POST", "/v1/instances/office/settings", '{"cpus":999}'),
        ("user", "POST", "/v1/instances/office/settings", '{"disk_gb":1}'),
        ("user", "POST", "/v1/instances/office/settings", '{"devices":["0000:03:00.0"]}'),
        ("user", "POST", "/v1/instances/office/settings", '{}'),
        ("user", "POST", "/v1/instances/office/settings", '{"network":{"mode":"internet-only"}}'),
        ("admin", "POST", "/v1/instances/office/settings", '{"network":{"mode":"allowlist","allow":[{"addr":"1.1.1.1","port":53,"proto":"udp"}]}}'),
        ("admin", "POST", "/v1/instances/office/settings", '{"network":{"mode":"allowlist"}}'),
        ("user", "POST", "/v1/instances/office/settings", '{"shared_folder":"on"}'),
        ("user", "POST", "/v1/instances/ghost/start", "{}"),
        ("user", "POST", "/v1/instances/office/start", "{}"),
        ("user", "POST", "/v1/instances/office/start", "{}"),
        ("user", "GET", "/v1/instances/office", ""),
        ("user", "POST", "/v1/instances/office/settings", '{"memory_mb":3072}'),
        ("user", "GET", "/v1/instances/office", ""),
        ("user", "GET", "/v1/exchange/office", ""),
        ("user", "POST", "/v1/exchange/office/take", '{"path":"report.txt"}'),
        ("user", "POST", "/v1/exchange/office/take", '{"path":"eicar.txt"}'),
        ("user", "POST", "/v1/exchange/office/take", '{"path":"../etc/passwd"}'),
        ("user", "POST", "/v1/exchange/office/take", '{"path":"sub/notes.md"}'),
        ("user", "POST", "/v1/exchange/office/take", '{"path":"missing.txt"}'),
        ("user", "GET", "/v1/exchange/office", ""),
        ("control", "POST", "/v1/quarantine", '{"guest":"office","reason":"probed the host","source":"heimdall:limbo-guest","evidence":{"dst":"10.213.1.1"}}'),
        ("control", "POST", "/v1/quarantine", '{"guest":"office","reason":"again","level":"isolate"}'),
        ("control", "GET", "/v1/guests/office", ""),
        ("control", "GET", "/v1/guests/ghost", ""),
        ("control", "GET", "/v1/quarantine", ""),
        ("user", "GET", "/v1/status", ""),
        ("user", "POST", "/v1/instances/office/stop", "{}"),
        ("user", "POST", "/v1/exchange/office/take", '{"path":"sub/notes.md"}'),
        ("user", "POST", "/v1/instances/office/free-space", '{"confirm":true}'),
        ("control", "POST", "/v1/quarantine/{q1}/advisory", '{"source":"sarina","text":"looks like a scanner\\u001b[0m"}'),
        ("control", "POST", "/v1/quarantine/{q1}/raise", '{"level":"restrict"}'),
        ("admin", "POST", "/v1/quarantine/{q1}/verdict", '{"verdict":"safe","by":"root","note":"false alarm"}'),
        ("admin", "GET", "/v1/quarantine/{q1}", ""),
        ("user", "POST", "/v1/instances/office/stop", "{}"),
        ("user", "POST", "/v1/instances/office/stop", "{}"),
        ("user", "POST", "/v1/instances/office/free-space", '{"confirm":false}'),
        ("user", "POST", "/v1/instances/office/free-space", '{"confirm":true}'),
        ("admin", "POST", "/v1/licenses", '{"name":"Windows 11 Pro","key":"abcde-12345-fghij-67890-klmno"}'),
        ("admin", "POST", "/v1/licenses", '{"name":"again","key":"ABCDE-12345-FGHIJ-67890-KLMNO"}'),
        ("admin", "POST", "/v1/licenses", '{"name":"bad","key":"nope"}'),
        ("admin", "POST", "/v1/licenses", '{"name":"has ABCDE-12345-FGHIJ in it","key":"QQQQQ-12345-FGHIJ-67890-KLMNO"}'),
        ("user", "GET", "/v1/licenses", ""),
        ("user", "POST", "/v1/licenses/{lic1}/assign", '{"guest":"office"}'),
        ("admin", "GET", "/v1/licenses/{lic1}/key", ""),
        ("admin", "GET", "/v1/licenses/lic-00000000/key", ""),
        ("admin", "DELETE", "/v1/licenses/{lic1}", ""),
        ("agent", "GET", "/v1/profiles", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"arch-update","command":"uname -a","timeout_seconds":30}'),
        ("agent", "WAIT", "{run}", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"arch-update","command":"python3 main.py","bundle":"%s"}' % tar),
        ("agent", "WAIT", "{run}", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"netted","command":"echo hi; exit 3"}'),
        ("agent", "WAIT", "{run}", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"arch-update","command":"big-output"}'),
        ("agent", "WAIT", "{run}", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"arch-update","command":"binary-output"}'),
        ("agent", "WAIT", "{run}", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"arch-update","command":"fail-ssh"}'),
        ("agent", "WAIT", "{run}", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"broken","command":"true"}'),
        ("agent", "POST", "/v1/runs", '{"profile":"kept","command":"true"}'),
        ("agent", "POST", "/v1/runs", '{"profile":"noimage","command":"true"}'),
        ("agent", "POST", "/v1/runs", '{"profile":"mismatch","command":"true"}'),
        ("agent", "WAIT", "{run}", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"nope","command":"true"}'),
        ("agent", "POST", "/v1/runs", '{"profile":"Bad_Name","command":"true"}'),
        ("agent", "POST", "/v1/runs", '{"profile":"arch-update","command":""}'),
        ("agent", "POST", "/v1/runs", '{"profile":"sealed","command":"x","bundle":"aGk="}'),
        ("agent", "GET", "/v1/runs/r00000000", ""),
        ("admin", "POST", "/v1/sample-runs", '{"profile":"sealed","command":"file sample","sample":"sample.bin"}'),
        ("admin", "WAIT", "{run}", ""),
        ("admin", "POST", "/v1/sample-runs", '{"profile":"arch-update","command":"file sample","sample":"sample.bin"}'),
        ("admin", "POST", "/v1/sample-runs", '{"profile":"sealed","command":"x","sample":"../etc/passwd"}'),
        ("admin", "POST", "/v1/sample-runs", '{"profile":"sealed","command":"x","sample":"absent.bin"}'),
        ("admin", "CONTAIN", "", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"arch-update","command":"true"}'),
        ("admin", "UNCONTAIN", "", ""),
        ("admin", "POST", "/v1/agent-runs/stop", "{}"),
        ("agent", "POST", "/v1/runs", '{"profile":"arch-update","command":"slow-command","timeout_seconds":2}'),
        ("agent", "WAIT", "{run}", ""),
        ("agent", "POST", "/v1/runs", '{"profile":"arch-update","command":"slow-command"}'),
        ("admin", "SLEEP", "", ""),
        ("admin", "POST", "/v1/agent-runs/stop", "{}"),
        ("agent", "WAIT", "{run}", ""),
        ("agent", "GET", "/v1/profiles", ""),
        ("admin", "POST", "/v1/guests/office/down", "{}"),
        ("admin", "POST", "/v1/settings", '{"ask_password":true}'),
        ("user", "GET", "/v1/settings", ""),
        ("user", "POST", "/v1/instances/office/start", "{}"),
        ("admin", "POST", "/v1/instances/office/start", "{}"),
        ("control", "POST", "/v1/quarantine", '{"guest":"office","reason":"second look"}'),
        ("admin", "POST", "/v1/quarantine/{q2}/verdict", '{"verdict":"dangerous","by":"root"}'),
        ("admin", "POST", "/v1/quarantine/{q2}/close", '{"by":"root"}'),
        ("admin", "POST", "/v1/instances/office/stop", "{}"),
        ("admin", "POST", "/v1/quarantine/{q2}/close", '{"by":"root"}'),
        ("admin", "DELETE", "/v1/instances/office", '{"delete_disk":true}'),
        ("admin", "GET", "/v1/instances", ""),
        ("admin", "POST", "/v1/settings", '{"ask_password":false}'),
        ("admin", "NFLOG", "", ""),
        ("user", "GET", "/v1/status", ""),
    ]
    return s


def copy_host_state(root):
    """--from-host (root only): this computer's real Limbo state, copied, so both daemons start from what the Go daemon
    wrote. Guests' disks are left out; the copies stay root-only and are deleted with the scratch folder."""
    def cp(src, dst, skip=()):
        if not os.path.exists(src):
            return
        if os.path.isdir(src):
            shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns(*skip))
        else:
            shutil.copy2(src, dst)
    cp("/var/lib/limbo/state", os.path.join(root, "state"), ("*.qcow2", "exchange-scratch", "exchange-held", "runs", "events.jsonl"))
    cp("/etc/limbo/validation", os.path.join(root, "profiles"))
    cp("/etc/limbo/instances", os.path.join(root, "instances"))
    cp("/etc/limbo/licenses", os.path.join(root, "licenses"))
    cp("/etc/limbo/settings.json", os.path.join(root, "etc-limbo", "settings.json"))
    os.chmod(os.path.join(root, "state"), 0o700)


def readonly_script(root):
    """What the Settings page, Heimdall and Sarina read, for every guest the copied state knows: nothing changes."""
    names = set()
    for d in (os.path.join(root, "instances"), os.path.join(root, "state")):
        for n in os.listdir(d) if os.path.isdir(d) else []:
            if n.endswith(".manifest.json"):
                names.add(n[: -len(".manifest.json")])
            elif n.endswith(".json") and d.endswith("instances"):
                names.add(n[:-5])
    s = [("user", "GET", "/v1/status", ""), ("user", "GET", "/v1/settings", ""), ("user", "GET", "/v1/instances", ""),
         ("admin", "GET", "/v1/quarantine", ""), ("control", "GET", "/v1/quarantine", ""), ("agent", "GET", "/v1/profiles", ""),
         ("admin", "GET", "/v1/licenses", "")]
    for n in sorted(names):
        s += [("user", "GET", "/v1/instances/" + n, ""), ("control", "GET", "/v1/guests/" + n, ""),
              ("admin", "GET", "/v1/exchange/" + n, "")]
    return s


def http(sock, method, path, body):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(60)
    s.connect(sock)
    b = body.encode()
    s.sendall(("%s %s HTTP/1.1\r\nHost: limbo\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (method, path, len(b))).encode() + b)
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, payload = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for l in lines[1:]:
        k, _, v = l.partition(":")
        headers[k.strip().lower()] = v.strip()
    if headers.get("transfer-encoding") == "chunked":
        out, rest = b"", payload
        while rest:
            size, _, rest = rest.partition(b"\r\n")
            n = int(size.split(b";")[0], 16)
            if n == 0:
                break
            out, rest = out + rest[:n], rest[n + 2:]
        payload = out
    return status, headers, payload


def proc_figures(pid):
    out = {}
    try:
        for line in open("/proc/%d/status" % pid):
            k, _, v = line.partition(":")
            if k in ("VmRSS", "VmHWM", "Threads", "RssAnon"):
                out[k] = v.strip()
        for line in open("/proc/%d/smaps_rollup" % pid):
            k, _, v = line.partition(":")
            if k in ("Pss", "Pss_Anon", "Private_Dirty"):
                out[k] = v.strip()
        f = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
        out["cpu_ticks"] = int(f[11]) + int(f[12])
        # context switches of every thread (the process's own status file counts its first thread only)
        total = 0
        for t in os.listdir("/proc/%d/task" % pid):
            st = open("/proc/%d/task/%s/status" % (pid, t)).read()
            m = re.search(r"voluntary_ctxt_switches:\s+(\d+)\s+nonvoluntary_ctxt_switches:\s+(\d+)", st, re.S)
            if m:
                total += int(m.group(1)) + int(m.group(2))
        out["ctx_switches"] = total
    except OSError as e:
        out["error"] = str(e)
    return out


GPU = "0000:03:00.0"
BOOT_ID = "/proc/sys/kernel/random/boot_id"
BOOT_A, BOOT_B = "6f1c0a52-3c1e-4b8e-9d0a-2b7f4e5c8a11", "0b9e7d24-81f3-4c55-a6e2-93d1c4f7b260"


def start_daemon(cmd, env, root, socks):
    err = open(os.path.join(root, "daemon.err"), "ab")
    t0 = time.time()
    p = subprocess.Popen(cmd, env=env, cwd=root, stdout=err, stderr=err)
    while not all(os.path.exists(s) for s in socks.values()):
        if p.poll() is not None or time.time() - t0 > 20:
            err.close()
            print(open(os.path.join(root, "daemon.err")).read(), file=sys.stderr)
            sys.exit("the daemon did not start")
        time.sleep(0.02)
    err.close()
    return p


def stop_daemon(p):
    p.send_signal(signal.SIGTERM)
    try:
        return p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
        return "killed"


def stopped_phase(cmd, env, root, socks, img, sha):
    """Guests a daemon finds at its start (LIM-39): the instance napper powered itself off meanwhile, the instance awake
    runs, byhand (started by hand, no instance) is off. First with a libvirt that cannot be asked, then with one that can.
    The state folder and libvirt are made up as `up` leaves them: a start needs /dev/kvm, which CI has not."""
    virsh, state = os.path.join(root, "virsh"), os.path.join(root, "state")
    made = []

    def put(path, text):
        write(path, text, 0o600)
        made.append(path)

    for n in ("napper", "awake", "byhand"):
        m = manifest(img, sha, n)
        if n != "byhand":
            put(os.path.join(root, "instances", n + ".json"), '{"manifest":%s}' % m)
        put(os.path.join(state, n + ".manifest.json"), m)
        put(os.path.join(state, n + ".network.xml"), "<network/>")
        put(os.path.join(state, n + ".domain.xml"), "<domain/>")
        put(os.path.join(virsh, "defined", "limbo-" + n), "")
    put(os.path.join(virsh, "running", "limbo-awake"), "")
    put(os.path.join(virsh, "libvirts-words"), "")
    tools = os.path.join(root, "tools.log")
    out = {}
    for step in ("unreachable", "asked"):
        if step == "unreachable":
            put(os.path.join(virsh, "unreachable"), "")
        else:
            os.unlink(os.path.join(virsh, "unreachable"))
        seen = os.path.getsize(tools)
        p = start_daemon(cmd, env, root, socks)
        with open(tools, errors="replace") as f:
            f.seek(seen)
            ran = [l for l in f.read().split("\n") if l]
        states = {n: json.loads(http(socks["admin"], "GET", "/v1/instances/" + n, "")[2]).get("state") for n in ("napper", "awake")}
        out[step] = {"ran": ran, "states": states, "exit": stop_daemon(p),
                     "records": sorted(n[:-len(".manifest.json")] for n in os.listdir(state) if n.endswith(".manifest.json"))}
    for path in made:
        if os.path.exists(path):
            os.unlink(path)
    return out


def passthrough_phase(cmd, env, root, socks, runs):
    """A device that does not come back after a run blocks passthrough until the host reboots. systemd empties the run
    folder at every stop of limbo.service (RuntimeDirectory=), so the block must outlast a restart of the daemon and
    end with a new boot id: one run whose device stays on vfio-pci, a refused run, a restart (the run folder emptied),
    refused again, a reboot (new boot id, the device back on its driver), a run that is allowed."""
    hw = os.path.join(root, "hw")
    dev = os.path.join(hw, "pci", GPU)
    os.makedirs(os.path.join(dev, "iommu_group", "devices", GPU))
    # (no graphics card: Go gives one from the host's driver to a guest, which Limbo refuses since LIM-49)
    write(os.path.join(dev, "class"), "0x120000\n")
    write(os.path.join(dev, "boot_vga"), "0\n")
    os.symlink("nouveau", os.path.join(dev, "driver"))
    write(os.path.join(hw, "os-release"), 'NAME="Labyrinth OS"\nID=labyrinth\n')
    write(os.path.join(hw, "boot-a"), BOOT_A + "\n")
    write(os.path.join(hw, "boot-b"), BOOT_B + "\n")
    for src, dst in (("os-release", "/etc/os-release"), ("pci", "/sys/bus/pci/devices"), ("boot-a", BOOT_ID)):
        subprocess.run(["mount", "--bind", os.path.join(hw, src), dst], check=True)
    write(os.path.join(root, "etc-limbo", "host-policy.json"), json.dumps({"pci_allow": [GPU]}), 0o644)
    write(os.path.join(root, "state", "passthrough-approval.json"),
          json.dumps({"devices": [GPU], "expires": "2099-01-01T00:00:00Z", "by": "difftest"}), 0o600)
    prof = json.load(open(os.path.join(root, "profiles", "arch-update.json")))
    prof["manifest"]["devices"] = {"pci": [GPU]}
    write(os.path.join(root, "profiles", "gpu.json"), json.dumps(prof), 0o644)
    events = os.path.join(root, "state", "events.jsonl")
    seen = os.path.getsize(events)
    out = []

    def ask(label, who, method, path, body):
        st, hd, pl = http(socks[who], method, path, body)
        text = pl.decode("utf-8", "replace")
        r = {"step": label, "who": who, "method": method, "path": path, "status": st, "body": text}
        if method == "POST" and path == "/v1/runs" and st == 202:
            runs.append(json.loads(text)["id"])
            route = "/v1/runs/" + runs[-1]
            for _ in range(600):
                st, hd, pl = http(socks[who], "GET", route, "")
                if st != 200 or json.loads(pl).get("status") != "running":
                    break
                time.sleep(0.05)
            r["finished"] = {"status": st, "body": pl.decode("utf-8", "replace")}
        out.append(r)

    def state(label):
        def text(path):
            return open(path, errors="replace").read() if os.path.lexists(path) else "<none>"
        out.append({"step": label, "state_marker": text(os.path.join(root, "state", "passthrough.blocked")),
                    "run_marker": text(os.path.join(root, "run", "passthrough.blocked")),
                    "driver": os.readlink(os.path.join(dev, "driver")), "run_folder": sorted(os.listdir(os.path.join(root, "run")))})

    def restart(label):
        out.append({"step": label, "exit": stop_daemon(p)})
        state(label + ": stopped")
        # what systemd does to /run/limbo at every stop of limbo.service (RuntimeDirectory=limbo)
        for n in os.listdir(os.path.join(root, "run")):
            os.unlink(os.path.join(root, "run", n))
        return start_daemon(cmd, env, root, socks)

    run = '{"profile":"gpu","command":"true"}'
    p = start_daemon(cmd, env, root, socks)
    ask("profiles", "agent", "GET", "/v1/profiles", "")
    open(os.path.join(hw, "stuck"), "w").close()
    ask("the device does not come back", "agent", "POST", "/v1/runs", run)
    state("after the run")
    ask("refused until a reboot", "agent", "POST", "/v1/runs", run)
    p = restart("restart")
    ask("still refused after a restart", "agent", "POST", "/v1/runs", run)
    p = restart("restart again")
    ask("still refused after a second restart", "agent", "POST", "/v1/runs", run)
    out.append({"step": "reboot", "exit": stop_daemon(p)})
    for n in os.listdir(os.path.join(root, "run")):
        os.unlink(os.path.join(root, "run", n))
    os.unlink(os.path.join(hw, "stuck"))
    os.unlink(os.path.join(dev, "driver"))
    os.symlink("nouveau", os.path.join(dev, "driver"))
    subprocess.run(["mount", "--bind", os.path.join(hw, "boot-b"), BOOT_ID], check=True)
    p = start_daemon(cmd, env, root, socks)
    ask("allowed after a reboot", "agent", "POST", "/v1/runs", run)
    state("after the reboot's run")
    out.append({"step": "end", "exit": stop_daemon(p)})
    with open(events, errors="replace") as f:
        f.seek(seen)
        ev = [l for l in f.read().split("\n") if l]
    return {"steps": out, "events": ev}


def inner(args):
    """Inside the namespaces: start the daemon, run the script, collect everything."""
    root, images = args.root, args.images
    subprocess.run(["mount", "--bind", os.path.join(root, "etc-limbo"), "/etc/limbo"], check=False,
                   stderr=subprocess.DEVNULL)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=False)
    env = {"PATH": os.path.join(root, "bin") + ":/usr/bin", "HOME": root, "LANG": "C"}
    cmd = [args.daemon, "serve", "--state-dir", os.path.join(root, "state"), "--run-dir", os.path.join(root, "run"),
           "--profile-dir", os.path.join(root, "profiles"), "--inbox", os.path.join(root, "inbox"),
           "--contained-marker", os.path.join(root, "contained"), "--heimdall-group", "", "--agent-group", "",
           "--users-group", "root", "--instances-dir", os.path.join(root, "instances"),
           "--settings", os.path.join(root, "etc-limbo", "settings.json"), "--licenses-dir", os.path.join(root, "licenses"),
           "--limbo-root", os.path.join(root, "limbo"), "--exchange-root", os.path.join(root, "limbo", "exchange")]
    err = open(os.path.join(root, "daemon.err"), "wb")
    # what systemd gives a service; Go's runtime raises it as far as it may go, and so does the Rust limbo (LIM-61)
    resource.setrlimit(resource.RLIMIT_NOFILE, (1024, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    t0 = time.time()
    p = subprocess.Popen(cmd, env=env, cwd=root, stdout=err, stderr=err)
    socks = {n: os.path.join(root, "run", n + ".sock") for n in ("admin", "control", "agent", "user")}
    while not all(os.path.exists(s) for s in socks.values()):
        if p.poll() is not None or time.time() - t0 > 20:
            err.close()
            print(open(os.path.join(root, "daemon.err")).read(), file=sys.stderr)
            sys.exit("the daemon did not start")
        time.sleep(0.02)
    started = time.time() - t0
    time.sleep(args.settle)
    fig = {"start_seconds": round(started, 3), "after_start": proc_figures(p.pid)}
    modes = {n: oct(stat.S_IMODE(os.stat(s).st_mode)) for n, s in socks.items()}
    open_files = "raised" if resource.prlimit(p.pid, resource.RLIMIT_NOFILE)[0] > 1024 else "1024"
    img = os.path.join(images, "base.qcow2")
    sha = hashlib.sha256(open(img, "rb").read()).hexdigest()
    results, qids, lics, runs = [], [], [], []
    steps = readonly_script(root) if args.from_host else script(img, sha)
    for who, method, path, body in steps:
        for i, q in enumerate(qids):
            path = path.replace("{q%d}" % (i + 1), q)
        for i, l in enumerate(lics):
            path = path.replace("{lic%d}" % (i + 1), l)
        if method == "CONTAIN":
            open(os.path.join(root, "contained"), "w").close()
            continue
        if method == "UNCONTAIN":
            os.unlink(os.path.join(root, "contained"))
            continue
        if method == "SLEEP":
            time.sleep(1.5)
            continue
        if method == "NFLOG":
            nflog_traffic()
            time.sleep(0.5)
            continue
        if method == "WAIT":
            if not runs:
                continue
            rid = runs[-1]
            route = "/v1/runs/" + rid
            for _ in range(600):
                st, hd, pl = http(socks[who], "GET", route, "")
                if st != 200 or json.loads(pl).get("status") != "running":
                    break
                time.sleep(0.05)
            results.append({"who": who, "method": "GET", "path": route, "status": st, "body": pl.decode("utf-8", "replace"),
                            "type": hd.get("content-type", "")})
            continue
        st, hd, pl = http(socks[who], method, path, body)
        text = pl.decode("utf-8", "replace")
        for q in re.findall(r"q-[0-9a-f]{12}", text):
            if q not in qids:
                qids.append(q)
        for l in re.findall(r"lic-[0-9a-f]{8}", text):
            if l not in lics:
                lics.append(l)
        if method == "POST" and path.endswith("runs") and st == 202:
            runs.append(json.loads(text)["id"])
        r = {"who": who, "method": method, "path": path, "status": st, "type": hd.get("content-type", ""), "body": text}
        if "x-limbo-sha256" in hd:
            r["sha256"] = hd["x-limbo-sha256"]
            r["scan"] = hd.get("x-limbo-scan", "")
        results.append(r)
    fig["after_script"] = proc_figures(p.pid)
    fig["script_seconds"] = round(time.time() - t0 - started - args.settle, 3)
    # idle: nothing asked for args.idle seconds
    a = proc_figures(p.pid)
    time.sleep(args.idle)
    b = proc_figures(p.pid)
    fig["idle_seconds"] = args.idle
    fig["idle_cpu_ticks"] = b.get("cpu_ticks", 0) - a.get("cpu_ticks", 0)
    fig["idle_ctx_switches"] = b.get("ctx_switches", 0) - a.get("ctx_switches", 0)
    fig["after_idle"] = b
    p.send_signal(signal.SIGTERM)
    try:
        code = p.wait(10)
    except subprocess.TimeoutExpired:
        p.kill()
        code = "killed"
    err.close()
    left = sorted(n for n in socks if os.path.exists(socks[n]))
    files = {}
    for dp, dn, fn in os.walk(os.path.join(root, "state")):
        dn.sort()
        for n in sorted(fn):
            full = os.path.join(dp, n)
            # flows-seen.json: the flows' memory across restarts, which only the Rust limbo keeps (LIM-6, docs/RUST_PORT.md
            # "Changed since the Go build left"; rust/limbo/src/flowmem.rs tests it)
            if n.endswith(".lock") or "exchange-scratch" in full or n == "flows-seen.json":
                continue
            rel = os.path.relpath(full, root)
            data = open(full, "rb").read()
            files[rel] = {"mode": oct(stat.S_IMODE(os.stat(full).st_mode)),
                          "data": data.decode("utf-8", "replace") if n.endswith((".json", ".xml", ".jsonl")) or "runs" in rel else hashlib.sha256(data).hexdigest()}
    # (with --from-host the license files hold real keys: they are not put in the report)
    for d in ("instances", "etc-limbo", "limbo/exchange") + (() if args.from_host else ("licenses",)):
        for dp, dn, fn in os.walk(os.path.join(root, d)):
            dn.sort()
            for n in sorted(fn):
                full = os.path.join(dp, n)
                rel = os.path.relpath(full, root)
                data = open(full, "rb").read()
                files[rel] = {"mode": oct(stat.S_IMODE(os.stat(full).st_mode)), "data": data.decode("utf-8", "replace")}
    report = {"results": results, "socket_modes": modes, "open_files": open_files, "exit": code, "sockets_left": left, "figures": fig,
              "stderr": open(os.path.join(root, "daemon.err"), errors="replace").read(),
              "tools": open(os.path.join(root, "tools.log"), errors="replace").read() if os.path.exists(os.path.join(root, "tools.log")) else "",
              "events": open(os.path.join(root, "state", "events.jsonl"), errors="replace").read(),
              "files": files, "qids": qids, "lics": lics, "runs": runs}
    if not args.from_host:
        report["stopped"] = stopped_phase(cmd, env, root, socks, img, sha)
        report["passthrough"] = passthrough_phase(cmd, env, root, socks, runs)
    json.dump(report, open(args.report, "w"), indent=1)


def nflog_traffic():
    """Packets from nft rules in this namespace's loopback, logged to Limbo's group with guests' prefixes."""
    rules = """table inet difftest {
  chain out {
    type filter hook output priority 0; policy accept;
    udp dport 9 log prefix "limbo:office:h" group 7213
    udp dport 10 log prefix "limbo:office:d" group 7213
    udp dport 11 log prefix "limbo:web:a" group 7213
    tcp dport 12 log prefix "limbo:web:d" group 7213
    udp dport 13 log prefix "other:x:a" group 7213
  }
}
"""
    # the real nft (the one on PATH is a fake): /usr/bin on Arch, /usr/sbin on Debian and Ubuntu
    nft = next((p for p in ("/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft") if os.access(p, os.X_OK)), None)
    if nft is None:
        print("no nft on this computer: the NFLOG part of the run is empty for both daemons", file=sys.stderr)
        return
    subprocess.run([nft, "-f", "-"], input=rules.encode(), check=False)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for port in (9, 10, 11, 13):
        for host in ("127.0.0.1", "127.0.0.2", "127.0.0.3"):
            for _ in range(3):
                s.sendto(b"x", (host, port))
    s.close()
    for host in ("127.0.0.1", "127.0.0.4"):
        t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        t.settimeout(0.2)
        try:
            t.connect((host, 12))
        except OSError:
            pass
        t.close()
    # a scan: 25 distinct refused destinations
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(25):
        s.sendto(b"x", ("127.0.1.%d" % (i + 1), 10))
    s.close()


# What the passthrough phase must show, whatever the two daemons agree on: step -> (status, code in the answer).
PASSTHROUGH_EXPECT = {
    "the device does not come back": (202, None),
    "refused until a reboot": (400, "reboot_required"),
    "still refused after a restart": (400, "reboot_required"),
    "still refused after a second restart": (400, "reboot_required"),
    "allowed after a reboot": (202, None),
}


def passthrough_failures(rep):
    """The passthrough phase's steps that did not answer as they must (a regression both daemons share)."""
    bad = []
    steps = {s["step"]: s for s in rep.get("passthrough", {}).get("steps", [])}
    for step, (status, code) in PASSTHROUGH_EXPECT.items():
        s = steps.get(step)
        if s is None:
            bad.append("%s: missing" % step)
        elif s["status"] != status or (code and json.loads(s["body"]).get("code") != code):
            bad.append("%s: %s %s" % (step, s["status"], s["body"][:200]))
        elif status == 202 and '"status":"done"' not in s["finished"]["body"]:
            bad.append("%s: the run did not finish: %s" % (step, s["finished"]["body"][:200]))
    stopped = steps.get("restart: stopped", {})
    if not stopped.get("state_marker", "").startswith("boot_id " + BOOT_A + "\n"):
        bad.append("the state folder's marker does not name the boot: %r" % stopped.get("state_marker"))
    return bad


def stopped_failures(name, rep):
    """The stopped-guests phase (LIM-39): Go leaves everything; Rust tears down napper, and nothing when libvirt cannot be
    asked. Neither touches awake or byhand."""
    bad = []
    steps = rep.get("stopped", {})
    everyone = {"awake", "byhand", "napper"}
    for step in ("unreachable", "asked"):
        s = steps.get(step, {"ran": [], "records": [], "states": {}})
        # (a run the main script left unfinished is cleared away at every start, by both daemons)
        changes = [l for l in s["ran"] if " list " not in l and not re.search(r"\br[0-9a-f]{8}\b|limbo_r[0-9a-f]{8}\b", l)]
        off = name == "rs" and step == "asked"
        want = ["virsh -c qemu:///system %s limbo-napper" % c for c in ("destroy", "undefine", "net-destroy", "net-undefine")]
        want.append("nft delete table inet limbo_napper")
        if off and [l for l in want if l not in changes]:
            bad.append("%s: napper is not torn down: %s" % (step, changes))
        # (ufw's lines, where this computer has it on, name the bridge lb-napper)
        if [l for l in changes if not off or "napper" not in l]:
            bad.append("%s: commands that must not run: %s" % (step, changes))
        # (another phase's leftovers may be beside these three)
        if everyone & set(s["records"]) != everyone - ({"napper"} if off else set()):
            bad.append("%s: the records left are %s" % (step, s["records"]))
    if steps.get("asked", {}).get("states") != {"napper": "stopped", "awake": "running"}:
        bad.append("asked: the states are %s" % steps.get("asked", {}).get("states"))
    return bad


# What Limbo changed on purpose after the Go build left (docs/RUST_PORT.md "Changed since the Go build left"; the same
# list as rust/limbo/tests/common/mod.rs INTENDED): the Go limbo's text on the left is read as the right in both outputs.
INTENDED = [
    # limbo instance set --start-snapshots and --color (LIM-56, LIM-74, docs/RUST_PORT.md): what a change may have names them
    ('clipboard, devices, network"', 'clipboard, devices, network, start_snapshots, or color"'),
    # network mode sinkhole (2026-11-18, docs/SINKHOLE.md)
    ("must be none, allowlist or internet-only", "must be none, allowlist, internet-only, or sinkhole"),
    ("none, internet-only, or allowlist with at least one", "none, internet-only, sinkhole, or allowlist with at least one"),
    ("--network none|internet-only|allowlist ", "--network none|internet-only|sinkhole|allowlist "),
    ("set (root): none, internet-only, or allowlist (with --allow)", "set (root): none, internet-only, sinkhole, or allowlist (with --allow)"),
    ("use a sealed profile with allow_sample (no network,", "use a sealed profile with allow_sample (network none or sinkhole,"),
    # limbo report --plain (LIM-23, 2026-11-25, docs/RUST_PORT.md): the report's flag list names it
    ("    \twrite to this file instead of stdout\n  -since string", "    \twrite to this file instead of stdout\n  -plain\n    \tthe timeline in plain words, one sentence an event\n  -since string"),
    # limbo settings defaults (LIM-22 and YGG-139, 2026-11-25, docs/RUST_PORT.md): the settings command's usage names it
    ("limbo settings password on|off (root)\n", "limbo settings password on|off (root) | limbo settings defaults CPUS MEMORY_MB (root)\n"),
]


def normalise(rep, root, images, rust):
    """Everything that may differ between two correct runs, made equal: the scratch folder, times, ids, pids."""
    # (here, not at the top: inside the namespace this file runs as a copy without the others; and python3 -I leaves its folder out)
    sys.path.insert(0, HERE)
    from reworded import in_our_words
    ids = {}

    def idmap(prefix, found):
        for i, x in enumerate(found):
            ids[x] = "%s%0*d" % (prefix, len(x) - len(prefix), i + 1)

    idmap("q-", rep["qids"])
    idmap("lic-", rep["lics"])
    idmap("r", rep["runs"])
    # run ids that only the logs know (refused runs have none; started ones are in rep["runs"])
    text = json.dumps(rep)
    for r in re.findall(r"\br[0-9a-f]{8}\b", text):
        if r not in ids and r != "r00000000":
            ids[r] = "r%08d" % (len(ids) + 1)

    def n(s):
        if not isinstance(s, str):
            return s
        s = s.replace(root, "$ROOT").replace(images, "$IMAGES")
        for old, new in INTENDED:
            s = s.replace(old, new)
        if not rust:
            s = in_our_words(s.encode()).decode()
        for k, v in ids.items():
            s = s.replace(k, v)
        s = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z", "T", s)
        s = re.sub(r"pid=\d+", "pid=P", s)
        # how a guest's table is replaced: Go's way, and as a table that lasts (LIM-77)
        s = re.sub(r"(?m)^  \| table inet (\S+)\n  \| delete table inet \1\n", "", s)
        s = re.sub(r"(?m)^  \| (?:destroy table inet \S+|  flags persist;)\n", "", s)
        s = re.sub(r'"(mtime_ns|ctime_ns|dev|ino)": \d+', r'"\1": N', s)
        s = re.sub(r"\.(lic|image-proofs|settings)-[0-9a-f]+", r".\1-X", s)
        s = re.sub(r"take-[0-9a-f]+", "take-X", s)
        # an instance's effective allow list (LIM-33, docs/RUST_PORT.md "Changed since the Go build left"): only the Rust
        # limbo's view has it, right after the network mode; rust/limbo/src/instances.rs's tests check its content
        s = re.sub(r'("network": ?"[a-z-]*"), ?"allow": ?\[[^\]]*\]', r"\1", s)
        # whether an instance has a screen (LIM-45, docs/RUST_PORT.md "Changed since the Go build left"): only the Rust
        # limbo's view has it, right after disposable; rust/limbo/src/instances.rs's tests check its content
        # the color of its windows' frame (LIM-74) comes right after that; the same tests check it
        s = re.sub(r'("disposable": ?(?:true|false)), ?"display": ?(?:true|false)(?:, ?"color": ?"[a-z]*")?', r"\1", s)
        if rust:
            # qemu-img opens a guest's own disk and nothing else, and libvirt gets as open files what lies where others than root
            # can change it, as / is in this namespace (LIM-61, the same list)
            s = re.sub(r"(?m)^qemu-img create -u (.*) 10737418240$", r"qemu-img create \1", s)
            s = re.sub(r'(?m)^qemu-img resize json:\{"driver":"qcow2","file":\{"driver":"file","filename":"([^"]*)"\},"backing":null\} ',
                       r"qemu-img resize -f qcow2 \1 ", s)
            s = re.sub(r"(?m)^(virsh -c qemu:///system )(?:dom-fd-associate limbo-\S+ --name [a-z]+ --pass-fds \d+; )+start ", r"\1start ", s)
        return s

    def walk(x):
        if isinstance(x, dict):
            return {n(k): walk(v) for k, v in x.items()}
        if isinstance(x, list):
            return [walk(v) for v in x]
        return n(x)

    out = walk({k: rep[k] for k in ("results", "socket_modes", "open_files", "exit", "sockets_left", "stderr", "tools", "events", "files",
                                    "passthrough") if k in rep})
    # the events log as one line per event, its keys parsed (Go and Rust both write sorted detail keys)
    out["events"] = [l for l in out["events"].split("\n") if l]
    out["tools"] = out["tools"].split("\n")
    # a run whose guest is gone already is over (LIM-66, docs/RUST_PORT.md "Changed since the Go build left"): Go fails to take it down
    # at each start of the daemon, for good; the Rust limbo's, if it ever said so, stay and are a difference
    if not rust and "passthrough" in out:
        ev, kept = out["passthrough"]["events"], []
        for e in ev:
            kept.append(e)
            if '"teardown_failed","during":"startup reap"' in e:
                guest = json.loads(e)["guest"]
                kept = kept[:-1]
                while kept and json.loads(kept[-1])["guest"] == guest and json.loads(kept[-1])["kind"] in ("guest.stop", "policy.remove"):
                    kept.pop()
        out["passthrough"]["events"] = kept
    # a hold by name without the manifest copy (LIM-5, docs/RUST_PORT.md "Changed since the Go build left"): for a guest with
    # no copy the Rust limbo asks the hypervisor whether it still has it, which Go never did (here: ghost, and office where
    # there is no /dev/kvm to start it, as in CI). `dominfo` only asks; it is left out on both sides, and every command
    # that changes something, and every answer, is still compared.
    out["tools"] = [l for l in out["tools"] if not l.startswith("virsh -c qemu:///system dominfo ")]
    # which started instances are off, asked at the start (LIM-39, the same list): with --from-host the copied state may
    # hold some. The question is left out; what a daemon then does is not, and here (libvirt has no guest) it is nothing.
    out["tools"] = [l for l in out["tools"] if not l.startswith("virsh -c qemu:///system list --name --inactive ")]
    # who runs, asked before each start and for the list (LIM-62, the same list): Go asked only for the list, and without the paused
    # ones. Each side's own words are left out, so the other's would be a difference.
    asked = "virsh -c qemu:///system list --name" + ("" if rust else " --state-running")
    out["tools"] = [l for l in out["tools"] if l != asked]
    # and whether its network was left behind (LIM-61, the same list): Go never asked
    if rust:
        out["tools"] = [l for l in out["tools"] if l != "virsh -c qemu:///system net-list --all --name"]
        # and ufw lets the answer to a guest's DHCP request out (LIM-79, the same list), where this computer has ufw on
        address = re.compile(r"ufw (--force delete )?allow out on lb-\S+ to any port 68 proto udp( comment limbo)?")
        out["tools"] = [l for l in out["tools"] if not address.fullmatch(l)]
    else:
        # Go gave every guest a channel for a guest agent, which no guest has now (LIM-68, the same list)
        channel = '    <channel type="unix">\n      <target type="virtio" name="org.qemu.guest_agent.0"></target>\n    </channel>\n'
        for f in (f for p, f in out["files"].items() if p.endswith(".domain.xml")):
            f["data"] = f["data"].replace(channel, "")
    if rust:
        # and which UUID libvirt's own definition of a guest has, for one from before Limbo wrote it down (LIM-60, the same list)
        out["tools"] = [l for l in out["tools"] if not l.startswith("virsh -c qemu:///system dumpxml --inactive ")]
        # the UUID of a guest's disk (LIM-60): a file beside it, root's alone, and one line of the definition
        for path in [p for p, f in out["files"].items() if p.endswith(".disk.qcow2.uuid") and f["mode"] == "0o600"]:
            del out["files"][path]
        for path, f in out["files"].items():
            if path.endswith(".domain.xml"):
                f["data"] = re.sub(r"(?m)^  <uuid>[0-9a-f-]{36}</uuid>\n", "", f["data"])
                # QEMU gets a file in a folder of others as an open one, and is told that nothing lies below the image (LIM-61)
                f["data"] = re.sub(r'(<source file="[^"]*") fdgroup="[a-z]+">', r"\1>", f["data"])
                f["data"] = f["data"].replace("        <backingStore></backingStore>\n", "")
                # a Windows guest's processors are the cores of one socket (LIM-69)
                f["data"] = re.sub(r'(<cpu mode="host-passthrough">)\n    <topology sockets="1" cores="\d+" threads="1"></topology>\n  </cpu>',
                                   r"\1</cpu>", f["data"])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--go")
    ap.add_argument("--rs")
    ap.add_argument("--out")
    ap.add_argument("--idle", type=float, default=30)
    ap.add_argument("--settle", type=float, default=2)
    ap.add_argument("--inner", action="store_true")
    ap.add_argument("--daemon")
    ap.add_argument("--root")
    ap.add_argument("--images")
    ap.add_argument("--report")
    ap.add_argument("--from-host", action="store_true",
                    help="root only: start both daemons from a copy of this computer's Limbo state and only read")
    args = ap.parse_args()
    if args.inner:
        return inner(args)
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    images = os.path.join(out, "images")
    os.makedirs(images, exist_ok=True)
    os.chmod(images, 0o755)
    write(os.path.join(images, "base.qcow2"), qcow2(10), 0o644)
    # This script and both daemons run inside the namespaces from copies in the scratch folder. Root in a user
    # namespace has no power over files outside it, so as root (--from-host) a script or binary in a home folder
    # (0700, the person's) cannot even be opened there; the copies are the scratch folder owner's.
    bindir = os.path.join(out, "bin")
    os.makedirs(bindir, exist_ok=True)
    os.chmod(bindir, 0o755)
    me = os.path.join(bindir, "daemon-differential.py")
    shutil.copyfile(os.path.abspath(__file__), me)
    os.chmod(me, 0o644)
    copies = {}
    for name, binary in (("go", args.go), ("rs", args.rs)):
        copies[name] = os.path.join(bindir, "limbo-" + name)
        shutil.copyfile(os.path.abspath(binary), copies[name])
        os.chmod(copies[name], 0o755)
    reps = {}
    for name in ("go", "rs"):
        root = os.path.join(out, name)
        build_tree(root, images)
        if args.from_host:
            if os.geteuid() != 0:
                sys.exit("--from-host reads /var/lib/limbo and /etc/limbo: run it as root")
            os.chmod(out, 0o700)
            copy_host_state(root)
        rep = os.path.join(out, name + "-report.json")
        cmd = ["unshare", "-rmnpf", "--mount-proc", "--kill-child", sys.executable, "-I", me, "--inner", "--daemon", copies[name],
               "--root", root, "--images", images, "--report", rep, "--idle", str(args.idle), "--settle", str(args.settle)]
        if args.from_host:
            cmd.append("--from-host")
        r = subprocess.run(cmd)
        if r.returncode != 0:
            sys.exit("%s: the run failed" % name)
        reps[name] = json.load(open(rep))
        reps[name + "_norm"] = normalise(reps[name], root, images, name == "rs")
    a, b = reps["go_norm"], reps["rs_norm"]
    # a run's seed CD is owner-only (LIM-38, docs/RUST_PORT.md "Changed since the Go build left"): Go's 0644 is read as the
    # 0600 the Rust limbo's must have, for a run whose folder is left because its teardown failed
    for path, f in a["files"].items():
        if re.fullmatch(r"state/runs/r\d{8}/seed\.iso", path) and f["mode"] == "0o644":
            f["mode"] = "0o600"
    diffs = []

    def cmp(path, x, y):
        if type(x) != type(y):
            diffs.append((path, x, y))
        elif isinstance(x, dict):
            for k in sorted(set(x) | set(y)):
                cmp(path + "/" + k, x.get(k), y.get(k))
        elif isinstance(x, list):
            if len(x) != len(y):
                diffs.append((path + " (length %d vs %d)" % (len(x), len(y)), x, y))
            for i, (p, q) in enumerate(zip(x, y)):
                cmp("%s[%d]" % (path, i), p, q)
        elif x != y:
            diffs.append((path, x, y))

    cmp("", a, b)
    expected = []
    if not args.from_host:
        for name in ("go", "rs"):
            expected += ["PASSTHROUGH PHASE: %s: %s" % (name, f) for f in passthrough_failures(reps[name])]
            expected += ["STOPPED-GUESTS PHASE: %s: %s" % (name, f) for f in stopped_failures(name, reps[name])]
    json.dump({"go": a, "rs": b, "diffs": [{"at": p, "go": x, "rs": y} for p, x, y in diffs]}, open(os.path.join(out, "differential.json"), "w"), indent=1)
    fig = {k: reps[k]["figures"] for k in ("go", "rs")}
    json.dump(fig, open(os.path.join(out, "figures.json"), "w"), indent=1)
    print("requests: %d, events: %d (go) %d (rs), host commands: %d, state files: %d" % (
        len(a["results"]), len(a["events"]), len(b["events"]), len(a["tools"]), len(a["files"])))
    for k in ("go", "rs"):
        f = fig[k]
        print("%s: start %.2fs; after start %s PSS %s, threads %s; after the script %s PSS %s; idle %ss: %d CPU ticks, %d context switches" % (
            k, f["start_seconds"], f["after_start"].get("VmRSS"), f["after_start"].get("Pss"), f["after_start"].get("Threads"),
            f["after_script"].get("VmRSS"), f["after_script"].get("Pss"), f["idle_seconds"], f["idle_cpu_ticks"], f["idle_ctx_switches"]))
    for f in expected:
        print(f)
    if diffs:
        print("%d DIFFERENCES (details in %s):" % (len(diffs), os.path.join(out, "differential.json")))
        for p, x, y in diffs[:40]:
            print("  %s\n    go: %r\n    rs: %r" % (p, str(x)[:300], str(y)[:300]))
        sys.exit(1)
    if expected:
        sys.exit(1)
    print("NO DIFFERENCE: answers, events, host commands and state files are identical once normalised" +
          ("" if args.from_host else "; the passthrough block outlasted two restarts and ended with the reboot;"
           " only the Rust daemon tore down the guest that had stopped, and only once libvirt could be asked"))


if __name__ == "__main__":
    main()
