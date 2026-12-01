#!/usr/bin/env python3
"""The guest's network through the engine's VPN (--vpn, engine/src/vpn/), on a real guest, against
the other implementations:

  - OpenVPN, against openvpn 2.7 itself (tests/vpn/tunshim.c gives an unprivileged openvpn a
    socketpair for its tun device, wgpeer -tunfd the network behind it): UDP and TCP, tls-auth,
    tls-crypt and tls-crypt-v2, AES-GCM, ChaCha20-Poly1305 and AES-CBC with keys from the PRF,
    compression the server applies (lz4-v2, comp-lzo), a user name and password and a wrong one,
    the server's renegotiation, a server that restarts, a certificate from another CA or for a
    client, and the options that are never run;
  - WireGuard, against wireguard-go itself (tests/vpn/wgpeer: its device over gVisor's userspace
    TCP/IP stack, so no root): the handshake with a preshared key, the guest's sockets (wget by
    address and by a name the tunnel's DNS answers, a large download, an upload through a TCP
    echo, ping), the request API (hfetch), DNS over TCP when the answer is truncated, nothing
    outside AllowedIPs and no name from this computer's resolver, NetworkManager's, Apple's and
    ChromeOS' profiles of the same tunnel, the policy still deciding
    (--deny, --allow by name, loopback), a peer that restarts, a peer that is not there, a file
    written wrong, and the app's network.vpn (--stdio);
  - IKEv2/IPsec, against strongSwan's charon itself (tests/vpn/build-strongswan.sh: its
    userspace IPsec, kernel-libipsec, on tunshim's tun device, on ports above 1024; a small
    relay plays port 500 where a test needs it): a pre-shared key, certificates (ipsec.conf),
    EAP-MSCHAPv2 and a wrong password, the server's INVALID_KE_PAYLOAD, traffic selectors,
    fragmented IKE_AUTH both ways, rekeying from both sides (with PFS), a server that restarts
    (DPD), reauthentication, the Delete on exit, a .sswan with a PKCS#12 and a .mobileconfig,
    servers that must not be accepted (another CA, another name) and files written wrong, and
    Windows' phonebook and ProfileXML, NetworkManager's and ChromeOS' profiles; then
    two authentication rounds, EAP-TLS, PEAP and EAP-TTLS over TLS 1.2 and 1.3, EAP-only,
    REDIRECT (of a session, and in IKE_SA_INIT with a forged one ignored), and MOBIKE (a NAT's
    new mapping, the server found at another address) with relays playing NATs and gateways;
  - SSTP, against SoftEther's vpnserver (tests/vpn/build-softether.sh; SecureNAT, its user-mode
    NAT and DHCP, is the network behind it, so no root): NetworkManager's profile with MS-CHAPv2
    (by address, 3 MB, the tunnel's DNS, ping), a wrong password, PAP when MS-CHAPv2 is refused,
    EAP-TLS with a client certificate, the server's certificate (another CA, ignore-cert-warn,
    another name), an HTTP proxy, a Windows phonebook and ProfileXML, a pppd peers file running
    sstpc, a server that restarts, and the call's end on exit;
  - L2TP/IPsec, against the same SoftEther (tests/vpn/portshim.c gives it UDP 500, 4500 and 1701
    on unprivileged ports): NetworkManager's profile (IKEv1 Main and Quick Mode with a pre-shared
    key, ESP in UDP, MS-CHAPv2; by address, 3 MB, DNS, ping), named proposals (3DES), a wrong key
    and a wrong password, L2TP without IPsec, a Windows phonebook and ProfileXML, an Apple
    .mobileconfig, xl2tpd.conf and ipsec.conf, rekeying both SAs, a server that restarts, and the
    Deletes on exit;
  - OpenConnect, against ocserv (tests/vpn/get-ocserv.sh; tunshim gives it a tun device and a uid
    of 0, wgpeer -tunfd the network behind it): NetworkManager's profile with its saved login fields
    (by address, by the pushed DNS, 4 MB, ping, the split route, the BYE), a wrong password, the
    server's certificate (another CA, pinned two ways), a client certificate, Cisco's AnyConnect
    profile and Apple's, a server that restarts, and a rekey as a new tunnel.

  python3 tests/test_vpn.py   engine/target/release/collabo-core-engine and the build's images,
                              or the runtime COLLABO_RUNTIME names

COLLABO_VPN_ONLY=ikev2 (or wireguard, openvpn, sstp, l2tp, openconnect; with commas) runs only those protocols' tests;
COLLABO_IKE_CASES=rounds,eap-tls,peap,ttls,eap-only,redirect,mobike only those later IKEv2 ones.
Needs Go (COLLABO_GO, ~/.cache/collabo-vpn-test/go/bin/go or go on PATH; it fetches gVisor the
first time) and a wireguard-go checkout (WIREGUARD_GO, default ~/workspace/original/wireguard-go),
and Python's cryptography for the keys; for IKEv2 strongSwan built into
~/.cache/collabo-vpn-test/strongswan, for SSTP and L2TP SoftEther built into ~/.cache/collabo-vpn-test/softether-build,
for OpenConnect ocserv unpacked into ~/.cache/collabo-vpn-test/debs/oc/root (tests/vpn/get-ocserv.sh);
each part is skipped without what it needs.
"""
import base64
import hashlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
runtime = os.environ.get("COLLABO_RUNTIME")
if runtime:
    images = Path(runtime) / "app" / "images"
    ENGINE = [str(Path(runtime) / "bin" / "collabo-core-engine"), "--kernel", str(images / "vmlinux.wasm"),
              "--initramfs", str(images / "initramfs.cpio")]
else:
    ENGINE = [str(ROOT / "engine/target/release/collabo-core-engine"), "--kernel", str(ROOT / "kernel/linux/vmlinux.wasm"),
              "--initramfs", str(ROOT / "userspace/out/initramfs.cpio")]
CACHE = Path.home() / ".cache" / "collabo-vpn-test"

failures = 0
# COLLABO_VPN_ONLY=ikev2 (or wireguard, openvpn, sstp, l2tp, openconnect; several with commas): only those protocols' tests.
ONLY = [p for p in os.environ.get("COLLABO_VPN_ONLY", "").lower().split(",") if p]


def want(protocol):
    return not ONLY or protocol in ONLY


def check(ok, what, detail=""):
    global failures
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        failures += 1
        if detail:
            print("     " + str(detail)[-2500:].replace("\n", "\n     "))


def log_lines(err, *marks):
    return "\n".join(line for line in err.splitlines() if any(mark in line for mark in marks or ("[network]", "[vpn]", "collabo-core:", "wget:", "hfetch:")))


def guest(script, *options, timeout=300):
    """`sh -c script` in the guest, the network log on stderr: (exit status, stdout, stderr)."""
    run = subprocess.run(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", *options, "--cwd", "/tmp", "--", "sh", "-c", script],
                         capture_output=True, timeout=timeout)
    return run.returncode, run.stdout.decode(errors="replace"), run.stderr.decode(errors="replace")


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# --- what the test needs --------------------------------------------------------------------------
try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
except ImportError:
    print("skip: no Python cryptography (for the WireGuard keys)")
    sys.exit(0)

go = os.environ.get("COLLABO_GO") or (str(CACHE / "go/bin/go") if (CACHE / "go/bin/go").exists() else shutil.which("go"))
wireguard_go = Path(os.environ.get("WIREGUARD_GO", Path.home() / "workspace/original/wireguard-go"))
peer_binary = CACHE / "wgpeer" / "wgpeer"
source = ROOT / "tests/vpn/wgpeer/main.go"
if not peer_binary.exists() or peer_binary.stat().st_mtime < source.stat().st_mtime:
    if not go or not (wireguard_go / "go.mod").exists():
        print(f"skip: no Go ({go}) or no wireguard-go checkout ({wireguard_go}) to build tests/vpn/wgpeer")
        sys.exit(0)
    build = peer_binary.parent
    build.mkdir(parents=True, exist_ok=True)
    shutil.copy(source, build / "main.go")
    (build / "go.mod").write_text(f"module wgpeer\n\ngo 1.23.1\n\nrequire golang.zx2c4.com/wireguard v0.0.0\n\n"
                                  f"replace golang.zx2c4.com/wireguard => {wireguard_go}\n")
    env = dict(os.environ, GOFLAGS="-buildvcs=false", GOTOOLCHAIN="local", GOPATH=str(CACHE / "gopath"))
    for step in (["mod", "tidy"], ["build", "-o", "wgpeer", "."]):
        done = subprocess.run([go, *step], cwd=build, env=env, capture_output=True, text=True)
        if done.returncode != 0:
            print(f"FAIL building tests/vpn/wgpeer: go {' '.join(step)}\n{done.stderr[-2000:]}")
            sys.exit(1)


def keypair():
    private = X25519PrivateKey.generate()
    raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode(), base64.b64encode(public).decode()


ENGINE_KEY, ENGINE_PUBLIC = keypair()
PEER_KEY, PEER_PUBLIC = keypair()
PSK = base64.b64encode(os.urandom(32)).decode()
PORT = free_udp_port()


class Peer:
    """wgpeer at 127.0.0.1:PORT, the same keys every time it starts."""

    def __init__(self):
        self.process = None

    def start(self, psk=PSK):
        self.process = subprocess.Popen([str(peer_binary), "-port", str(PORT), "-key", PEER_KEY, "-peer", ENGINE_PUBLIC, "-psk", psk],
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in self.process.stdout:
            if line.strip() == "READY":
                return
        raise RuntimeError("wgpeer did not start")

    def stop(self):
        if self.process:
            self.process.kill()
            self.process.wait()
            self.process = None


work = Path(tempfile.mkdtemp(prefix="collabo-vpn-"))


def wg_conf(name="wg0.conf", endpoint=None, extra_interface="", allowed="10.66.0.0/16", psk=PSK):
    text = (f"[Interface]\nPrivateKey = {ENGINE_KEY}\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1\n{extra_interface}\n"
            f"[Peer]\nPublicKey = {PEER_PUBLIC}\nPresharedKey = {psk}\nAllowedIPs = {allowed}\n"
            f"Endpoint = {endpoint or f'127.0.0.1:{PORT}'}\n")
    path = work / name
    path.write_text(text)
    return str(path)


if want("wireguard"):
    peer = Peer()
    peer.start()
    WG = wg_conf()
    try:
        # --- the guest's sockets ---------------------------------------------------------------------
        size = 8_000_000
        expected = hashlib.md5(bytes(i % 251 for i in range(size))).hexdigest()
        started = time.monotonic()
        code, out, err = guest(
            "wget -q -T 10 -O - http://10.66.0.1/; echo wget=$?; wget -q -T 10 -O - http://web.vpn.test/; echo name=$?;"
            f" wget -q -T 60 -O /tmp/big 'http://10.66.0.1/bytes?n={size}'; echo big=$?; md5sum /tmp/big;"
            " head -c 1500000 /dev/urandom > /tmp/up; nc -w 3 10.66.0.1 7 < /tmp/up > /tmp/down; md5sum /tmp/up /tmp/down;"
            " ping -c 2 -W 3 10.66.0.1; echo ping=$?",
            "--vpn", WG)
        elapsed = time.monotonic() - started
        check("hello from wireguard-go, you are 10.66.0.2\nwget=0" in out, "wget by address: through the tunnel, from the tunnel's address", out + log_lines(err))
        check("hello from wireguard-go, you are 10.66.0.2\nname=0" in out and 'Dns { host: "web.vpn.test", addresses: ["10.66.0.1"]' in err,
              "wget by a name the tunnel's DNS server answers", out + log_lines(err))
        check("big=0" in out and f"{expected}  /tmp/big" in out, f"an {size // 1_000_000} MB download arrives whole ({elapsed:.1f} s for the whole script)", out)

        sums = [line.split()[0] for line in out.splitlines() if line.endswith("/tmp/up") or line.endswith("/tmp/down")]
        check(len(sums) == 2 and sums[0] == sums[1], "1.5 MB through the peer's TCP echo comes back the same", out)
        check("2 packets received" in out and "ping=0" in out and "Ping { ip: \"10.66.0.1\", rtt: Some(" in err, "ping through the tunnel", out + log_lines(err))
        check("collabo-core: VPN" not in err, "exec stays quiet about a VPN that came up", log_lines(err, "collabo-core:"))

        # Other programs' profiles of the same tunnel: NetworkManager's keyfile, the WireGuard app's
        # .mobileconfig payload, ChromeOS' .onc.
        (work / "wg0.nmconnection").write_text(
            f"[connection]\nid=wg0\nuuid=8a4b0f4e-0000-4000-8000-000000000010\ntype=wireguard\ninterface-name=wg0\n\n[wireguard]\nprivate-key={ENGINE_KEY}\n\n"
            f"[wireguard-peer.{PEER_PUBLIC}]\nendpoint=127.0.0.1:{PORT}\npreshared-key={PSK}\npreshared-key-flags=0\nallowed-ips=10.66.0.0/16;\n\n"
            "[ipv4]\naddress1=10.66.0.2/32\ndns=10.66.0.1;\nmethod=manual\n\n[ipv6]\naddr-gen-mode=default\nmethod=disabled\n")
        wg_quick = (work / "wg0.conf").read_text()
        (work / "wg0.mobileconfig").write_text(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>PayloadContent</key><array><dict>"
            "<key>PayloadType</key><string>com.apple.vpn.managed</string><key>VPNType</key><string>VPN</string><key>VPNSubType</key><string>com.wireguard.ios</string>"
            f"<key>VendorConfig</key><dict><key>WgQuickConfig</key><string>{wg_quick}</string></dict></dict></array>"
            "<key>PayloadType</key><string>Configuration</string></dict></plist>\n")
        (work / "wg0.onc").write_text(json.dumps({"Type": "UnencryptedConfiguration", "NetworkConfigurations": [{"GUID": "wg0", "Name": "wg0", "Type": "VPN", "VPN": {
            "Type": "WireGuard", "WireGuard": {"PrivateKey": ENGINE_KEY, "IPAddresses": ["10.66.0.2/32"], "Peers": [
                {"PublicKey": PEER_PUBLIC, "PresharedKey": PSK, "AllowedIPs": "10.66.0.0/16", "Endpoint": f"127.0.0.1:{PORT}"}]}}}]}))
        for name in ("wg0.nmconnection", "wg0.mobileconfig", "wg0.onc"):
            code, out, err = guest("wget -q -T 10 -O - http://10.66.0.1/; echo wget=$?", "--vpn", str(work / name))
            check("you are 10.66.0.2\nwget=0" in out, f"WireGuard from {name.split('.')[1]}'s profile", out + log_lines(err))

        # --- what does not go through it ------------------------------------------------------------
        code, out, err = guest("wget -q -T 10 -O - http://1.1.1.1/; echo outside=$?; nslookup example.com; echo dns=$?; "
                               "hfetch http://web.vpn.test/; echo api=$?; hfetch http://1.1.1.1/; echo api_outside=$?; "
                               "nslookup many.vpn.test >/dev/null; nslookup nothing.vpn.test; echo nx=$?",
                               "--vpn", WG)
        check("outside=1" in out and "1.1.1.1 is outside the VPN (it carries 10.66.0.0/16)" in err,
              "an address outside AllowedIPs is refused, not sent around the tunnel", out + log_lines(err))
        check("example.com: no such name (VPN DNS 10.66.0.1)" in err, "a name goes to the tunnel's DNS only (no answer from this computer's resolver)",
              log_lines(err, "example.com"))
        check("hello from wireguard-go, you are 10.66.0.2\napi=0" in out, "the request API (hfetch) goes through the tunnel and its DNS", out + log_lines(err))
        check("api_outside=0" not in out and "outside the VPN" in log_lines(err, "1.1.1.1"), "the request API cannot leave the tunnel either", out + log_lines(err, "1.1.1.1"))
        many = [line for line in err.splitlines() if 'host: "many.vpn.test"' in line]
        check(many and many[0].count("10.66.1.") == 120, "a truncated DNS answer is asked again over TCP (120 addresses)", many[:1])
        check("nx=1" in out or "NXDOMAIN" in out, "a name the tunnel's DNS does not know does not resolve", out)

        # --- the policy still decides ---------------------------------------------------------------
        code, out, err = guest("wget -q -T 10 -O - http://10.66.0.1/; echo denied=$?; wget -q -T 10 -O - http://web.vpn.test/; echo name=$?",
                               "--vpn", WG, "--deny", "10.66.0.1")
        check("denied=1" in out and "name=1" in out and "matches the deny rule" in err,
              "--deny an address inside the tunnel: refused, by address and by name", out + log_lines(err))
        code, out, err = guest("wget -q -T 10 -O - http://web.vpn.test/; echo name=$?; wget -q -T 10 -O - http://other.vpn.test/; echo other=$?",
                               "--vpn", WG, "--allow", "web.vpn.test")
        check("name=0" in out and "other=1" in out and 'host: "other.vpn.test", addresses: [], blocked: true' in err,
              "--allow one name: it goes through the tunnel, another name is refused at DNS", out + log_lines(err))

        class Local(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("content-length", "9")
                self.end_headers()
                self.wfile.write(b"local-ok\n")

            def log_message(self, *args):
                pass

        local = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Local)
        threading.Thread(target=local.serve_forever, daemon=True).start()
        lport = local.server_address[1]
        code, out, err = guest(f"wget -q -T 10 -O - http://192.0.2.1:{lport}/; echo loop=$?", "--vpn", WG, "--allow-loopback")
        check("local-ok\nloop=0" in out, "--allow-loopback: this computer's own service is reached directly, as before", out + log_lines(err))
        code, out, err = guest(f"wget -q -T 10 -O - http://192.0.2.1:{lport}/; echo loop=$?", "--vpn", WG)
        check("loop=1" in out and "192.0.2.1 = its localhost) are not allowed" in err, "without it, this computer stays refused", out + log_lines(err))
        local.shutdown()

        # --- a peer that restarts: the next handshake brings the tunnel back --------------------------
        process = subprocess.Popen(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", WG, "--cwd", "/tmp", "--", "sh", "-c",
                                   "wget -q -T 10 -O - http://10.66.0.1/; echo first=$?; echo first-done >&2; sleep 4;"
                                   " wget -q -T 60 -O - http://10.66.0.1/; echo second=$?"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        seen = []
        for line in process.stderr:
            seen.append(line)
            if "first-done" in line:
                break
        peer.stop()
        peer.start()
        restarted = time.monotonic()
        out, rest = process.communicate(timeout=180)
        check("first=0" in out and "hello from wireguard-go, you are 10.66.0.2\nsecond=0" in out,
              f"the peer restarts (its session gone): the tunnel handshakes again and carries on ({time.monotonic() - restarted:.0f} s)",
              out + log_lines("".join(seen) + rest))

        # --- a peer that is not there ---------------------------------------------------------------
        dead = wg_conf("dead.conf", endpoint=f"127.0.0.1:{free_udp_port()}")
        code, out, err = guest("wget -q -T 10 -O - http://web.vpn.test/; echo wget=$?", "--vpn", dead)
        check("wget=1" in out and "VPN WireGuard (dead.conf): not up yet (handshake with 127.0.0.1:" in err
              and "timed out (the VPN is not connected yet (handshake with 127.0.0.1:" in err,
              "no answer from the peer: said at start, and a name fails saying why", out + log_lines(err))
        wrong_psk = wg_conf("psk.conf", psk=base64.b64encode(os.urandom(32)).decode())
        code, out, err = guest("wget -q -T 10 -O - http://10.66.0.1/; echo wget=$?", "--vpn", wrong_psk)
        check("wget=1" in out and "not up yet" in err, "a wrong preshared key: no session, nothing goes", out + log_lines(err))

        # --- a file written wrong -------------------------------------------------------------------
        broken = work / "broken.conf"
        broken.write_text(Path(WG).read_text().replace("Address = 10.66.0.2/32\n", ""))
        code, out, err = guest("true", "--vpn", str(broken))
        check(code != 0 and "broken.conf: no Address in [Interface]" in err, "a file without Address: the engine does not start", err[-400:])
        hooks = wg_conf("hooks.conf", extra_interface="PostUp = touch /tmp/collabo-vpn-hook\nTable = off")
        code, out, err = guest("wget -q -T 10 -O - http://10.66.0.1/ >/dev/null; echo wget=$?", "--vpn", hooks)
        check("wget=0" in out and "PostUp (line 5) is wg-quick's command for this computer; the engine's tunnel does not run it" in err
              and not Path("/tmp/collabo-vpn-hook").exists(), "wg-quick's PostUp and Table are named and never run", log_lines(err, "collabo-core:"))

        # --- the app's network.vpn (--stdio) --------------------------------------------------------
        app = subprocess.Popen(ENGINE + ["--stdio"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        events = []

        def call(number, method, params):
            app.stdin.write(json.dumps({"id": number, "method": method, "params": params}) + "\n")
            app.stdin.flush()
            for line in app.stdout:
                message = json.loads(line)
                # (a network event has an "id" of its own: the connection's)
                if message.get("id") == number and "event" not in message:
                    return message
                events.append(message)
            raise RuntimeError("the engine ended")

        text = Path(WG).read_text()
        started = call(1, "start", {"config": {"python": False, "tools": False, "network": {"vpn": {"config": text}}}})
        answer = call(2, "exec", {"argv": ["sh", "-c", "wget -q -T 10 -O - http://web.vpn.test/"], "cwd": "/tmp"})
        output = base64.b64decode(answer.get("result", {}).get("stdoutBase64", "")).decode(errors="replace")
        vpn_events = [e for e in events if e.get("event") == "vpn"]
        check("result" in started and "you are 10.66.0.2" in output and any(e.get("status") == "up" for e in vpn_events),
              "app: start with network.vpn {config}: vpn events, and the guest goes through the tunnel", (started, output, vpn_events))
        check(ENGINE_KEY not in json.dumps(started) and ENGINE_KEY not in json.dumps(events), "app: the configuration's private key is never echoed back",
              json.dumps(started)[:600])
        call(3, "stop", {})
        app.stdin.close()
        app.wait(timeout=60)
        app = subprocess.Popen(ENGINE + ["--stdio"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        wrong = call(1, "start", {"config": {"python": False, "tools": False, "network": {"vpn": {"config": "[Interface]\nPrivateKey = x\n"}}}})
        check(wrong.get("error", {}).get("kind") == "bad-request" and "line 2: PrivateKey is not" in wrong["error"].get("message", ""),
              "app: a configuration written wrong: bad-request, and why", wrong)
        app.stdin.close()
        app.wait(timeout=60)
    finally:
        peer.stop()
        shutil.rmtree(work, ignore_errors=True)


# === OpenVPN, against openvpn itself ===============================================================
# The server is openvpn 2.x (OPENVPN, default the one apt-get download unpacked into
# ~/.cache/collabo-vpn-test/debs/root), unprivileged: tests/vpn/tunshim.c gives it a socketpair
# as its tun device, and wgpeer -tunfd puts the same services (10.8.0.1) on the other end.
openvpn_root = CACHE / "debs/root"
OPENVPN = os.environ.get("OPENVPN") or (str(openvpn_root / "usr/sbin/openvpn") if (openvpn_root / "usr/sbin/openvpn").exists() else shutil.which("openvpn"))
compiler = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang-19") or shutil.which("clang")
if not want("openvpn"):
    pass
elif not OPENVPN or not compiler:
    print(f"skip OpenVPN: no openvpn ({OPENVPN}) or no C compiler for tests/vpn/tunshim.c")
else:
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    ow = Path(tempfile.mkdtemp(prefix="collabo-ovpn-"))
    subprocess.run([compiler, "-shared", "-fPIC", "-O2", "-o", str(ow / "tunshim.so"), str(ROOT / "tests/vpn/tunshim.c"), "-ldl"], check=True)
    libraries = openvpn_root / "usr/lib/x86_64-linux-gnu"
    ovpn_env = dict(os.environ, LD_LIBRARY_PATH=str(libraries)) if libraries.exists() else dict(os.environ)

    now = datetime.datetime.now(datetime.timezone.utc)

    def dn(cn):
        return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "KR"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "collaboCore test"),
                          x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def pem(key):
        fmt = serialization.PrivateFormat.TraditionalOpenSSL if isinstance(key, rsa.RSAPrivateKey) else serialization.PrivateFormat.PKCS8
        return key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption()).decode()

    def make_ca(cn):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (x509.CertificateBuilder().subject_name(dn(cn)).issuer_name(dn(cn)).public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True).sign(key, hashes.SHA256()))
        return key, cert

    def make_leaf(ca, cn, usage, serial, kind="rsa"):
        ca_key, ca_cert = ca
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if kind == "rsa" else ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(dn(cn)).issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(serial)
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
                .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True).sign(ca_key, hashes.SHA256()))
        return pem(key), cert.public_bytes(serialization.Encoding.PEM).decode()

    CA = make_ca("Test CA")
    CA_PEM = CA[1].public_bytes(serialization.Encoding.PEM).decode()
    OTHER_CA_PEM = make_ca("Another CA")[1].public_bytes(serialization.Encoding.PEM).decode()
    SERVER_KEY, SERVER_CERT = make_leaf(CA, "server", ExtendedKeyUsageOID.SERVER_AUTH, 2)
    CLIENT_KEY, CLIENT_CERT = make_leaf(CA, "client", ExtendedKeyUsageOID.CLIENT_AUTH, 3, "ec")
    ROGUE_KEY, ROGUE_CERT = make_leaf(CA, "server", ExtendedKeyUsageOID.CLIENT_AUTH, 4)
    for name, text in (("ca.crt", CA_PEM), ("server.key", SERVER_KEY), ("server.crt", SERVER_CERT), ("rogue.key", ROGUE_KEY), ("rogue.crt", ROGUE_CERT)):
        (ow / name).write_text(text)
    genkey = lambda *args: subprocess.run([OPENVPN, *args], cwd=ow, env=ovpn_env, check=True, capture_output=True)
    genkey("--genkey", "secret", "ta.key")
    genkey("--genkey", "tls-crypt-v2-server", "v2srv.key")
    genkey("--tls-crypt-v2", "v2srv.key", "--genkey", "tls-crypt-v2-client", "v2cli.key")
    (ow / "check.sh").write_text('#!/bin/sh\n[ "$username" = "alice" ] && [ "$password" = "s3cret pass" ]\n')
    (ow / "check.sh").chmod(0o755)

    def free_tcp_port():
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    class OpenVpnServer:
        def __init__(self, extra, proto="udp", cert="server"):
            self.port = free_udp_port() if proto == "udp" else free_tcp_port()
            self.text = (f"dev tun\nproto {'udp' if proto == 'udp' else 'tcp-server'}\nport {self.port}\nlocal 127.0.0.1\n"
                         f"server 10.8.0.0 255.255.255.0\ntopology subnet\nca ca.crt\ncert {cert}.crt\nkey {cert}.key\ndh none\n"
                         'push "dhcp-option DNS 10.8.0.1"\npush "route 10.9.0.0 255.255.255.0"\nkeepalive 10 60\n'
                         f"ifconfig-noexec\nroute-noexec\ndisable-dco\nverb 4\n{extra}\n")
            self.processes = []

        def start(self):
            (ow / "server.conf").write_text(self.text)
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            self.log = open(ow / "server.log", "w")
            stack = subprocess.Popen([str(peer_binary), "-tunfd", str(a.fileno()), "-addr", "10.8.0.1"], pass_fds=[a.fileno()],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            stack.stdout.readline()
            env = dict(ovpn_env, LD_PRELOAD=str(ow / "tunshim.so"), COLLABO_TUN_FD=str(b.fileno()))
            server = subprocess.Popen([OPENVPN, "--config", "server.conf"], cwd=ow, pass_fds=[b.fileno()], env=env, stdout=self.log, stderr=subprocess.STDOUT)
            a.close()
            b.close()
            self.processes = [stack, server]
            for _ in range(100):
                time.sleep(0.05)
                if "Initialization Sequence Completed" in (ow / "server.log").read_text():
                    return self
            raise RuntimeError("openvpn did not start:\n" + (ow / "server.log").read_text()[-2000:])

        def stop(self):
            for process in self.processes:
                process.kill()
                process.wait()
            self.processes = []

        def logged(self):
            return (ow / "server.log").read_text()

    def client_conf(server, extra="", ca=CA_PEM, cert=True, name="client.ovpn", proto="udp"):
        text = f"client\ndev tun\nproto {proto}\nremote 127.0.0.1 {server.port}\nremote-cert-tls server\nverify-x509-name server name\n{extra}\n<ca>\n{ca}</ca>\n"
        if cert:
            text += f"<cert>\n{CLIENT_CERT}</cert>\n<key>\n{CLIENT_KEY}</key>\n"
        path = ow / name
        path.write_text(text)
        return str(path)

    def inline(tag, file):
        return f"<{tag}>\n{(ow / file).read_text()}</{tag}>\n"

    BASICS = ("wget -q -T 15 -O - http://10.8.0.1/; echo wget=$?; wget -q -T 15 -O - http://web.vpn.test/; echo name=$?;"
              " wget -q -T 60 -O /tmp/big 'http://10.8.0.1/bytes?n=4000000'; md5sum /tmp/big; ping -c 1 -W 3 10.8.0.1; echo ping=$?")
    BIG = hashlib.md5(bytes(i % 251 for i in range(4_000_000))).hexdigest()

    def basics(what, out, err, server):
        ok = ("hello from wireguard-go, you are 10.8.0.2\nwget=0" in out and "you are 10.8.0.2\nname=0" in out
              and f"{BIG}  /tmp/big" in out and "ping=0" in out)
        check(ok, what, out + log_lines(err) + "\n--- server ---\n" + server.logged()[-1500:])

    try:
        # UDP, tls-auth, an EC client certificate, verify-x509-name, remote-cert-tls: what the server agreed.
        server = OpenVpnServer("tls-auth ta.key 0").start()
        conf = client_conf(server, "key-direction 1\n" + inline("tls-auth", "ta.key"))
        code, out, err = guest(BASICS + "; wget -q -T 10 -O - http://1.1.1.1/; echo outside=$?", "--vpn", conf)
        basics("OpenVPN over UDP with tls-auth: by address, by the pushed DNS, 4 MB, ping", out, err, server)
        log = server.logged()
        check("Outgoing Data Channel: Cipher 'AES-256-GCM' initialized" in log and "peer-id 0" in log and "Control Channel: TLSv1.3" in log
              and "protocol-flags cc-exit tls-ekm" in log,
              "the server negotiated AES-256-GCM with a peer id, TLS 1.3 and keys from TLS's exporter", log[-1500:])
        check("outside=1" in out and "1.1.1.1 is outside the VPN (it carries 10.9.0.0/24" in err and "10.8.0.0/24" in log_lines(err, "1.1.1.1"),
              "an address the server does not route is refused, not sent around the tunnel", log_lines(err, "1.1.1.1"))

        # The same server from NetworkManager-openvpn's keyfile (its files beside it).
        (ow / "nm-client.crt").write_text(CLIENT_CERT)
        (ow / "nm-client.key").write_text(CLIENT_KEY)
        (ow / "office.nmconnection").write_text(
            "[connection]\nid=office\nuuid=8a4b0f4e-0000-4000-8000-000000000011\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\n"
            f"remote=127.0.0.1:{server.port}:udp\nconnection-type=tls\nca={ow / 'ca.crt'}\ncert={ow / 'nm-client.crt'}\nkey={ow / 'nm-client.key'}\n"
            f"ta={ow / 'ta.key'}\nta-dir=1\nremote-cert-tls=server\nverify-x509-name=name:server\ndev=tun\n\n[ipv4]\nmethod=auto\n")
        code, out, err = guest("wget -q -T 15 -O - http://10.8.0.1/; echo wget=$?", "--vpn", str(ow / "office.nmconnection"))
        check("you are 10.8.0.2\nwget=0" in out, "OpenVPN from NetworkManager-openvpn's profile (ca, cert, key, ta with its direction)", out + log_lines(err))
        check("VPN OpenVPN (client.ovpn): up" not in err, "exec stays quiet about it", log_lines(err, "collabo-core:"))
        server.stop()

        # The client's certificate, key and CA in a PKCS#12 (pkcs12, its password from askpass).
        openssl = shutil.which("openssl")
        if openssl:
            server = OpenVpnServer("tls-auth ta.key 0").start()
            (ow / "client-all.pem").write_text(CLIENT_CERT + CLIENT_KEY)
            subprocess.run([openssl, "pkcs12", "-export", "-in", str(ow / "client-all.pem"), "-certfile", str(ow / "ca.crt"), "-out", str(ow / "client.p12"),
                            "-passout", "pass:p12 secret"], check=True, capture_output=True)
            (ow / "p12pass.txt").write_text("p12 secret\n")
            (ow / "p12.ovpn").write_text(f"client\ndev tun\nproto udp\nremote 127.0.0.1 {server.port}\nremote-cert-tls server\nverify-x509-name server name\n"
                                         f"key-direction 1\npkcs12 client.p12\naskpass p12pass.txt\n{inline('tls-auth', 'ta.key')}")
            code, out, err = guest("wget -q -T 15 -O - http://10.8.0.1/; echo wget=$?", "--vpn", str(ow / "p12.ovpn"))
            check("you are 10.8.0.2\nwget=0" in out, "OpenVPN with pkcs12 (certificate, key and CA in it) and askpass", out + log_lines(err) + server.logged()[-1500:])
            server.stop()

        # TCP, tls-crypt, ChaCha20-Poly1305.
        server = OpenVpnServer("tls-crypt ta.key\ndata-ciphers CHACHA20-POLY1305", proto="tcp").start()
        conf = client_conf(server, inline("tls-crypt", "ta.key"), proto="tcp")
        code, out, err = guest(BASICS, "--vpn", conf)
        basics("OpenVPN over TCP with tls-crypt", out, err, server)
        check("Outgoing Data Channel: Cipher 'CHACHA20-POLY1305' initialized" in server.logged(), "… and CHACHA20-POLY1305, which the server asked for", server.logged()[-800:])
        server.stop()

        # tls-crypt-v2 (the server unwraps the client's own key).
        server = OpenVpnServer("tls-crypt-v2 v2srv.key").start()
        conf = client_conf(server, inline("tls-crypt-v2", "v2cli.key"))
        code, out, err = guest("wget -q -T 15 -O - http://web.vpn.test/; echo name=$?", "--vpn", conf)
        check("you are 10.8.0.2\nname=0" in out, "OpenVPN with tls-crypt-v2", out + log_lines(err) + server.logged()[-1500:])
        server.stop()

        # AES-256-CBC with an HMAC, keys from the TLS 1.0 PRF (a server older than 2.6 has no EKM).
        server = OpenVpnServer("tls-auth ta.key 0\ndata-ciphers AES-256-CBC\nauth SHA256").start()
        conf = client_conf(server, "key-direction 1\ncipher AES-256-CBC\nauth SHA256\n" + inline("tls-auth", "ta.key"))
        run = subprocess.run(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", conf, "--cwd", "/tmp", "--", "sh", "-c", BASICS],
                             capture_output=True, timeout=300, env=dict(os.environ, COLLABO_OPENVPN_NO_EKM="1"))
        out, err = run.stdout.decode(errors="replace"), run.stderr.decode(errors="replace")
        basics("OpenVPN with AES-256-CBC + HMAC-SHA256, keys from the PRF (no EKM)", out, err, server)
        check("Outgoing Data Channel: Cipher 'AES-256-CBC' initialized" in server.logged() and "Outgoing Data Channel: Using 256 bit message hash 'SHA256'" in server.logged() and "tls-ekm" not in server.logged().split("PUSH_REPLY")[-1].split("\n")[0],
              "… the server used them too", server.logged()[-800:])
        server.stop()

        # Compression: the server compresses what it sends (lz4-v2, then comp-lzo's LZO).
        for what, extra, client_extra in (("compress lz4-v2", 'compress lz4-v2\nallow-compression yes\npush "compress lz4-v2"', ""),
                                          ("comp-lzo (LZO)", "comp-lzo yes\nallow-compression yes\npush \"comp-lzo yes\"", "comp-lzo\nallow-compression yes")):
            server = OpenVpnServer("tls-auth ta.key 0\n" + extra).start()
            conf = client_conf(server, "key-direction 1\n" + client_extra + "\n" + inline("tls-auth", "ta.key"))
            code, out, err = guest(BASICS, "--vpn", conf)
            basics(f"OpenVPN with {what}: what the server compressed arrives whole", out, err, server)
            server.stop()

        # A user name and password (auth-user-pass, checked by the server's script).
        server = OpenVpnServer("tls-auth ta.key 0\nscript-security 3\nauth-user-pass-verify check.sh via-env\nverify-client-cert none\nusername-as-common-name").start()
        conf = client_conf(server, "key-direction 1\nauth-user-pass\n" + inline("tls-auth", "ta.key"), cert=False)
        code, out, err = guest("wget -q -T 15 -O - http://10.8.0.1/; echo wget=$?", "--vpn", conf, "--vpn-user", "alice", "--vpn-password", "s3cret pass")
        check("you are 10.8.0.2\nwget=0" in out, "OpenVPN with a user name and password, no client certificate", out + log_lines(err) + server.logged()[-1500:])
        code, out, err = guest("wget -q -T 5 -O - http://10.8.0.1/; echo wget=$?", "--vpn", conf, "--vpn-user", "alice", "--vpn-password", "wrong")
        check("wget=1" in out and "refused the user name or password (AUTH_FAILED); not trying again" in err,
              "a wrong password: AUTH_FAILED, said, and not tried again", out + log_lines(err))
        code, out, err = guest("true", "--vpn", conf)
        check(code != 0 and "auth-user-pass names no file: give the user name and password" in err, "auth-user-pass without them: the engine says what it needs", err[-300:])
        server.stop()

        # The server renegotiates (reneg-sec 6): traffic goes on across the new key.
        server = OpenVpnServer("tls-auth ta.key 0\nreneg-sec 6").start()
        conf = client_conf(server, "key-direction 1\n" + inline("tls-auth", "ta.key"))
        code, out, err = guest("wget -q -T 15 -O - http://10.8.0.1/; echo first=$?; sleep 10; wget -q -T 15 -O - http://10.8.0.1/; echo second=$?;"
                               " sleep 8; wget -q -T 15 -O - http://10.8.0.1/; echo third=$?", "--vpn", conf, timeout=400)
        log = server.logged()
        check("first=0" in out and "second=0" in out and "third=0" in out and log.count("TLS: soft reset") >= 2,
              f"renegotiation: {log.count('TLS: soft reset')} new keys from the server, traffic across them", out + log[-1500:])
        server.stop()

        # The server restarts: the client notices (ping-restart, as openvpn's own client does) and
        # connects again by itself.
        server = OpenVpnServer("tls-auth ta.key 0\nkeepalive 2 10").start()
        conf = client_conf(server, "key-direction 1\n" + inline("tls-auth", "ta.key"))
        process = subprocess.Popen(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", conf, "--cwd", "/tmp", "--", "sh", "-c",
                                   "wget -q -T 10 -O - http://10.8.0.1/; echo first=$?; echo first-done >&2; sleep 3;"
                                   " wget -q -T 60 -O - http://10.8.0.1/; echo second=$?"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        seen = []
        for line in process.stderr:
            seen.append(line)
            if "first-done" in line:
                break
        server.stop()
        time.sleep(1)
        server.start()
        out, rest = process.communicate(timeout=180)
        check("first=0" in out and "second=0" in out and "connecting again" in rest,
              "the server restarts: the client notices, connects again and carries on", out + log_lines("".join(seen) + rest))
        server.stop()

        # Certificates that must not be accepted.
        server = OpenVpnServer("tls-auth ta.key 0").start()
        conf = client_conf(server, "key-direction 1\n" + inline("tls-auth", "ta.key"), ca=OTHER_CA_PEM, name="other-ca.ovpn")
        code, out, err = guest("wget -q -T 5 -O - http://10.8.0.1/; echo wget=$?", "--vpn", conf)
        check("wget=1" in out and "VPN OpenVPN (other-ca.ovpn): down (TLS with 127.0.0.1: invalid peer certificate: UnknownIssuer" in err,
              "a server certificate from another CA: refused", log_lines(err, "collabo-core:"))
        server.stop()
        server = OpenVpnServer("tls-auth ta.key 0", cert="rogue").start()
        conf = client_conf(server, "key-direction 1\n" + inline("tls-auth", "ta.key"))
        code, out, err = guest("wget -q -T 5 -O - http://10.8.0.1/; echo wget=$?", "--vpn", conf)
        check("wget=1" in out and ("not for TLS Web Server Authentication" in err or "invalid peer certificate" in err),
              "remote-cert-tls server: a client certificate posing as the server is refused", log_lines(err, "collabo-core:"))
        server.stop()

        # What the engine does not do, said at start.
        server = OpenVpnServer("tls-auth ta.key 0").start()
        conf = client_conf(server, "key-direction 1\nscript-security 2\nup /bin/touch\n" + inline("tls-auth", "ta.key"), name="hooks.ovpn")
        code, out, err = guest("wget -q -T 15 -O - http://10.8.0.1/ >/dev/null; echo wget=$?", "--vpn", conf)
        check("wget=0" in out and "hooks.ovpn: up (line 9) acts on this computer; the engine's tunnel does not run it" in err,
              "up and script-security are named and never run", log_lines(err, "collabo-core:"))
        server.stop()
        tap = ow / "tap.ovpn"
        tap.write_text("client\ndev tap\nremote 127.0.0.1 1194\n")
        code, out, err = guest("true", "--vpn", str(tap))
        check(code != 0 and "dev tap (an Ethernet bridge) is not supported" in err, "dev tap: the engine does not start, saying why", err[-300:])
    finally:
        try:
            server.stop()
        except NameError:
            pass
        shutil.rmtree(ow, ignore_errors=True)

# === IKEv2/IPsec, against strongSwan itself ========================================================
# The server is strongSwan's charon (STRONGSWAN, default the one tests/vpn/build-strongswan.sh
# builds into ~/.cache/collabo-vpn-test/strongswan) with its userspace IPsec, kernel-libipsec, and
# unprivileged: tests/vpn/tunshim.c gives it a socketpair as its tun device (and an euid of 0, all
# kernel-libipsec wants of root here), wgpeer -tunfd puts the services (10.66.0.1) on the other
# end, and its IKE and NAT-T ports are above 1024. Each case gets a charon of its own.
STRONGSWAN = Path(os.environ.get("STRONGSWAN", CACHE / "strongswan"))
CHARON = STRONGSWAN / "libexec/ipsec/charon"
if not want("ikev2"):
    pass
elif not CHARON.exists() or not compiler:
    print(f"skip IKEv2: no strongSwan charon in {STRONGSWAN} (tests/vpn/build-strongswan.sh builds one) or no C compiler")
else:
    import datetime
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    iw = Path(tempfile.mkdtemp(prefix="collabo-ike-"))
    subprocess.run([compiler, "-shared", "-fPIC", "-O2", "-o", str(iw / "tunshim.so"), str(ROOT / "tests/vpn/tunshim.c"), "-ldl"], check=True)
    now = datetime.datetime.now(datetime.timezone.utc)
    IKE_EKU = x509.ObjectIdentifier("1.3.6.1.5.5.8.2.2")

    def ike_dn(cn):
        return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "KR"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "collaboCore test"),
                          x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def key_pem(key):
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()

    def cert_pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    def ike_ca(cn, issuer=None, bits=2048):
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        signer_key, signer_name = (issuer[0], issuer[1].subject) if issuer else (key, ike_dn(cn))
        cert = (x509.CertificateBuilder().subject_name(ike_dn(cn)).issuer_name(signer_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True).sign(signer_key, hashes.SHA256()))
        return key, cert

    def ike_leaf(ca, cn, sans, usages, kind="ec", bits=2048):
        key = ec.generate_private_key(ec.SECP256R1()) if kind == "ec" else rsa.generate_private_key(public_exponent=65537, key_size=bits)
        builder = (x509.CertificateBuilder().subject_name(ike_dn(cn)).issuer_name(ca[1].subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.SubjectAlternativeName(sans), critical=False).add_extension(x509.ExtendedKeyUsage(usages), critical=False))
        return key_pem(key), cert_pem(builder.sign(ca[0], hashes.SHA256()))

    ROOT_CA = ike_ca("Test CA")
    OTHER_CA = ike_ca("Another CA")
    INTERMEDIATE = ike_ca("Test Intermediate CA", ROOT_CA, bits=4096)
    LOCALHOST = [x509.DNSName("vpn.test"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    SRV_KEY, SRV_CERT = ike_leaf(ROOT_CA, "vpn.test", LOCALHOST, [ExtendedKeyUsageOID.SERVER_AUTH, IKE_EKU])
    CLI_KEY, CLI_CERT = ike_leaf(ROOT_CA, "client.vpn.test", [x509.DNSName("client.vpn.test")], [ExtendedKeyUsageOID.CLIENT_AUTH], kind="rsa")
    # Big ones (RSA 4096 under a 4096-bit intermediate, many names): IKE_AUTH in fragments.
    many = [x509.DNSName(f"name{i}.vpn.test") for i in range(40)]
    BIG_SRV_KEY, BIG_SRV_CERT = ike_leaf(INTERMEDIATE, "vpn.test", LOCALHOST + many, [ExtendedKeyUsageOID.SERVER_AUTH], kind="rsa", bits=4096)
    BIG_CLI_KEY, BIG_CLI_CERT = ike_leaf(INTERMEDIATE, "client.vpn.test", [x509.DNSName("client.vpn.test")] + many, [ExtendedKeyUsageOID.CLIENT_AUTH], kind="rsa", bits=4096)
    ROOT_PEM, OTHER_PEM, INTERMEDIATE_PEM = cert_pem(ROOT_CA[1]), cert_pem(OTHER_CA[1]), cert_pem(INTERMEDIATE[1])
    PSK_TEXT = "an ike pre-shared key"

    class IkeServer:
        """A charon of its own: `connections` (swanctl.conf text with SERVER_CERT etc. to fill in)."""

        def __init__(self, connections, charon_extra="", big=False):
            self.ike, self.natt = free_udp_port(), free_udp_port()
            self.dir = Path(tempfile.mkdtemp(prefix="srv-", dir=iw))
            for folder in ("x509", "x509ca", "private"):
                (self.dir / folder).mkdir()
            (self.dir / "x509/server.pem").write_text(BIG_SRV_CERT if big else SRV_CERT)
            (self.dir / "private/server.key").write_text(BIG_SRV_KEY if big else SRV_KEY)
            (self.dir / "x509ca/root.pem").write_text(ROOT_PEM)
            if big:
                (self.dir / "x509ca/intermediate.pem").write_text(INTERMEDIATE_PEM)
            pools = "pools {\n  pool4 {\n    addrs = 10.66.10.0/24\n    dns = 10.66.0.1\n  }\n}\n"
            secrets = (f'secrets {{\n  ike-1 {{\n    id-1 = client.vpn.test\n    id-2 = vpn.test\n    secret = "{PSK_TEXT}"\n  }}\n'
                       '  eap-alice {\n    id = alice\n    secret = "s3cret pass"\n  }\n}\n')
            (self.dir / "swanctl.conf").write_text(f"connections {{\n{connections}\n}}\n{pools}{secrets}")
            (self.dir / "strongswan.conf").write_text(
                f"charon {{\n  port = {self.ike}\n  port_nat_t = {self.natt}\n  load_modular = no\n"
                "  load = random nonce openssl pem pkcs1 pkcs8 x509 pubkey constraints revocation des md4 curve25519 chapoly attr"
                " kernel-libipsec kernel-netlink socket-default vici eap-identity eap-mschapv2 eap-md5 eap-tls eap-peap eap-ttls counters\n"
                f"  install_routes = no\n  install_virtual_ip = no\n  routing_table = 0\n{charon_extra}\n"
                f"  plugins {{\n    vici {{\n      socket = unix://{self.dir}/charon.vici\n    }}\n  }}\n"
                f"  filelog {{\n    log {{\n      path = {self.dir}/charon.log\n      time_format = %T\n      flush_line = yes\n"
                "      default = 1\n      ike = 2\n      cfg = 2\n      enc = 1\n      knl = 1\n      net = 1\n    }\n  }\n}\n")
            self.processes = []

        def start(self):
            (STRONGSWAN / "run/charon.pid").unlink(missing_ok=True)
            (self.dir / "charon.log").write_text("")
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack = subprocess.Popen([str(peer_binary), "-tunfd", str(a.fileno()), "-addr", "10.66.0.1"], pass_fds=[a.fileno()],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            stack.stdout.readline()
            env = dict(os.environ, STRONGSWAN_CONF=str(self.dir / "strongswan.conf"), LD_PRELOAD=str(iw / "tunshim.so"),
                       COLLABO_TUN_FD=str(b.fileno()), COLLABO_FAKE_ROOT="1")
            charon = subprocess.Popen([str(CHARON)], pass_fds=[b.fileno()], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            a.close()
            b.close()
            self.processes = [stack, charon]
            for _ in range(100):
                time.sleep(0.05)
                if (self.dir / "charon.vici").exists():
                    break
            load = subprocess.run([str(STRONGSWAN / "sbin/swanctl"), "--load-all", "--file", str(self.dir / "swanctl.conf"), "--uri", f"unix://{self.dir}/charon.vici"],
                                  capture_output=True, text=True, env=dict(os.environ, STRONGSWAN_CONF=str(self.dir / "strongswan.conf")))
            if "successfully loaded" not in load.stdout or load.returncode != 0:
                self.stop()
                raise RuntimeError("charon did not take its configuration:\n" + load.stdout[-2000:] + load.stderr[-2000:] + self.logged()[-2000:])
            return self

        def stop(self):
            for process in self.processes:
                process.kill()
                process.wait()
            self.processes = []

        def logged(self):
            return (self.dir / "charon.log").read_text(errors="replace")

    def connection(name, local_auth, remote_auth, local_ts="10.66.0.0/24", extra="", child_extra=""):
        local = {"psk": "auth = psk\n      id = vpn.test", "pubkey": "auth = pubkey\n      certs = server.pem\n      id = vpn.test"}[local_auth]
        remote = {"psk": "auth = psk\n      id = client.vpn.test", "pubkey": "auth = pubkey\n      cacerts = root.pem",
                  "eap": "auth = eap-mschapv2\n      eap_id = %any", "eap-tls": "auth = eap-tls\n      eap_id = %any\n      cacerts = root.pem",
                  "eap-peap": "auth = eap-peap\n      eap_id = %any", "eap-ttls": "auth = eap-ttls\n      eap_id = %any"}[remote_auth]
        return (f"  {name} {{\n    local_addrs = 127.0.0.1\n    pools = pool4\n{extra}\n    local {{\n      {local}\n    }}\n    remote {{\n      {remote}\n    }}\n"
                f"    children {{\n      net {{\n        local_ts = {local_ts}\n{child_extra}\n      }}\n    }}\n  }}")

    def client_swanctl(server, name, local, remote="auth = pubkey\n      id = vpn.test\n      cacerts = ca.pem", extra="", child_extra="", secrets="", port=None, address="127.0.0.1"):
        """A client's swanctl.conf in a folder of its own (with ca.pem, client.pem, private/client.key)."""
        folder = Path(tempfile.mkdtemp(prefix="cli-", dir=iw))
        (folder / "private").mkdir()
        (folder / "ca.pem").write_text(ROOT_PEM)
        (folder / "other-ca.pem").write_text(OTHER_PEM)
        (folder / "client.pem").write_text(CLI_CERT)
        (folder / "private/client.key").write_text(CLI_KEY)
        (folder / "big.pem").write_text(BIG_CLI_CERT + INTERMEDIATE_PEM)
        (folder / "big.key").write_text(BIG_CLI_KEY)
        text = (f"connections {{\n  {name} {{\n    remote_addrs = {address}\n    remote_port = {port or server.natt}\n    vips = 0.0.0.0\n{extra}\n"
                f"    local {{\n      {local}\n    }}\n    remote {{\n      {remote}\n    }}\n"
                f"    children {{\n      {name} {{\n        remote_ts = 0.0.0.0/0\n{child_extra}\n      }}\n    }}\n  }}\n}}\n{secrets}")
        path = folder / f"{name}.conf"
        path.write_text(text)
        return str(path)

    def guest_env(script, env, *options, timeout=300):
        run = subprocess.run(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", *options, "--cwd", "/tmp", "--", "sh", "-c", script],
                             capture_output=True, timeout=timeout, env=dict(os.environ, **env))
        return run.returncode, run.stdout.decode(errors="replace"), run.stderr.decode(errors="replace")

    class Port500:
        """Plays charon's port 500 (it has only unprivileged ports, and takes NAT-T framing on both:
        it goes by port 500 itself): the engine's plain IKE_SA_INIT is passed on with the non-ESP
        marker, the answer back without, the bytes otherwise the same; the engine then goes to
        charon's NAT-T port itself (COLLABO_IKE_PORTS=500's:4500's)."""

        def __init__(self, server):
            self.server = server
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.socket.bind(("127.0.0.1", 0))
            self.port = self.socket.getsockname()[1]
            self.exchanges = []
            threading.Thread(target=self.run, daemon=True).start()

        def env(self):
            return {"COLLABO_IKE_PORTS": f"{self.port}:{self.server.natt}"}

        def run(self):
            client = None
            while True:
                try:
                    data, source = self.socket.recvfrom(65536)
                except OSError:
                    return
                if source[1] == self.server.natt:
                    if client and data[:4] == b"\0\0\0\0":
                        self.socket.sendto(data[4:], client)
                else:
                    client = source
                    self.exchanges.append(data[18])
                    self.socket.sendto(b"\0\0\0\0" + data, ("127.0.0.1", self.server.natt))

        def close(self):
            self.socket.close()

    class Relay:
        """A NAT of sorts on (address, port): the engine's datagrams go on to charon's port `target`
        from a socket of the relay's (rebind() takes a new one: a NAT's new mapping), the answers
        back. `answer(data)`: datagrams to send back instead of passing it on (None: pass it on)."""

        def __init__(self, address, port, target, answer=None):
            self.target = ("127.0.0.1", target)
            self.answer = answer
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.socket.bind((address, port))
            self.client = None
            self.upstream = None
            self.seen = []
            self.lock = threading.Lock()
            self.rebind()
            threading.Thread(target=self.down, daemon=True).start()

        def rebind(self):
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.bind(("127.0.0.1", 0))
            with self.lock:
                old, self.upstream = self.upstream, upstream
            threading.Thread(target=self.up, args=(upstream,), daemon=True).start()
            if old:
                old.close()
            return upstream.getsockname()[1]

        def down(self):
            while True:
                try:
                    data, source = self.socket.recvfrom(65536)
                except OSError:
                    return
                self.client = source
                self.seen.append(data)
                replies = self.answer(data) if self.answer else None
                if replies is not None:
                    for reply in replies:
                        self.socket.sendto(reply, source)
                    continue
                with self.lock:
                    upstream = self.upstream
                try:
                    upstream.sendto(data, self.target)
                except OSError:
                    pass

        def up(self, upstream):
            while True:
                try:
                    data, _ = upstream.recvfrom(65536)
                except OSError:
                    return
                if self.client:
                    try:
                        self.socket.sendto(data, self.client)
                    except OSError:
                        return

        def close(self):
            self.socket.close()
            with self.lock:
                self.upstream.close()

    def ike_payloads(message):
        """An unencrypted IKE message's payloads (after the non-ESP marker): [(type, body)]."""
        message = message[4:]
        kind, at, found = message[16], 28, []
        while kind and at + 4 <= len(message):
            length = int.from_bytes(message[at + 2:at + 4], "big")
            found.append((kind, message[at + 4:at + length]))
            kind, at = message[at], at + length
        return found

    def notifies(message):
        return {int.from_bytes(body[2:4], "big"): body[4 + body[1]:] for kind, body in ike_payloads(message) if kind == 41}

    def init_redirect(request, gateway, nonce=None):
        """The answer to an IKE_SA_INIT request (with the marker) that sends the engine to `gateway`
        (RFC 5685: the gateway, then the request's nonce)."""
        ni = next(body for kind, body in ike_payloads(request) if kind == 40)
        data = bytes([1, 4]) + socket.inet_aton(gateway) + (nonce if nonce is not None else ni)
        notify = bytes([0, 0]) + (8 + len(data)).to_bytes(2, "big") + bytes([0, 0]) + (16407).to_bytes(2, "big") + data
        header = request[4:12] + bytes(8) + bytes([41, 0x20, 34, 0x20]) + bytes(4) + (28 + len(notify)).to_bytes(4, "big")
        return b"\0\0\0\0" + header + notify

    def is_init_request(data):
        return len(data) > 32 and data[:4] == b"\0\0\0\0" and data[4 + 18] == 34 and not data[4 + 19] & 0x20

    def swanctl(server, *args):
        return subprocess.run([str(STRONGSWAN / "sbin/swanctl"), *args, "--uri", f"unix://{server.dir}/charon.vici"], capture_output=True, text=True,
                              env=dict(os.environ, STRONGSWAN_CONF=str(server.dir / "strongswan.conf")))

    def wait_for(process, mark, seen):
        """Reads the engine's stderr until `mark` (a line the guest writes)."""
        for line in process.stderr:
            seen.append(line)
            if mark in line:
                return True
        return False

    IKE_BASICS = ("wget -q -T 15 -O - http://10.66.0.1/; echo wget=$?; wget -q -T 15 -O - http://web.vpn.test/; echo name=$?;"
                  " wget -q -T 60 -O /tmp/big 'http://10.66.0.1/bytes?n=4000000'; md5sum /tmp/big; ping -c 1 -W 3 10.66.0.1; echo ping=$?")
    IKE_BIG = hashlib.md5(bytes(i % 251 for i in range(4_000_000))).hexdigest()

    def ike_basics(what, out, err, server):
        ok = ("hello from wireguard-go, you are 10.66.10." in out and "\nwget=0" in out and "\nname=0" in out and f"{IKE_BIG}  /tmp/big" in out and "ping=0" in out)
        check(ok, what, out + log_lines(err) + "\n--- server ---\n" + server.logged()[-2500:])

    PSK_SECRET = f'secrets {{\n  ike-me {{\n    id = vpn.test\n    secret = "{PSK_TEXT}"\n  }}\n}}\n'
    # COLLABO_IKE_CASES=rounds,eap-tls,... runs only those of the later cases (not the first ones).
    IKE_CASES = [c for c in os.environ.get("COLLABO_IKE_CASES", "").split(",") if c]

    def case(name):
        return not IKE_CASES or name in IKE_CASES

    server = None
    try:
        if not IKE_CASES:
            # A pre-shared key, strongSwan's default proposals (it wants ECP_256: INVALID_KE_PAYLOAD,
            # and again), a virtual IP and DNS from its pool, a split tunnel.
            server = IkeServer(connection("psk", "psk", "psk")).start()
            conf = client_swanctl(server, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET)
            code, out, err = guest(IKE_BASICS + "; wget -q -T 10 -O - http://1.1.1.1/; echo outside=$?", "--vpn", conf)
            ike_basics("IKEv2 with a pre-shared key: by address, by the server's DNS, 4 MB, ping", out, err, server)
            log = server.logged()
            check("requesting ECP_256" in log and "IKE_SA psk[" in log and "CHILD_SA net{1} established" in log and "assigning virtual IP 10.66.10." in log,
                  "the server asked for another key exchange, then gave a virtual IP and the CHILD_SA", log[-2500:])
            check("outside=1" in out and "1.1.1.1 is outside the VPN (it carries 10.66.0.0/24)" in err,
                  "an address outside the server's traffic selectors is refused, not sent around the tunnel", log_lines(err, "1.1.1.1"))
            check("received DELETE for IKE_SA psk[" in server.logged(), "the engine's end says goodbye (Delete), so the server lets the session go at once", server.logged()[-1500:])
            server.stop()

            # Certificates both ways (an RSA one of the client's, signed with RFC 7427's SHA-256; the
            # server's ECDSA one, which the engine checks: chain, name, signature), from ipsec.conf and
            # ipsec.secrets in /etc's layout; AES-256-CBC with HMAC-SHA-256 and MODP 2048, strictly.
            server = IkeServer(connection("certs", "pubkey", "pubkey")).start()
            folder = Path(tempfile.mkdtemp(prefix="ipsec-", dir=iw))
            for sub in ("ipsec.d/certs", "ipsec.d/cacerts", "ipsec.d/private"):
                (folder / sub).mkdir(parents=True)
            (folder / "ipsec.d/certs/client.pem").write_text(CLI_CERT)
            (folder / "ipsec.d/cacerts/ca.pem").write_text(ROOT_PEM)
            (folder / "ipsec.d/private/client.key").write_text(CLI_KEY)
            (folder / "ipsec.secrets").write_text(": RSA client.key\n")
            (folder / "ipsec.conf").write_text(
                "config setup\n    charondebug=\"ike 2\"\n\nconn %default\n    keyexchange=ikev2\n    ike=aes256-sha256-modp2048!\n    esp=aes256-sha256!\n\n"
                f"conn office\n    left=%defaultroute\n    leftsourceip=%config\n    leftcert=/etc/ipsec.d/certs/client.pem\n    leftauth=pubkey\n"
                f"    right=127.0.0.1\n    rightikeport={server.natt}\n    rightid=vpn.test\n    rightauth=pubkey\n    rightsubnet=0.0.0.0/0\n"
                "    leftupdown=/usr/local/bin/updown\n    auto=start\n")
            code, out, err = guest(IKE_BASICS, "--vpn", str(folder / "ipsec.conf"))
            ike_basics("IKEv2 with certificates, from ipsec.conf", out, err, server)
            log = server.logged()
            check("with RSA_EMSA_PKCS1_SHA2_256 successful" in log and "selected proposal: IKE:AES_CBC_256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048" in log
                  and "selected proposal: ESP:AES_CBC_256/HMAC_SHA2_256_128" in log,
                  "… the server checked the client's RSA signature and took the proposals as written", log[-2500:])
            check("leftupdown (this computer's networking) acts on this computer or is not made" in err, "leftupdown is named and never run", log_lines(err, "collabo-core:"))
            server.stop()

            # EAP-MSCHAPv2 with the user name and password from the engine's options (none in the
            # file); the server proves itself with its certificate first, and the MSK after.
            server = IkeServer(connection("eap", "pubkey", "eap")).start()
            conf = client_swanctl(server, "road", "auth = eap-mschapv2")
            code, out, err = guest("wget -q -T 15 -O - http://web.vpn.test/; echo name=$?", "--vpn", conf, "--vpn-user", "alice", "--vpn-password", "s3cret pass")
            log = server.logged()
            check("you are 10.66.10." in out and "name=0" in out and "EAP method EAP_MSCHAPV2 succeeded, MSK established" in log and "authentication of 'alice' with EAP successful" in log,
                  "IKEv2 with EAP-MSCHAPv2 (--vpn-user, --vpn-password)", out + log_lines(err) + log[-2500:])
            code, out, err = guest("wget -q -T 5 -O - http://10.66.0.1/; echo wget=$?", "--vpn", conf, "--vpn-user", "alice", "--vpn-password", "wrong")
            check("wget=1" in out and "refused the user name or password (EAP-MSCHAPv2" in err and "not trying again" in err,
                  "a wrong password: refused, said, and not tried again", out + log_lines(err))
            code, out, err = guest("true", "--vpn", conf)
            check(code != 0 and "auth = eap-mschapv2 needs a password" in err, "EAP without a password: the engine says what it needs", err[-400:])
            server.stop()

            # Fragments (RFC 7383): RSA-4096 certificates under an intermediate CA make both IKE_AUTH
            # messages bigger than 1280 bytes; the server sends its chain, the engine its own.
            server = IkeServer(connection("frag", "pubkey", "pubkey"), big=True).start()
            conf = client_swanctl(server, "frag", "auth = pubkey\n      certs = big.pem\n      id = client.vpn.test", secrets="secrets {\n  private-big {\n    file = big.key\n  }\n}\n")
            code, out, err = guest("wget -q -T 15 -O - http://10.66.0.1/; echo wget=$?", "--vpn", conf)
            log = server.logged()
            check("you are 10.66.10." in out and "wget=0" in out and "received fragment #" in log and "splitting IKE message" in log,
                  "IKE_AUTH in fragments, both ways (big certificate chains)", out + log_lines(err) + log[-2500:])
            server.stop()

            # The server rekeys the CHILD_SA every 6 s and the IKE SA every 10 s; traffic goes on.
            server = IkeServer(connection("rekey", "psk", "psk", extra="    rekey_time = 10s", child_extra="        rekey_time = 6s\n        life_time = 30s\n        rand_time = 1s")).start()
            conf = client_swanctl(server, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET)
            code, out, err = guest("for i in 1 2 3 4 5 6; do wget -q -T 15 -O - http://10.66.0.1/ >/dev/null; echo got=$?; sleep 4; done", "--vpn", conf, timeout=400)
            log = server.logged()
            children, ikes = log.count("rekeyed CHILD_SA"), log.count("rekeyed between")
            check(out.count("got=0") == 6 and children >= 3 and ikes >= 2,
                  f"the server rekeys the CHILD_SA ({children} times) and the IKE SA ({ikes} times): traffic goes on across the new keys", out + log_lines(err) + log[-3000:])
            check("closing expired" not in log and "connecting again" not in err, "… without a CHILD_SA running out or the engine connecting again", log_lines(err) + log[-1500:])
            server.stop()

            # The engine rekeys: its CHILD_SA every 4 s with PFS (a MODP 2048 exchange each time), its
            # IKE SA every 7 s.
            server = IkeServer(connection("rekey", "psk", "psk")).start()
            conf = client_swanctl(server, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET,
                                  extra="    rekey_time = 7s", child_extra="        rekey_time = 4s\n        esp_proposals = aes128gcm16-modp2048")
            code, out, err = guest("for i in 1 2 3 4 5; do wget -q -T 15 -O - http://10.66.0.1/ >/dev/null; echo got=$?; sleep 4; done", "--vpn", conf, timeout=400)
            log = server.logged()
            check(out.count("got=0") == 5 and "net{3}" in log and "selected proposal: ESP:AES_GCM_16_128/MODP_2048/NO_EXT_SEQ" in log
                  and "received DELETE for ESP CHILD_SA" in log and "rekeyed between" in log,
                  "the engine rekeys the CHILD_SA (with PFS) and the IKE SA, deleting the old ones", out + log_lines(err) + log[-3000:])
            server.stop()

            # The server restarts: the engine notices (DPD every 2 s here, quick retransmissions) and
            # connects again by itself.
            server = IkeServer(connection("psk", "psk", "psk")).start()
            conf = client_swanctl(server, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET, extra="    dpd_delay = 2s")
            process = subprocess.Popen(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", conf, "--cwd", "/tmp", "--", "sh", "-c",
                                       "wget -q -T 10 -O - http://10.66.0.1/; echo first=$?; echo first-done >&2; sleep 3;"
                                       " wget -q -T 60 -O - http://10.66.0.1/; echo second=$?"],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=dict(os.environ, COLLABO_IKE_RETRANSMIT="1,1.0,2"))
            seen = []
            for line in process.stderr:
                seen.append(line)
                if "first-done" in line:
                    break
            server.stop()
            time.sleep(1)
            server.start()
            out, rest = process.communicate(timeout=180)
            check("first=0" in out and "second=0" in out and "stopped answering" in rest and "connecting again" in rest,
                  "the server restarts: DPD notices, the engine connects again and carries on", out + log_lines("".join(seen) + rest))
            server.stop()

            # The server reauthenticates every 8 s (it sends AUTH_LIFETIME): the engine connects again
            # in time, by itself.
            server = IkeServer(connection("psk", "psk", "psk", extra="    reauth_time = 8s")).start()
            conf = client_swanctl(server, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET)
            code, out, err = guest("wget -q -T 15 -O - http://10.66.0.1/ >/dev/null; echo first=$?; sleep 12; wget -q -T 30 -O - http://10.66.0.1/ >/dev/null; echo second=$?",
                                   "--vpn", conf, timeout=300)
            check("first=0" in out and "second=0" in out and "reauthenticating with 127.0.0.1" in err,
                  "the server's AUTH_LIFETIME: the engine reauthenticates before it runs out", out + log_lines(err) + server.logged()[-1500:])
            server.stop()

            # IKE_SA_INIT on port 500 first, then IKE_AUTH and ESP on 4500 (RFC 7296 §2.23). charon
            # takes its own unprivileged ports both for NAT-T framing (it goes by port 500 itself), so
            # a relay plays its port 500: it takes the engine's plain IKE_SA_INIT and passes it on
            # with the non-ESP marker (and the answer back without), the bytes otherwise the same;
            # the engine then goes to charon's NAT-T port itself (COLLABO_IKE_PORTS: where ports 500
            # and 4500 are here).
            server = IkeServer(connection("psk", "psk", "psk")).start()
            port_500 = Port500(server)
            conf = client_swanctl(server, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET, port=500)
            code, out, err = guest_env("wget -q -T 15 -O - http://10.66.0.1/; echo wget=$?", port_500.env(), "--vpn", conf)
            port_500.close()
            log = server.logged()
            check("wget=0" in out and port_500.exchanges and set(port_500.exchanges) == {34} and "parsed IKE_AUTH request 1" in log,
                  f"IKE_SA_INIT on port 500 ({len(port_500.exchanges)} messages there, all IKE_SA_INIT), then IKE_AUTH and ESP on 4500", out + log_lines(err) + log[-2000:])
            server.stop()

            # strongSwan's Android profile (.sswan): its PKCS#12 (openssl -legacy: RC2-40 and 3DES)
            # opened with --vpn-password, the CA in remote.cert; on ports 500 and 4500.
            openssl = shutil.which("openssl")
            if openssl:
                server = IkeServer(connection("certs", "pubkey", "pubkey")).start()
                (iw / "cli.pem").write_text(CLI_CERT + CLI_KEY)
                (iw / "root.pem").write_text(ROOT_PEM)
                made = subprocess.run([openssl, "pkcs12", "-export", "-legacy", "-in", str(iw / "cli.pem"), "-certfile", str(iw / "root.pem"), "-out", str(iw / "client.p12"),
                                       "-passout", "pass:p12 secret"], capture_output=True)
                if made.returncode != 0:
                    made = subprocess.run([openssl, "pkcs12", "-export", "-in", str(iw / "cli.pem"), "-certfile", str(iw / "root.pem"), "-out", str(iw / "client.p12"),
                                           "-passout", "pass:p12 secret"], capture_output=True)
                profile = {"uuid": "e9c6c6d0-0000-4000-8000-000000000001", "name": "Test VPN", "type": "ikev2-cert",
                           "remote": {"addr": "127.0.0.1", "id": "vpn.test", "cert": base64.b64encode(ROOT_CA[1].public_bytes(serialization.Encoding.DER)).decode()},
                           "local": {"p12": base64.b64encode((iw / "client.p12").read_bytes()).decode()},
                           "ike-proposal": "aes256gcm16-prfsha256-ecp256", "esp-proposal": "aes256gcm16"}
                (iw / "test.sswan").write_text(json.dumps(profile))
                port_500 = Port500(server)
                code, out, err = guest_env("wget -q -T 15 -O - http://web.vpn.test/; echo name=$?", port_500.env(), "--vpn", str(iw / "test.sswan"), "--vpn-password", "p12 secret")
                port_500.close()
                log = server.logged()
                check("you are 10.66.10." in out and "name=0" in out and "CN=client.vpn.test' with RSA_EMSA_PKCS1_SHA2_256 successful" in log,
                      "a .sswan profile with its PKCS#12 (RC2 and 3DES inside): the certificate in it authenticates", out + log_lines(err) + log[-2000:])
                code, out, err = guest_env("true", port_500.env(), "--vpn", str(iw / "test.sswan"))
                check(code != 0 and "local.p12: the PKCS#12 has a password: give it (--vpn-password" in err, "… without its password: said what it needs", err[-400:])
                server.stop()
            else:
                print("skip .sswan with PKCS#12: no openssl to make one")

            # Apple's profile (.mobileconfig): EAP-MSCHAPv2 with the name and password in it, the
            # root CA as a payload, Apple's default algorithms (AES-256, SHA2-256, group 14).
            server = IkeServer(connection("eap", "pubkey", "eap")).start()
            root_der = base64.b64encode(ROOT_CA[1].public_bytes(serialization.Encoding.DER)).decode()
            (iw / "test.mobileconfig").write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0">
    <dict>
      <key>PayloadContent</key>
      <array>
        <dict>
          <key>IKEv2</key>
          <dict>
            <key>AuthenticationMethod</key><string>None</string>
            <key>ExtendedAuthEnabled</key><integer>1</integer>
            <key>AuthName</key><string>alice</string>
            <key>AuthPassword</key><string>s3cret pass</string>
            <key>RemoteAddress</key><string>127.0.0.1</string>
            <key>RemoteIdentifier</key><string>vpn.test</string>
            <key>LocalIdentifier</key><string>alice</string>
            <key>DeadPeerDetectionRate</key><string>Medium</string>
            <key>OnDemandEnabled</key><integer>0</integer>
          </dict>
          <key>PayloadType</key><string>com.apple.vpn.managed</string>
          <key>PayloadUUID</key><string>7B2A5D3E-0000-4000-8000-000000000001</string>
          <key>UserDefinedName</key><string>Test VPN</string>
          <key>VPNType</key><string>IKEv2</string>
        </dict>
        <dict>
          <key>PayloadContent</key><data>{root_der}</data>
          <key>PayloadType</key><string>com.apple.security.root</string>
          <key>PayloadUUID</key><string>7B2A5D3E-0000-4000-8000-000000000002</string>
        </dict>
      </array>
      <key>PayloadType</key><string>Configuration</string>
    </dict>
    </plist>
    """)
            port_500 = Port500(server)
            code, out, err = guest_env("wget -q -T 15 -O - http://web.vpn.test/; echo name=$?", port_500.env(), "--vpn", str(iw / "test.mobileconfig"))
            port_500.close()
            log = server.logged()
            check("you are 10.66.10." in out and "name=0" in out and "authentication of 'alice' with EAP successful" in log
                  and "selected proposal: IKE:AES_CBC_256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048" in log,
                  "a .mobileconfig profile (EAP-MSCHAPv2, its root CA payload, Apple's algorithms)", out + log_lines(err) + log[-2000:])

            # Windows' phonebook and ProfileXML (EAP-MSCHAPv2; the server checked with the public
            # roots, here COLLABO_CORE_CA_FILE, for the name it is reached by), NetworkManager-
            # strongswan's keyfile, ChromeOS' .onc: each made into a swanctl.conf.
            (iw / "root.pem").write_text(ROOT_PEM)
            (iw / "work.pbk").write_text("[Work]\r\nEncoding=1\r\nType=2\r\nVpnStrategy=7\r\nAuthRestrictions=128\r\nCustomAuthKey=26\r\nMEDIA=rastapi\r\n"
                                         "Port=VPN2-0\r\nDevice=WAN Miniport (IKEv2)\r\nDEVICE=vpn\r\nPhoneNumber=127.0.0.1\r\n", encoding="utf-16")
            (iw / "work.xml").write_text("<VPNProfile><NativeProfile><Servers>127.0.0.1</Servers><NativeProtocolType>Ikev2</NativeProtocolType><Authentication>"
                                         "<UserMethod>Eap</UserMethod><Eap><Configuration>&lt;EapHostConfig&gt;&lt;EapMethod&gt;&lt;Type&gt;26&lt;/Type&gt;&lt;/EapMethod&gt;"
                                         "&lt;/EapHostConfig&gt;</Configuration></Eap></Authentication></NativeProfile></VPNProfile>")
            (iw / "work.nmconnection").write_text(
                "[connection]\nid=work\nuuid=8a4b0f4e-0000-4000-8000-000000000012\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.strongswan\n"
                f"address=127.0.0.1\ncertificate={iw / 'root.pem'}\nmethod=eap\nuser=alice\nvirtual=yes\nencap=no\nipcomp=no\nproposal=no\npassword-flags=0\n\n"
                "[vpn-secrets]\npassword=s3cret pass\n")
            (iw / "work.onc").write_text(json.dumps({"Type": "UnencryptedConfiguration", "NetworkConfigurations": [{"GUID": "w", "Name": "Work", "Type": "VPN", "VPN": {
                "Type": "IPsec", "Host": "127.0.0.1", "IPsec": {"IKEVersion": 2, "AuthenticationType": "EAP", "ServerCAPEMs": [ROOT_PEM],
                                                                  "EAP": {"Outer": "EAP-MSCHAPv2", "Identity": "alice", "Password": "s3cret pass"}}}}]}))
            windows = ["--vpn-user", "alice", "--vpn-password", "s3cret pass"]
            for name, options in (("work.pbk", windows), ("work.xml", windows), ("work.nmconnection", []), ("work.onc", [])):
                port_500 = Port500(server)
                code, out, err = guest_env("wget -q -T 15 -O - http://web.vpn.test/; echo name=$?", dict(port_500.env(), COLLABO_CORE_CA_FILE=str(iw / "root.pem")),
                                           "--vpn", str(iw / name), *options)
                port_500.close()
                check("you are 10.66.10." in out and "name=0" in out, f"IKEv2 with EAP-MSCHAPv2 from {name}", out + log_lines(err) + server.logged()[-1500:])
            server.stop()

            # Servers that must not be accepted.
            server = IkeServer(connection("certs", "pubkey", "pubkey")).start()
            conf = client_swanctl(server, "office", "auth = pubkey\n      certs = client.pem", remote="auth = pubkey\n      id = vpn.test\n      cacerts = other-ca.pem")
            code, out, err = guest("wget -q -T 5 -O - http://10.66.0.1/; echo wget=$?", "--vpn", conf)
            check("wget=1" in out and "its certificate (C=KR, O=collaboCore test, CN=vpn.test) is not trusted: it is not signed by the configuration's CA" in err,
                  "a server certificate from another CA: refused", log_lines(err, "collabo-core:", "[vpn]"))
            # (rightid=%NAME: the identity is checked, not sent, so the server answers as itself.)
            (folder / "other.conf").write_text((folder / "ipsec.conf").read_text().replace("rightikeport=", f"rightikeport={server.natt}\n#").replace("rightid=vpn.test", "rightid=%other.vpn.test"))
            code, out, err = guest("wget -q -T 5 -O - http://10.66.0.1/; echo wget=$?", "--vpn", str(folder / "other.conf"))
            check("wget=1" in out and "is not for other.vpn.test (remote id)" in err, "a server whose certificate is for another name: refused", log_lines(err, "collabo-core:", "[vpn]"))
            server.stop()

            # What the engine does not do, said at start.
            for text, why in (("version = 1", "IKEv1; the engine speaks IKEv2"), ("", "auth = eap-sim: the engine's IKEv2 client does EAP-MSCHAPv2, EAP-MD5, EAP-TLS, EAP-PEAP and EAP-TTLS")):
                conf = client_swanctl(server, "bad", "auth = eap-sim" if not text else "auth = psk", extra="    " + text, secrets=PSK_SECRET)
                code, out, err = guest("true", "--vpn", conf)
                check(code != 0 and why in err, f"{why.split(':')[0]}: the engine does not start, saying why", err[-400:])
        # (the cases since 2026-11-30 follow)

        # Two authentication rounds (RFC 4739): the client's certificate, then EAP-MSCHAPv2 as the
        # user (swanctl's local-1, local-2; the server's remote-1, remote-2).
        if case("rounds"):
            server = IkeServer("  rounds {\n    local_addrs = 127.0.0.1\n    pools = pool4\n    local {\n      auth = pubkey\n      certs = server.pem\n      id = vpn.test\n    }\n"
                               "    remote-1 {\n      auth = pubkey\n      cacerts = root.pem\n    }\n    remote-2 {\n      auth = eap-mschapv2\n      eap_id = %any\n    }\n"
                               "    children {\n      net {\n        local_ts = 10.66.0.0/24\n      }\n    }\n  }").start()
            conf = client_swanctl(server, "two", "auth = pubkey\n      certs = client.pem\n    }\n    local-2 {\n      auth = eap-mschapv2\n      eap_id = alice")
            code, out, err = guest("wget -q -T 15 -O - http://web.vpn.test/; echo name=$?", "--vpn", conf, "--vpn-password", "s3cret pass")
            log = server.logged()
            check("you are 10.66.10." in out and "name=0" in out and "CN=client.vpn.test' with RSA_EMSA_PKCS1_SHA2_256 successful" in log
                  and "authentication of 'alice' with EAP successful" in log,
                  "two authentication rounds: the client's certificate, then EAP-MSCHAPv2 as alice", out + log_lines(err) + log[-2500:])
            server.stop()

        # EAP-TLS: the client's certificate inside EAP, over TLS 1.2 (strongSwan's default) and TLS
        # 1.3 (RFC 9190: the server's protected success indication); the MSK from each.
        if case("eap-tls"):
            for tls13 in (False, True):
                server = IkeServer(connection("eaptls", "pubkey", "eap-tls"), charon_extra="  tls {\n    version_max = 1.3\n  }" if tls13 else "").start()
                conf = client_swanctl(server, "tls", "auth = eap-tls\n      certs = client.pem\n      eap_id = client.vpn.test")
                code, out, err = guest("wget -q -T 15 -O - http://10.66.0.1/; echo wget=$?", "--vpn", conf)
                log = server.logged()
                version = "TLS 1.3" if tls13 else "TLS 1.2"
                check("you are 10.66.10." in out and "wget=0" in out and f"negotiated {version} using suite" in log and "EAP method EAP_TLS succeeded, MSK established" in log
                      and "authentication of 'client.vpn.test' with EAP successful" in log,
                      f"EAP-TLS over {version}: the client's certificate in EAP, the MSK", out + log_lines(err) + log[-2500:])
                server.stop()

        # PEAP (MSCHAPv2 inside, strongSwan's default), named and as "auth = eap" (the server picks
        # it); over TLS 1.3 too. A wrong password: refused, and not tried again.
        if case("peap"):
            for tls13, auth in ((False, "eap-peap"), (True, "eap")):
                server = IkeServer(connection("peap", "pubkey", "eap-peap"), charon_extra="  tls {\n    version_max = 1.3\n  }" if tls13 else "").start()
                conf = client_swanctl(server, "peap", f"auth = {auth}\n      eap_id = alice")
                code, out, err = guest("wget -q -T 15 -O - http://10.66.0.1/; echo wget=$?", "--vpn", conf, "--vpn-password", "s3cret pass")
                log = server.logged()
                version = "TLS 1.3" if tls13 else "TLS 1.2"
                check("you are 10.66.10." in out and "wget=0" in out and f"negotiated {version} using suite" in log and "EAP method EAP_PEAP succeeded, MSK established" in log,
                      f"PEAP with MSCHAPv2 inside over {version} (auth = {auth})", out + log_lines(err) + log[-2500:])
                if not tls13:
                    code, out, err = guest("wget -q -T 5 -O - http://10.66.0.1/; echo wget=$?", "--vpn", conf, "--vpn-password", "wrong")
                    check("wget=1" in out and "not trying again" in err and "PEAP" in err, "PEAP with a wrong password: refused, said, not tried again", out + log_lines(err))
                server.stop()

        # EAP-TTLS: MD5 inside (strongSwan's default), and MSCHAPv2 over TLS 1.3.
        if case("ttls"):
            for tls13 in (False, True):
                extra = "  tls {\n    version_max = 1.3\n  }\n  plugins {\n    eap-ttls {\n      phase2_method = mschapv2\n    }\n  }" if tls13 else ""
                server = IkeServer(connection("ttls", "pubkey", "eap-ttls"), charon_extra=extra).start()
                conf = client_swanctl(server, "ttls", "auth = eap-ttls\n      eap_id = alice")
                code, out, err = guest("wget -q -T 15 -O - http://10.66.0.1/; echo wget=$?", "--vpn", conf, "--vpn-password", "s3cret pass")
                log = server.logged()
                inner = "EAP_MSCHAPV2" if tls13 else "EAP_MD5"
                check("you are 10.66.10." in out and "wget=0" in out and "EAP method EAP_TTLS succeeded, MSK established" in log and f"phase2 authentication of 'alice' with {inner} successful" in log,
                      f"EAP-TTLS with {inner} inside", out + log_lines(err) + "\n".join(line for line in log.splitlines() if "EAP" in line or "TLS" in line)[-2500:])
                server.stop()

        # EAP-only authentication (RFC 5998): the server sends no AUTH of its own, its certificate
        # proves it inside EAP-TLS; then AUTH with the MSK both ways.
        if case("eap-only"):
            server = IkeServer("  only {\n    local_addrs = 127.0.0.1\n    pools = pool4\n    local {\n      auth = eap\n      certs = server.pem\n      id = vpn.test\n    }\n"
                               "    remote {\n      auth = eap-tls\n      eap_id = %any\n      cacerts = root.pem\n    }\n"
                               "    children {\n      net {\n        local_ts = 10.66.0.0/24\n      }\n    }\n  }").start()
            conf = client_swanctl(server, "only", "auth = eap-tls\n      certs = client.pem\n      eap_id = client.vpn.test")
            code, out, err = guest("wget -q -T 15 -O - http://10.66.0.1/; echo wget=$?", "--vpn", conf)
            log = server.logged()
            check("wget=0" in out and "EAP method EAP_TLS succeeded, MSK established" in log and "authentication of 'vpn.test' (myself) with EAP" in log,
                  "EAP-only (RFC 5998): the server proves itself in EAP-TLS, no AUTH of its own first", out + log_lines(err) + log[-2500:])
            server.stop()

        # REDIRECT (RFC 5685) of an established session: swanctl --redirect sends the engine from one
        # gateway to another (two charons behind 127.0.0.2 and 127.0.0.3 on the same port); it says
        # where it came from (REDIRECTED_FROM) and carries on there.
        if case("redirect"):
            first = IkeServer(connection("psk", "psk", "psk")).start()
            second = IkeServer(connection("psk", "psk", "psk")).start()
            port = free_udp_port()
            relays = [Relay("127.0.0.2", port, first.natt), Relay("127.0.0.3", port, second.natt)]
            conf = client_swanctl(first, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET, port=port, address="127.0.0.2")
            process = subprocess.Popen(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", conf, "--cwd", "/tmp", "--", "sh", "-c",
                                       "wget -q -T 10 -O - http://10.66.0.1/; echo first=$?; echo first-done >&2; sleep 4;"
                                       " wget -q -T 30 -O - http://10.66.0.1/; echo second=$?"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            seen = []
            wait_for(process, "first-done", seen)
            redirect = swanctl(first, "--redirect", "--ike", "psk", "--gateway", "127.0.0.3")
            out, rest = process.communicate(timeout=120)
            err = "".join(seen) + rest
            check("first=0" in out and "second=0" in out and "redirected this end to 127.0.0.3" in err and "redirecting peer to 127.0.0.3" in first.logged()
                  and "client got redirected from 127.0.0.2" in second.logged() and "IKE_SA psk[" in second.logged(),
                  "a REDIRECT of the session: to the other gateway, saying where from, traffic goes on there",
                  out + log_lines(err) + redirect.stdout + redirect.stderr + "\n--- first ---\n" + first.logged()[-1500:] + "\n--- second ---\n" + second.logged()[-1500:])
            for relay in relays:
                relay.close()
            first.stop()
            second.stop()

            # In IKE_SA_INIT: the first gateway answers only with a REDIRECT (its nonce the engine's);
            # a forged one before it (another nonce) is not taken.
            answered = []

            def redirect_first(data):
                if not is_init_request(data) or answered:
                    return None if not is_init_request(data) else []
                answered.append(data)
                return [init_redirect(data, "127.0.0.9", nonce=b"x" * 32), init_redirect(data, "127.0.0.3")]

            server = IkeServer(connection("psk", "psk", "psk")).start()
            port = free_udp_port()
            relays = [Relay("127.0.0.2", port, server.natt, answer=redirect_first), Relay("127.0.0.3", port, server.natt)]
            conf = client_swanctl(server, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET, port=port, address="127.0.0.2")
            code, out, err = guest("wget -q -T 15 -O - http://10.66.0.1/; echo wget=$?", "--vpn", conf)
            there = [notifies(d) for d in relays[1].seen if is_init_request(d)]
            check("wget=0" in out and answered and there and there[0].get(16408) == bytes([1, 4, 127, 0, 0, 2]) and 16406 not in there[0]
                  and "127.0.0.9" not in err and "redirected this end to 127.0.0.3" in err,
                  "a REDIRECT in IKE_SA_INIT: followed (REDIRECTED_FROM 127.0.0.2), a forged one without the nonce ignored", out + log_lines(err) + server.logged()[-1500:])
            for relay in relays:
                relay.close()
            server.stop()

        # A NAT's mapping changes under the session (the relay takes a new port toward charon):
        # with MOBIKE, DPD's NAT detection notices and UPDATE_SA_ADDRESSES moves the server to the
        # new one; without, any message from there does (strongSwan's implicit update).
        if case("mobike"):
            for mobike in (True, False):
                server = IkeServer(connection("psk", "psk", "psk")).start()
                port = free_udp_port()
                relay = Relay("127.0.0.2", port, server.natt)
                conf = client_swanctl(server, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET, port=port, address="127.0.0.2",
                                      extra="    dpd_delay = 2s" + ("" if mobike else "\n    mobike = no"))
                process = subprocess.Popen(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", conf, "--cwd", "/tmp", "--", "sh", "-c",
                                           "wget -q -T 10 -O - http://10.66.0.1/; echo first=$?; echo first-done >&2; sleep 8;"
                                           " wget -q -T 40 -O - http://10.66.0.1/; echo second=$?"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                seen = []
                wait_for(process, "first-done", seen)
                time.sleep(3)  # (a DPD first: the NAT detection's baseline)
                new_port = relay.rebind()
                out, rest = process.communicate(timeout=120)
                err = "".join(seen) + rest
                log = server.logged()
                moved = f"remote endpoint changed from 127.0.0.1[" in log and f"to 127.0.0.1[{new_port}]" in log
                # (MOBIKE: the server moves only for UPDATE_SA_ADDRESSES, which has a COOKIE2 and NAT detection.)
                moved = moved and (" N(UPD_SA_ADDR) N(COOKIE2) N(NATD_S_IP) N(NATD_D_IP) ]" in log) == mobike
                what = "with MOBIKE: DPD's NAT detection, then UPDATE_SA_ADDRESSES" if mobike else "without MOBIKE: the server follows the next message"
                check("first=0" in out and "second=0" in out and moved and ("peer supports MOBIKE" in log) == mobike and "connecting again" not in err,
                      f"a NAT's new mapping under the session, {what}; the session stays", out + log_lines(err) + log[-2500:])
                relay.close()
                server.stop()

            # The server's address goes quiet (its relay closes): the engine tries the same request
            # at the other addresses the server named (ADDITIONAL_IP4_ADDRESS: this computer's own,
            # where a second relay is), takes the one that answers, and says so (UPDATE_SA_ADDRESSES).
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                try:
                    probe.connect(("192.0.2.1", 9))
                    own = probe.getsockname()[0]
                except OSError:
                    own = None
            if not own or own.startswith("127."):
                print("skip MOBIKE's other server address: this computer has no address but loopback")
            else:
                server = IkeServer(connection("psk", "psk", "psk")).start()
                port = free_udp_port()
                relays = [Relay("127.0.0.2", port, server.natt), Relay(own, port, server.natt)]
                conf = client_swanctl(server, "home", "auth = psk\n      id = client.vpn.test", "auth = psk\n      id = vpn.test", secrets=PSK_SECRET, port=port, address="127.0.0.2",
                                      extra="    dpd_delay = 2s")
                process = subprocess.Popen(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", conf, "--cwd", "/tmp", "--", "sh", "-c",
                                           "wget -q -T 10 -O - http://10.66.0.1/; echo first=$?; echo first-done >&2; sleep 10;"
                                           " wget -q -T 40 -O - http://10.66.0.1/; echo second=$?"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                           env=dict(os.environ, COLLABO_IKE_RETRANSMIT="1,1.0,2"))
                seen = []
                wait_for(process, "first-done", seen)
                relays[0].close()
                out, rest = process.communicate(timeout=120)
                err = "".join(seen) + rest
                log = server.logged()
                check("first=0" in out and "second=0" in out and f"ADD_4_ADDR" in log and relays[1].seen and " N(UPD_SA_ADDR) N(COOKIE2)" in log and "connecting again" not in err,
                      f"MOBIKE: the server's address goes quiet; found at another it named ({own}), and told", out + log_lines(err) + log[-2500:])
                relays[1].close()
                server.stop()
    finally:
        if server:
            server.stop()
        shutil.rmtree(iw, ignore_errors=True)


# --- SSTP, against SoftEther's vpnserver ------------------------------------------------------------
SOFTETHER = CACHE / "softether-build"


def own_address():
    """This computer's address on its network (what SecureNAT's NAT reaches it at), or None."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            address = probe.getsockname()[0]
        except OSError:
            return None
    return None if address.startswith("127.") else address


class SoftEther:
    """SoftEther's vpnserver (tests/vpn/build-softether.sh) from a folder of its own, its listener on
    port 5555, set up with vpncmd: the test CA's server certificate, SecureNAT (192.168.30.0/24, its
    NAT out to this computer), users, L2TP/IPsec with a pre-shared key. SSTP is on by default."""

    def __init__(self, shim=None, ports=None):
        self.dir = Path(tempfile.mkdtemp(prefix="collabo-se-"))
        for name in ("vpnserver", "vpncmd", "hamcore.se2", "libcedar.so", "libmayaqua.so"):
            if (SOFTETHER / name).exists():
                shutil.copy(SOFTETHER / name, self.dir / name)
        self.env = dict(os.environ, LD_LIBRARY_PATH=str(self.dir))
        if shim and ports:
            # tests/vpn/portshim.c: IPsec's 500, 4500 and L2TP's 1701 where no root is needed.
            self.env.update(LD_PRELOAD=str(shim), COLLABO_PORT_MAP=",".join(f"{a}:{b}" for a, b in ports.items()))
        self.process = None

    def start(self):
        # (execsvc watches over a child that is the server, and starts it again when it dies: the
        # process group is what stop() ends.)
        self.process = subprocess.Popen([str(self.dir / "vpnserver"), "execsvc"], cwd=self.dir, env=self.env,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", 5555), timeout=1).close()
                time.sleep(1)
                return self
            except OSError:
                time.sleep(0.3)
        raise RuntimeError("vpnserver did not listen on 5555")

    def cmd(self, *args, hub=True):
        command = [str(self.dir / "vpncmd"), "localhost:5555", "/SERVER"] + (["/HUB:DEFAULT"] if hub else []) + ["/CMD", *args]
        done = subprocess.run(command, cwd=self.dir, env=self.env, capture_output=True, text=True, timeout=60)
        if "The command completed successfully." not in done.stdout:
            raise RuntimeError(f"vpncmd {' '.join(args)}: {done.stdout[-1500:]}")
        return done.stdout

    def stop(self):
        if self.process:
            try:
                os.killpg(self.process.pid, 9)
            except OSError:
                pass
            self.process.wait()
            self.process = None
            # Until the listener is gone.
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    socket.create_connection(("127.0.0.1", 5555), timeout=1).close()
                    time.sleep(0.2)
                except OSError:
                    break

    def logged(self):
        return "".join(path.read_text(errors="replace") for path in sorted((self.dir / "server_log").glob("*.log")))


if not (want("sstp") or want("l2tp")):
    pass
elif not (SOFTETHER / "vpnserver").exists() or not compiler:
    print(f"skip SSTP and L2TP: no SoftEther vpnserver in {SOFTETHER} (tests/vpn/build-softether.sh builds one) or no C compiler")
elif not own_address():
    print("skip SSTP and L2TP: this computer has no address but loopback (SecureNAT's NAT reaches the test's web server there)")
else:
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    import ipaddress

    sw = Path(tempfile.mkdtemp(prefix="collabo-sstp-"))
    subprocess.run([compiler, "-shared", "-fPIC", "-O2", "-o", str(sw / "portshim.so"), str(ROOT / "tests/vpn/portshim.c"), "-ldl"], check=True)
    PORTS = {500: free_udp_port(), 4500: free_udp_port(), 1701: free_udp_port()}
    # Where the engine finds them (the shim's ports).
    L2TP_ENV = {"COLLABO_IKE_PORTS": f"{PORTS[500]}:{PORTS[4500]}", "COLLABO_L2TP_PORT": str(PORTS[1701])}
    now = datetime.datetime.now(datetime.timezone.utc)
    OWN = own_address()

    def se_name(cn):
        return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "collaboCore test"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def se_key_pem(key):
        # SoftEther reads the traditional RSA form.
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()

    def se_ca(cn):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (x509.CertificateBuilder().subject_name(se_name(cn)).issuer_name(se_name(cn)).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                .sign(key, hashes.SHA256()))
        return key, cert

    def se_leaf(ca, cn, names=(), ips=(), usage=ExtendedKeyUsageOID.SERVER_AUTH):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        sans = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
        builder = (x509.CertificateBuilder().subject_name(se_name(cn)).issuer_name(ca[1].subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
                   .add_extension(x509.ExtendedKeyUsage([usage]), critical=False))
        if sans:
            builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        return key, builder.sign(ca[0], hashes.SHA256())

    def pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    CA = se_ca("SSTP Test CA")
    OTHER_CA = se_ca("Another CA")
    SERVER = se_leaf(CA, "localhost", names=["localhost"], ips=["127.0.0.1"])
    BOB = se_leaf(CA, "bob", usage=ExtendedKeyUsageOID.CLIENT_AUTH)
    (sw / "ca.pem").write_text(pem(CA[1]))
    (sw / "other-ca.pem").write_text(pem(OTHER_CA[1]))
    (sw / "server.pem").write_text(pem(SERVER[1]))
    (sw / "server.key").write_text(se_key_pem(SERVER[0]))
    (sw / "bob.pem").write_text(pem(BOB[1]))
    (sw / "bob.key").write_text(se_key_pem(BOB[0]))

    # What the guest fetches through the tunnel: this computer's web server, reached by SecureNAT's NAT.
    www = sw / "www"
    www.mkdir()
    (www / "index.html").write_text("hello through sstp\n")
    big = bytes(i % 251 for i in range(3_000_000))
    (www / "big").write_bytes(big)
    SSTP_BIG = hashlib.md5(big).hexdigest()

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(www), **kwargs)

        def log_message(self, *args):
            pass

    web = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Quiet)
    WEB = web.server_address[1]
    threading.Thread(target=web.serve_forever, daemon=True).start()
    HOSTNAME = socket.gethostname()
    SSTP_BASICS = (f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo wget=$?; wget -q -T 60 -O /tmp/big http://{OWN}:{WEB}/big; echo big=$?; md5sum /tmp/big;"
                   f" nslookup {HOSTNAME} >/dev/null; echo name=$?; ping -c 2 -W 3 192.168.30.1 >/dev/null; echo ping=$?")

    def sstp_basics(what, out, err, server):
        ok = "hello through sstp\nwget=0" in out and f"{SSTP_BIG}  /tmp/big" in out and "name=0" in out and "ping=0" in out
        check(ok, what, out + log_lines(err) + "\n--- server ---\n" + server.logged()[-1500:])

    def nm(name, vpn, secrets="password=secret\n", extra=""):
        text = (f"[connection]\nid={name}\nuuid=8a4b0f4e-0000-4000-8000-000000000001\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.sstp\n"
                f"{vpn}password-flags=0\n\n[vpn-secrets]\n{secrets}\n[ipv4]\nmethod=auto\n{extra}")
        path = sw / f"{name}.nmconnection"
        path.write_text(text)
        return str(path)

    def sstp_guest(script, *options, env=None, timeout=300):
        run = subprocess.run(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", *options, "--cwd", "/tmp", "--", "sh", "-c", script],
                             capture_output=True, timeout=timeout, env=dict(os.environ, **(env or {})))
        return run.returncode, run.stdout.decode(errors="replace"), run.stderr.decode(errors="replace")

    def l2tp_nm(name, vpn, secrets="password=secret\nipsec-psk=l2tp key\n"):
        text = (f"[connection]\nid={name}\nuuid=8a4b0f4e-0000-4000-8000-000000000002\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.l2tp\n"
                f"gateway=127.0.0.1\nuser=alice\npassword-flags=0\nipsec-psk-flags=0\n{vpn}\n[vpn-secrets]\n{secrets}\n[ipv4]\nmethod=auto\n")
        path = sw / f"{name}.nmconnection"
        path.write_text(text)
        return str(path)

    def l2tp_cases(server):
        quick = dict(L2TP_ENV, COLLABO_IKE_RETRANSMIT="1,1.0,2")
        fetch = f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo wget=$?"

        # NetworkManager-l2tp's profile: IKEv1 Main Mode with the key, ESP in UDP (transport mode),
        # L2TP, PPP's MS-CHAPv2 and IPCP; NetworkManager-l2tp's proposals, SoftEther's choice.
        code, out, err = sstp_guest(SSTP_BASICS, "--vpn", l2tp_nm("work", "ipsec-enabled=yes\n"), env=L2TP_ENV)
        sstp_basics("L2TP/IPsec (NetworkManager profile, a pre-shared key, MS-CHAPv2): by address, 3 MB, the tunnel's DNS, ping", out, err, server)
        log = server.logged()
        check("ISAKMP SA AES_CBC_256/SHA2_256/MODP_2048" in err and "ESP AES_CBC_256/HMAC_SHA1_96 in UDP" in err and "authenticated (MS-CHAPv2)" in err,
              "Main Mode AES-256/SHA-256/MODP-2048, ESP AES-256/SHA-1 in UDP, MS-CHAPv2", log_lines(err, "[vpn]"))
        check("A new IKE SA (Main Mode) is created" in log and "This IPsec SA is established" in log and "SID-ALICE-[L2TP]" in log,
              "the server saw Main Mode, Quick Mode and an L2TP session of alice", log[-2000:])

        # The proposals a profile names (3DES, MODP-1024, as old servers want).
        code, out, err = sstp_guest(fetch, "--vpn", l2tp_nm("des", "ipsec-enabled=yes\nipsec-ike=3des-sha1-modp1024!\nipsec-esp=3des-sha1!\n"), env=L2TP_ENV)
        check("hello through sstp\nwget=0" in out and "ISAKMP SA 3DES_CBC/SHA1/MODP_1024" in err and "ESP 3DES_CBC/HMAC_SHA1_96" in err,
              "ipsec-ike / ipsec-esp: 3DES, SHA-1, MODP-1024", out + log_lines(err))

        # A wrong key, a wrong password: stopped, with why.
        code, out, err = sstp_guest("true", "--vpn", l2tp_nm("wrongkey", "ipsec-enabled=yes\n", secrets="password=secret\nipsec-psk=wrong\n"), env=quick)
        check("the pre-shared key is not the server's" in err and "connecting again" not in err, "a wrong pre-shared key: stopped, and why", log_lines(err))
        code, out, err = sstp_guest(fetch, "--vpn", l2tp_nm("wrongpw", "ipsec-enabled=yes\n", secrets="password=wrong\nipsec-psk=l2tp key\n"), env=L2TP_ENV)
        check("wget=1" in out and "refused the user name or password (MS-CHAPv2" in err and "connecting again" not in err,
              "a wrong password: refused (MS-CHAPv2), and stopped", out + log_lines(err))

        # L2TP without IPsec (ipsec-enabled not set), SoftEther's raw L2TP.
        code, out, err = sstp_guest(fetch, "--vpn", l2tp_nm("raw", ""), env=L2TP_ENV)
        check("hello through sstp\nwget=0" in out and "without IPsec" in err and "IKEv1" not in err, "L2TP without IPsec (UDP 1701 in the clear)", out + log_lines(err))

        # Windows' phonebook and ProfileXML, Apple's profile; xl2tpd.conf and ipsec.conf.
        (sw / "work.pbk").write_text("[Work]\r\nEncoding=1\r\nType=2\r\nVpnStrategy=3\r\nAuthRestrictions=512\r\nMEDIA=rastapi\r\nPort=VPN2-0\r\n"
                                     "Device=WAN Miniport (L2TP)\r\nDEVICE=vpn\r\nPhoneNumber=127.0.0.1\r\nUsePreSharedKey=1\r\n", encoding="utf-16")
        code, out, err = sstp_guest(fetch, "--vpn", str(sw / "work.pbk"), "--vpn-user", "alice", "--vpn-password", "secret", "--vpn-psk", "l2tp key", env=L2TP_ENV)
        check("hello through sstp\nwget=0" in out, "a Windows phonebook (VpnStrategy 3; --vpn-psk)", out + log_lines(err))
        (sw / "work.xml").write_text("<VPNProfile><NativeProfile><Servers>127.0.0.1</Servers><NativeProtocolType>L2tp</NativeProtocolType>"
                                     "<L2tpPsk>l2tp key</L2tpPsk><Authentication><UserMethod>Mschapv2</UserMethod></Authentication></NativeProfile></VPNProfile>")
        code, out, err = sstp_guest(fetch, "--vpn", str(sw / "work.xml"), "--vpn-user", "alice", "--vpn-password", "secret", env=L2TP_ENV)
        check("hello through sstp\nwget=0" in out, "a Windows VPNv2 ProfileXML (NativeProtocolType L2tp, L2tpPsk)", out + log_lines(err))
        secret = base64.b64encode(b"l2tp key").decode()
        (sw / "work.mobileconfig").write_text(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\"><dict><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.vpn.managed</string>"
            "<key>PayloadIdentifier</key><string>test.l2tp</string><key>UserDefinedName</key><string>Work</string><key>VPNType</key><string>L2TP</string>"
            "<key>PPP</key><dict><key>CommRemoteAddress</key><string>127.0.0.1</string><key>AuthName</key><string>alice</string>"
            "<key>AuthPassword</key><string>secret</string></dict><key>IPSec</key><dict><key>AuthenticationMethod</key><string>SharedSecret</string>"
            f"<key>SharedSecret</key><data>{secret}</data></dict></dict></array><key>PayloadType</key><string>Configuration</string>"
            "<key>PayloadVersion</key><integer>1</integer></dict></plist>\n")
        code, out, err = sstp_guest(fetch, "--vpn", str(sw / "work.mobileconfig"), env=L2TP_ENV)
        check("hello through sstp\nwget=0" in out, "an Apple .mobileconfig (VPNType L2TP, SharedSecret)", out + log_lines(err))
        linux = sw / "linux"
        linux.mkdir(exist_ok=True)
        (linux / "xl2tpd.conf").write_text("[global]\nport = 1701\n\n[lac work]\nlns = 127.0.0.1\nppp debug = yes\npppoptfile = options.l2tpd.client\nlength bit = yes\n")
        (linux / "options.l2tpd.client").write_text("ipcp-accept-local\nipcp-accept-remote\nrefuse-eap\nrequire-mschap-v2\nnoccp\nnoauth\nmtu 1280\nmru 1280\n"
                                                    "noipdefault\ndefaultroute\nusepeerdns\nconnect-delay 5000\nname alice\npassword secret\n")
        (linux / "ipsec.conf").write_text("config setup\n\nconn %default\n  ikelifetime=60m\n  keylife=20m\n  rekeymargin=3m\n  keyingtries=1\n  keyexchange=ikev1\n  authby=secret\n"
                                          "  ike=aes128-sha1-modp2048!\n  esp=aes128-sha1!\n\nconn work\n  keyexchange=ikev1\n  left=%defaultroute\n  auto=add\n"
                                          "  authby=secret\n  type=transport\n  leftprotoport=17/1701\n  rightprotoport=17/1701\n  right=127.0.0.1\n")
        (linux / "ipsec.secrets").write_text(": PSK \"l2tp key\"\n")
        for entry in ("xl2tpd.conf", "ipsec.conf"):
            code, out, err = sstp_guest(fetch, "--vpn", str(linux / entry), env=L2TP_ENV)
            check("hello through sstp\nwget=0" in out and "ISAKMP SA AES_CBC_128/SHA1/MODP_2048" in err,
                  f"Linux's own files from {entry}: xl2tpd.conf, its pppoptfile, ipsec.conf and ipsec.secrets", out + log_lines(err))

        # Rekeying: ESP's lifetime 40 s (Quick Mode again at 20 s), ISAKMP's 70 s (Main Mode again at 35 s).
        before = server.logged()
        code, out, err = sstp_guest(f"{fetch}; sleep 45; wget -q -T 20 -O - http://{OWN}:{WEB}/; echo again=$?", "--vpn",
                                    l2tp_nm("rekey", "ipsec-enabled=yes\nipsec-salifetime=40s\nipsec-ikelifetime=70s\n"), env=L2TP_ENV)
        log = server.logged()[len(before):]
        check("wget=0" in out and "again=0" in out and "ESP SA renewed" in err and "ISAKMP SA renewed" in err
              and log.count("A new IKE SA (Main Mode) is created") >= 2 and log.count("The client initiates a QuickMode negotiation") >= 3,
              "rekeying: Quick Mode before ESP's lifetime ends, Main Mode before the ISAKMP SA's, the traffic going on", out + log_lines(err) + log[-1500:])

        # The server restarts: PPP's echoes notice, the engine connects again.
        process = subprocess.Popen(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", l2tp_nm("restart", "ipsec-enabled=yes\nlcp-echo-interval=2\nlcp-echo-failure=3\n"),
                                   "--cwd", "/tmp", "--", "sh", "-c", f"{fetch}; echo first-done >&2; sleep 8; wget -q -T 90 -O - http://{OWN}:{WEB}/; echo second=$?"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=dict(os.environ, **L2TP_ENV))
        seen = []
        for line in process.stderr:
            seen.append(line)
            if "first-done" in line:
                break
        server.stop()
        server.start()
        out, rest = process.communicate(timeout=240)
        err = "".join(seen) + rest
        check("wget=0" in out and "second=0" in out and "connecting again" in err, "the server restarts: PPP's echoes notice, the engine connects again", out + log_lines(err))

        # On exit: PPP's Terminate, L2TP's CDN and StopCCN, IKE's Deletes.
        before = server.logged()
        code, out, err = sstp_guest("true", "--vpn", l2tp_nm("work", "ipsec-enabled=yes\n"), env=L2TP_ENV)
        time.sleep(1)
        log = server.logged()[len(before):]
        check("This IPsec SA is deleted" in log and "This IKE SA is deleted" in log and "The PPP session is disconnected" in log,
              "on exit the server hears PPP, L2TP and IKE end", log[-1500:])

    BASE = f"gateway=localhost:5555\nuser=alice\nca-cert={sw / 'ca.pem'}\n"
    server = None
    try:
        server = SoftEther(sw / "portshim.so", PORTS).start()
        server.cmd("ServerCertSet", f"/LOADCERT:{sw / 'server.pem'}", f"/LOADKEY:{sw / 'server.key'}", hub=False)
        server.cmd("VpnAzureSetEnable", "no", hub=False)
        server.cmd("SecureNatEnable")
        server.cmd("UserCreate", "alice", "/GROUP:none", "/REALNAME:none", "/NOTE:none")
        server.cmd("UserPasswordSet", "alice", "/PASSWORD:secret")
        server.cmd("UserCreate", "bob", "/GROUP:none", "/REALNAME:none", "/NOTE:none")
        server.cmd("UserCertSet", "bob", f"/LOADCERT:{sw / 'bob.pem'}")
        server.cmd("IPsecEnable", "/L2TP:yes", "/L2TPRAW:yes", "/ETHERIP:no", "/PSK:l2tp key", "/DEFAULTHUB:DEFAULT", hub=False)
        # Saved now (it saves on its own only every few minutes): a restart keeps all this.
        server.cmd("Flush", hub=False)

        if want("sstp"):
            # NetworkManager's profile, MS-CHAPv2 (SoftEther asks for EAP first; the engine Naks it for
            # MS-CHAPv2 as Windows would), the crypto binding, IPCP's address and DNS server.
            code, out, err = sstp_guest(SSTP_BASICS, "--vpn", nm("office", BASE))
            sstp_basics("SSTP (NetworkManager profile, MS-CHAPv2): by address, 3 MB, the tunnel's DNS, ping", out, err, server)
            check("authenticated (MS-CHAPv2)" in err and "address 192.168.30." in err, "MS-CHAPv2, and SecureNAT's address over IPCP", log_lines(err, "[vpn]"))
            log = server.logged()
            check("[SSTP]" in log and "SID-ALICE-[SSTP]" in log, "the server saw an SSTP PPP session of alice", log[-1500:])

            # A wrong password: the server's MS-CHAPv2 failure, and no retrying.
            code, out, err = sstp_guest(f"wget -q -T 10 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn", nm("wrong", BASE, secrets="password=wrong\n"))
            check("wget=1" in out and "refused the user name or password (MS-CHAPv2" in err and "connecting again" not in err,
                  "a wrong password: refused (MS-CHAPv2), and the engine stops", out + log_lines(err))

            # MS-CHAPv2 refused by the profile: SoftEther falls back to PAP.
            code, out, err = sstp_guest(f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn", nm("pap", BASE + "refuse-mschapv2=yes\n"))
            check("hello through sstp\nwget=0" in out and "authenticated (PAP)" in err, "refuse-mschapv2: PAP, as SoftEther offers next", out + log_lines(err))

            # EAP-TLS: bob's certificate (connection-type tls), SoftEther's certificate checked with the CA.
            tls = (f"gateway=localhost:5555\nca-cert={sw / 'ca.pem'}\nconnection-type=tls\ntls-identity=bob\ntls-user-cert={sw / 'bob.pem'}\n"
                   f"tls-user-key={sw / 'bob.key'}\ntls-ca-cert={sw / 'ca.pem'}\n")
            code, out, err = sstp_guest(f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn", nm("eaptls", tls, secrets=""))
            check("hello through sstp\nwget=0" in out and "authenticated (EAP (EAP-TLS" in err, "EAP-TLS with a client certificate", out + log_lines(err) + server.logged()[-1500:])

            # The server's certificate: another CA refused; ignore-cert-warn takes it; a name it does not hold.
            code, out, err = sstp_guest(f"wget -q -T 10 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn",
                                        nm("otherca", f"gateway=localhost:5555\nuser=alice\nca-cert={sw / 'other-ca.pem'}\n"))
            check("wget=1" in out and "invalid peer certificate" in err, "a server certificate from another CA is refused", out + log_lines(err))
            code, out, err = sstp_guest(f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn",
                                        nm("ignore", f"gateway=localhost:5555\nuser=alice\nca-cert={sw / 'other-ca.pem'}\nignore-cert-warn=yes\n"))
            check("hello through sstp\nwget=0" in out, "ignore-cert-warn=yes: taken all the same (sstpc --cert-warn)", out + log_lines(err))
            code, out, err = sstp_guest(f"wget -q -T 10 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn",
                                        nm("badname", f"gateway=127.0.0.2:5555\nuser=alice\nca-cert={sw / 'ca.pem'}\n"))
            check("wget=1" in out and 'certificate not valid for name "127.0.0.2"' in err, "a server certificate for another name is refused", out + log_lines(err))

            # Through an HTTP proxy (CONNECT).
            connects = []

            class Proxy(http.server.BaseHTTPRequestHandler):
                def do_CONNECT(self):
                    connects.append((self.path, self.headers.get("Proxy-Authorization")))
                    host, port = self.path.rsplit(":", 1)
                    upstream = socket.create_connection((host, int(port)))
                    self.send_response(200, "Connection established")
                    self.end_headers()
                    self.wfile.flush()
                    def pump(a, b):
                        try:
                            while data := a.recv(65536):
                                b.sendall(data)
                        except OSError:
                            pass
                        for sock in (a, b):
                            try:
                                sock.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
                    threading.Thread(target=pump, args=(upstream, self.connection), daemon=True).start()
                    pump(self.connection, upstream)

                def log_message(self, *args):
                    pass

            proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            code, out, err = sstp_guest(f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn",
                                        nm("proxy", BASE + f"proxy-server=127.0.0.1\nproxy-port={proxy.server_address[1]}\nproxy-user=p\n", secrets="password=secret\nproxy-password=pp\n"))
            check("hello through sstp\nwget=0" in out and connects and connects[0] == ("localhost:5555", "Basic " + base64.b64encode(b"p:pp").decode()),
                  "through an HTTP proxy's CONNECT (with its user and password)", out + str(connects) + log_lines(err))
            proxy.shutdown()

            # Windows' phonebook and ProfileXML (the CA from COLLABO_CORE_CA_FILE, the credentials apart),
            # and a pppd peers file running sstpc.
            (sw / "office.pbk").write_text("[Office]\r\nEncoding=1\r\nPBVersion=8\r\nType=2\r\nVpnStrategy=5\r\nAuthRestrictions=512\r\nMEDIA=rastapi\r\n"
                                           "Port=VPN2-0\r\nDevice=WAN Miniport (SSTP)\r\nDEVICE=vpn\r\nPhoneNumber=localhost:5555\r\n", encoding="utf-16")
            code, out, err = sstp_guest(f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn", str(sw / "office.pbk"), "--vpn-user", "alice",
                                        "--vpn-password", "secret", env={"COLLABO_CORE_CA_FILE": str(sw / "ca.pem")})
            check("hello through sstp\nwget=0" in out and "authenticated (MS-CHAPv2)" in err, "a Windows phonebook (UTF-16, VpnStrategy 5, MS-CHAPv2 only)", out + log_lines(err))
            (sw / "office.xml").write_text("<VPNProfile><ProfileName>Office</ProfileName><NativeProfile><Servers>localhost:5555;Office</Servers>"
                                           "<NativeProtocolType>Sstp</NativeProtocolType><Authentication><UserMethod>Mschapv2</UserMethod></Authentication>"
                                           "<RoutingPolicyType>ForceTunnel</RoutingPolicyType></NativeProfile></VPNProfile>")
            code, out, err = sstp_guest(f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn", str(sw / "office.xml"), "--vpn-user", "alice",
                                        "--vpn-password", "secret", env={"COLLABO_CORE_CA_FILE": str(sw / "ca.pem")})
            check("hello through sstp\nwget=0" in out, "a Windows VPNv2 ProfileXML (NativeProtocolType Sstp)", out + log_lines(err))
            (sw / "chap-secrets").write_text("# client server secret IP\nalice * secret *\n")
            (sw / "office-peers").write_text(f"remotename office\nlinkname office\nipparam office\n"
                                             f"pty \"sstpc --ipparam office --nolaunchpppd --ca-cert {sw / 'ca.pem'} localhost:5555\"\n"
                                             "name alice\nplugin sstp-pppd-plugin.so\nsstp-sock /var/run/sstpc/sstpc-office\nusepeerdns\nrefuse-eap\nnoauth\nmtu 1350\n")
            code, out, err = sstp_guest(f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo wget=$?", "--vpn", str(sw / "office-peers"))
            check("hello through sstp\nwget=0" in out, "a pppd peers file running sstpc (the password in chap-secrets beside it)", out + log_lines(err))

            # The server restarts: the engine connects again by itself.
            process = subprocess.Popen(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", nm("office", BASE), "--cwd", "/tmp", "--", "sh", "-c",
                                       f"wget -q -T 20 -O - http://{OWN}:{WEB}/; echo first=$?; echo first-done >&2; sleep 8;"
                                       f" wget -q -T 60 -O - http://{OWN}:{WEB}/; echo second=$?"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            seen = []
            for line in process.stderr:
                seen.append(line)
                if "first-done" in line:
                    break
            server.stop()
            server.start()
            out, rest = process.communicate(timeout=180)
            err = "".join(seen) + rest
            check("first=0" in out and "second=0" in out and "connecting again" in err, "the server restarts: the engine connects again", out + log_lines(err))

            # On exit the engine ends PPP and the call: the server lets the session go at once.
            before = server.logged()
            code, out, err = sstp_guest("true", "--vpn", nm("office", BASE))
            time.sleep(1)
            log = server.logged()[len(before):]
            check("Session deleted" in log and "PPP session is disconnected" in log, "on exit the server hears the call end", log[-1500:])
        if want("l2tp"):
            l2tp_cases(server)
    finally:
        if server:
            server.stop()
            shutil.rmtree(server.dir, ignore_errors=True)
        shutil.rmtree(sw, ignore_errors=True)

# --- OpenConnect, against ocserv ----------------------------------------------------------------
# ocserv as the distribution packages it (tests/vpn/get-ocserv.sh unpacks it), unprivileged:
# tests/vpn/tunshim.c gives it its tun device and a uid of 0 (it will not start otherwise; with
# run-as-user this user it never acts as root), wgpeer -tunfd puts the services (10.66.0.1) behind.
OCSERV_ROOT = CACHE / "debs/oc/root"
if not want("openconnect"):
    pass
elif not (OCSERV_ROOT / "usr/sbin/ocserv").exists() or not compiler:
    print(f"skip OpenConnect: no ocserv in {OCSERV_ROOT} (tests/vpn/get-ocserv.sh unpacks it) or no C compiler")
else:
    import datetime
    import getpass
    import grp
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    import ipaddress

    cw = Path(tempfile.mkdtemp(prefix="collabo-oc-"))
    subprocess.run([compiler, "-shared", "-fPIC", "-O2", "-o", str(cw / "tunshim.so"), str(ROOT / "tests/vpn/tunshim.c"), "-ldl"], check=True)
    oc_now = datetime.datetime.now(datetime.timezone.utc)
    OC_LIBS = str(OCSERV_ROOT / "usr/lib/x86_64-linux-gnu")

    def oc_name(cn):
        return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "collaboCore test"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def oc_ca(cn):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = (x509.CertificateBuilder().subject_name(oc_name(cn)).issuer_name(oc_name(cn)).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(oc_now - datetime.timedelta(days=1)).not_valid_after(oc_now + datetime.timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                .sign(key, hashes.SHA256()))
        return key, cert

    def oc_leaf(ca, cn, server):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        builder = (x509.CertificateBuilder().subject_name(oc_name(cn)).issuer_name(ca[1].subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(oc_now - datetime.timedelta(days=1)).not_valid_after(oc_now + datetime.timedelta(days=30))
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False))
        if server:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        return key, builder.sign(ca[0], hashes.SHA256())

    def oc_pem(cert):
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    def oc_key(key):
        return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()

    OC_CA = oc_ca("OpenConnect Test CA")
    OC_OTHER = oc_ca("Another CA")
    OC_SERVER = oc_leaf(OC_CA, "localhost", True)
    OC_CLIENT = oc_leaf(OC_CA, "carol", False)
    for name, text in (("ca.pem", oc_pem(OC_CA[1])), ("other-ca.pem", oc_pem(OC_OTHER[1])), ("server.pem", oc_pem(OC_SERVER[1])), ("server.key", oc_key(OC_SERVER[0])),
                       ("carol.pem", oc_pem(OC_CLIENT[1])), ("carol.key", oc_key(OC_CLIENT[0]))):
        (cw / name).write_text(text)
    spki = OC_SERVER[1].public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    OC_PIN = "pin-sha256:" + base64.b64encode(hashlib.sha256(spki).digest()).decode()
    OC_SHA1 = "sha1:" + hashlib.sha1(OC_SERVER[1].public_bytes(serialization.Encoding.DER)).hexdigest()
    done = subprocess.run([str(OCSERV_ROOT / "usr/bin/ocpasswd"), "-c", str(cw / "ocpasswd"), "alice"], input="secret\nsecret\n",
                          capture_output=True, text=True, env=dict(os.environ, LD_LIBRARY_PATH=OC_LIBS))
    if done.returncode != 0:
        raise RuntimeError("ocpasswd: " + done.stderr)
    OC_PORT = free_udp_port()

    class OcServer:
        """ocserv on 127.0.0.1:OC_PORT (TCP; no UDP: no DTLS), the pool 10.66.10.0/24, the route 10.66.0.0/16."""

        def __init__(self, extra=""):
            self.extra = extra
            self.processes = []

        def start(self):
            for old in cw.glob("ocserv.sock*"):
                old.unlink()
            (cw / "ocserv.conf").write_text(
                f'auth = "plain[passwd={cw / "ocpasswd"}]"\nenable-auth = "certificate"\ntcp-port = {OC_PORT}\nsocket-file = {cw / "ocserv.sock"}\n'
                f"pid-file = {cw / 'ocserv.pid'}\nserver-cert = {cw / 'server.pem'}\nserver-key = {cw / 'server.key'}\nca-cert = {cw / 'ca.pem'}\n"
                f"cert-user-oid = 2.5.4.3\nrun-as-user = {getpass.getuser()}\nrun-as-group = {grp.getgrgid(os.getgid()).gr_name}\n"
                "isolate-workers = false\nmax-clients = 16\nmax-same-clients = 4\nkeepalive = 32400\ndpd = 90\nmobile-dpd = 1800\ntry-mtu-discovery = false\n"
                'tls-priorities = "NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-SSL3.0"\nauth-timeout = 240\nmin-reauth-time = 1\nmax-ban-score = 0\n'
                "cookie-timeout = 300\ndeny-roaming = false\nrekey-time = 172800\nrekey-method = ssl\nuse-occtl = false\ndevice = vpns\npredictable-ips = true\n"
                "default-domain = vpn.test\nipv4-network = 10.66.10.0\nipv4-netmask = 255.255.255.0\ndns = 10.66.0.1\nroute = 10.66.0.0/255.255.0.0\n"
                f"ping-leases = false\ncisco-client-compat = true\ndtls-legacy = true\n{self.extra}\n")
            a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack = subprocess.Popen([str(peer_binary), "-tunfd", str(a.fileno()), "-addr", "10.66.0.1"], pass_fds=[a.fileno()],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            stack.stdout.readline()
            env = dict(os.environ, LD_LIBRARY_PATH=OC_LIBS, LD_PRELOAD=str(cw / "tunshim.so"), COLLABO_TUN_FD=str(b.fileno()), COLLABO_FAKE_ROOT="1")
            self.log = open(cw / "ocserv.log", "a")
            server = subprocess.Popen([str(OCSERV_ROOT / "usr/sbin/ocserv"), "-f", "-d", "2", "-c", str(cw / "ocserv.conf")], pass_fds=[b.fileno()], env=env,
                                      stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
            a.close()
            b.close()
            self.processes = [stack, server]
            for _ in range(100):
                time.sleep(0.1)
                try:
                    socket.create_connection(("127.0.0.1", OC_PORT), timeout=1).close()
                    return self
                except OSError:
                    pass
            raise RuntimeError("ocserv did not start:\n" + self.logged()[-2000:])

        def stop(self):
            for process in self.processes:
                try:
                    os.killpg(process.pid, 9)
                except OSError:
                    process.kill()
                process.wait()
            self.processes = []

        def logged(self):
            return (cw / "ocserv.log").read_text(errors="replace")

    def oc_nm(name, vpn, secrets="form:main:username=alice\nform:main:password=secret\n"):
        path = cw / f"{name}.nmconnection"
        path.write_text(f"[connection]\nid={name}\nuuid=8a4b0f4e-0000-4000-8000-000000000003\ntype=vpn\n\n[vpn]\nservice-type=org.freedesktop.NetworkManager.openconnect\n"
                        f"protocol=anyconnect\ngateway=localhost:{OC_PORT}\n{vpn}\n[vpn-secrets]\n{secrets}\n[ipv4]\nmethod=auto\n")
        return str(path)

    def oc_guest(script, *options, env=None, timeout=300):
        run = subprocess.run(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", *options, "--cwd", "/tmp", "--", "sh", "-c", script],
                             capture_output=True, timeout=timeout, env=dict(os.environ, **(env or {})))
        return run.returncode, run.stdout.decode(errors="replace"), run.stderr.decode(errors="replace")

    OC_BASICS = ("wget -q -T 15 -O - http://10.66.0.1/; echo wget=$?; wget -q -T 15 -O - http://web.vpn.test/; echo name=$?;"
                 " wget -q -T 60 -O /tmp/big 'http://10.66.0.1/bytes?n=4000000'; md5sum /tmp/big; ping -c 1 -W 3 10.66.0.1; echo ping=$?;"
                 " wget -q -T 10 -O - http://1.1.1.1/; echo outside=$?")
    OC_BIG = hashlib.md5(bytes(i % 251 for i in range(4_000_000))).hexdigest()
    OC_FETCH = "wget -q -T 20 -O - http://10.66.0.1/; echo wget=$?"
    CA_LINE = f"cacert={cw / 'ca.pem'}\n"
    oc = None
    try:
        oc = OcServer().start()

        # NetworkManager-openconnect's profile with its saved form fields: the XML login (username,
        # then password), CONNECT, CSTP; the split route, the pushed DNS.
        code, out, err = oc_guest(OC_BASICS, "--vpn", oc_nm("office", CA_LINE))
        check("hello from wireguard-go, you are 10.66.10." in out and "\nwget=0" in out and "\nname=0" in out and f"{OC_BIG}  /tmp/big" in out and "ping=0" in out,
              "OpenConnect (NetworkManager profile, the login's saved fields): by address, by the pushed DNS, 4 MB, ping", out + log_lines(err) + oc.logged()[-1500:])
        check("outside=1" in out and "1.1.1.1 is outside the VPN" in err, "an address outside the server's split route is refused", log_lines(err, "1.1.1.1"))
        log = oc.logged()
        check("main[alice]" in log and "user logged in" in log and "received BYE packet" in log, "the server logged alice in, and heard the BYE on exit", log[-1500:])

        # A wrong password: refused, stopped.
        code, out, err = oc_guest(OC_FETCH, "--vpn", oc_nm("wrong", CA_LINE, "form:main:username=alice\nform:main:password=wrong\n"))
        check("wget=1" in out and "password was refused" in err and "connecting again" not in err, "a wrong password: refused, and the engine stops", out + log_lines(err))

        # The server's certificate: another CA refused; a pin (public key, or the certificate's
        # SHA-1) taken without the CA.
        code, out, err = oc_guest(OC_FETCH, "--vpn", oc_nm("otherca", f"cacert={cw / 'other-ca.pem'}\n"))
        check("wget=1" in out and "invalid peer certificate" in err, "a server certificate from another CA is refused", out + log_lines(err))
        for pin in (OC_PIN, OC_SHA1):
            code, out, err = oc_guest(OC_FETCH, "--vpn", oc_nm("pinned", f"cacert={cw / 'other-ca.pem'}\n", f"form:main:username=alice\nform:main:password=secret\ngwcert={pin}\n"))
            check("wget=0" in out, f"the server certificate pinned (gwcert {pin.split(':')[0]}), the CA aside", out + log_lines(err))

        # A client certificate (authtype cert): ocserv's certificate login, no password.
        code, out, err = oc_guest(OC_FETCH, "--vpn", oc_nm("cert", CA_LINE + f"authtype=cert\nusercert={cw / 'carol.pem'}\nuserkey={cw / 'carol.key'}\n", ""))
        check("wget=0" in out and "main[carol]" in oc.logged(), "a client certificate: logged in as its CN, no password", out + log_lines(err) + oc.logged()[-1200:])

        # Cisco's AnyConnect profile and Apple's: the credentials from the launcher, the CA from
        # COLLABO_CORE_CA_FILE.
        (cw / "office.xml").write_text(f'<?xml version="1.0" encoding="UTF-8"?>\n<AnyConnectProfile xmlns="http://schemas.xmlsoap.org/encoding/">\n'
                                       f"<ClientInitialization><UseStartBeforeLogon>false</UseStartBeforeLogon></ClientInitialization>\n"
                                       f"<ServerList><HostEntry><HostName>Office</HostName><HostAddress>localhost:{OC_PORT}</HostAddress></HostEntry></ServerList>\n</AnyConnectProfile>\n")
        code, out, err = oc_guest(OC_FETCH, "--vpn", str(cw / "office.xml"), "--vpn-user", "alice", "--vpn-password", "secret", env={"COLLABO_CORE_CA_FILE": str(cw / "ca.pem")})
        check("wget=0" in out, "a Cisco AnyConnect profile (--vpn-user, --vpn-password)", out + log_lines(err))
        (cw / "office.mobileconfig").write_text(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict><key>PayloadContent</key><array><dict>"
            "<key>PayloadType</key><string>com.apple.vpn.managed</string><key>VPNType</key><string>VPN</string><key>VPNSubType</key><string>com.cisco.anyconnect</string>"
            f"<key>VPN</key><dict><key>RemoteAddress</key><string>localhost:{OC_PORT}</string><key>AuthName</key><string>alice</string>"
            "<key>AuthPassword</key><string>secret</string><key>AuthenticationMethod</key><string>Password</string></dict></dict></array>"
            "<key>PayloadType</key><string>Configuration</string></dict></plist>\n")
        code, out, err = oc_guest(OC_FETCH, "--vpn", str(cw / "office.mobileconfig"), env={"COLLABO_CORE_CA_FILE": str(cw / "ca.pem")})
        check("wget=0" in out, "an Apple .mobileconfig (VPNSubType com.cisco.anyconnect)", out + log_lines(err))

        # The server restarts: its new instance refuses the old cookie, the engine logs in again.
        process = subprocess.Popen(ENGINE[:1] + ["exec"] + ENGINE[1:] + ["--log-network", "-", "--vpn", oc_nm("office", CA_LINE), "--cwd", "/tmp", "--", "sh", "-c",
                                   f"{OC_FETCH}; echo first-done >&2; sleep 8; wget -q -T 60 -O - http://10.66.0.1/; echo second=$?"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        seen = []
        for line in process.stderr:
            seen.append(line)
            if "first-done" in line:
                break
        oc.stop()
        oc.start()
        out, rest = process.communicate(timeout=240)
        err = "".join(seen) + rest
        check("wget=0" in out and "second=0" in out and "connecting again" in err, "the server restarts: the engine connects (and logs in) again", out + log_lines(err))

        # Rekeying as a new tunnel (X-CSTP-Rekey-Method new-tunnel): CONNECT again with the cookie.
        oc.stop()
        oc = OcServer("rekey-time = 20\nrekey-method = new-tunnel\n").start()
        code, out, err = oc_guest(f"{OC_FETCH}; sleep 30; wget -q -T 30 -O - http://10.66.0.1/; echo again=$?", "--vpn", oc_nm("office", CA_LINE))
        check("wget=0" in out and "again=0" in out and "rekeying (a new tunnel)" in err, "a rekey: a new tunnel with the same cookie, the traffic going on", out + log_lines(err))
    finally:
        if oc:
            oc.stop()
        shutil.rmtree(cw, ignore_errors=True)

print("PASS" if failures == 0 else f"{failures} FAILED")
sys.exit(1 if failures else 0)
