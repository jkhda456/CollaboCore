#!/usr/bin/env bash
# build-softether.sh: the SSTP and L2TP/IPsec server tests/test_vpn.py runs the engine against:
# SoftEther VPN's vpnserver, the same source Ubuntu and Debian ship (5.01.9674, commit 8181039),
# built into ~/.cache/collabo-vpn-test/softether-build. It needs no root: SecureNAT, its own
# user-mode NAT and DHCP, is the network behind it, and it runs from its own folder.
#
# One change to SoftEther: in that commit ProtoHandleConnection() looks up the protocol it is
# given (SSTP, the one the HTTP request named) and never keeps what it found, so every SSTP
# connection ends at once (upstream fixed it later: `container = tmp`). Ubuntu's and Debian's
# packages have the same fault.
#
# Needs: curl, python3, clang and clang++ (or cc, c++), cmake (the repository's .tools/cmake will do), OpenSSL's,
# readline's and ncurses' headers (without root: `apt-get download libssl-dev libreadline-dev`,
# unpacked with dpkg-deb -x into DEBS).
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
COMMIT=818103950c46e8b8e53a503257b8c226aea0edc8
CPU_FEATURES=v0.4.1
CACHE=${COLLABO_VPN_CACHE:-$HOME/.cache/collabo-vpn-test}
PREFIX=$CACHE/softether-build
DEBS=$CACHE/debs/root
BUILD=$CACHE/build/softether
CMAKE=${CMAKE:-$(command -v cmake || echo "$ROOT/.tools/cmake/bin/cmake")}
CC=${CC:-$(command -v clang-19 || command -v clang || command -v cc)}
CXX=${CXX:-$(command -v clang++-19 || command -v clang++ || command -v c++)}
mkdir -p "$BUILD"
cd "$BUILD"
if [[ ! -f softether-$COMMIT.tar.gz ]]; then
  if [[ -f $HOME/workspace/original/softether-8181039.tar.gz ]]; then
    cp "$HOME/workspace/original/softether-8181039.tar.gz" "softether-$COMMIT.tar.gz"
  else
    curl -fsSL -o "softether-$COMMIT.tar.gz" "https://github.com/SoftEtherVPN/SoftEtherVPN/archive/$COMMIT.tar.gz"
  fi
fi
[[ -f cpu_features-$CPU_FEATURES.tar.gz ]] || curl -fsSL -o "cpu_features-$CPU_FEATURES.tar.gz" "https://github.com/google/cpu_features/archive/refs/tags/$CPU_FEATURES.tar.gz"
rm -rf src build
mkdir src
python3 -I - "softether-$COMMIT.tar.gz" "cpu_features-$CPU_FEATURES.tar.gz" <<'EOF'
import sys, tarfile
def unpack(archive, into):
    with tarfile.open(archive) as tar:
        members = []
        for member in tar.getmembers():
            parts = member.name.split("/", 1)
            if len(parts) < 2 or not parts[1]:
                continue
            member.name = parts[1]
            members.append(member)
        tar.extractall(into, members=members, filter="data")
unpack(sys.argv[1], "src")
unpack(sys.argv[2], "src/src/Mayaqua/3rdparty/cpu_features")
path = "src/src/Cedar/Proto.c"
text = open(path).read()
old = """				if (StrCmp(tmp->Name, protocol) == 0)
				{
					impl = container->Impl;
					break;
				}"""
if old not in text:
    sys.exit("Proto.c: ProtoHandleConnection's lookup is not what this script expects")
open(path, "w").write(text.replace(old, old.replace("impl = container->Impl;", "container = tmp; /* collaboCore test bench: upstream's later fix */")))
EOF
INCLUDES="-I$DEBS/usr/include -I$DEBS/usr/include/x86_64-linux-gnu"
"$CMAKE" -S src -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" -DCMAKE_C_FLAGS="$INCLUDES -Wno-error -Wno-error=incompatible-function-pointer-types -Wno-error=int-conversion -Wno-error=implicit-function-declaration" \
  -DOPENSSL_INCLUDE_DIR="$DEBS/usr/include" -DOPENSSL_SSL_LIBRARY=/usr/lib/x86_64-linux-gnu/libssl.so.3 \
  -DOPENSSL_CRYPTO_LIBRARY=/usr/lib/x86_64-linux-gnu/libcrypto.so.3 -DLIB_READLINE=/usr/lib/x86_64-linux-gnu/libreadline.so.8 > configure.log
"$CMAKE" --build build -j"$(nproc)" > make.log
rm -rf "$PREFIX"
mkdir -p "$PREFIX"
cp build/vpnserver build/vpncmd build/hamcore.se2 "$PREFIX/"
cp build/libcedar.so build/libmayaqua.so "$PREFIX/" 2>/dev/null || true
echo "SoftEther VPN $COMMIT in $PREFIX"
