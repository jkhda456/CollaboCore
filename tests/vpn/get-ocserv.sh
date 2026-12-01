#!/usr/bin/env bash
# get-ocserv.sh: the OpenConnect server tests/test_vpn.py runs the engine against: ocserv, as this
# computer's distribution packages it, unpacked (no install, no root) into
# ~/.cache/collabo-vpn-test/debs/oc/root with the libraries it needs that this computer may not
# have. tests/vpn/tunshim.c gives it its tun device and makes it believe it is root (it will not
# start otherwise); run-as-user being this user, nothing is ever done as root.
#
# Needs: apt-get (download only) and dpkg-deb.
set -euo pipefail
CACHE=${COLLABO_VPN_CACHE:-$HOME/.cache/collabo-vpn-test}
DEBS=$CACHE/debs/oc
mkdir -p "$DEBS"
cd "$DEBS"
for package in ocserv libprotobuf-c1 libtalloc2 libradcli4 liboath0t64 libev4t64; do
  ls "${package}"_*.deb >/dev/null 2>&1 || apt-get download "$package"
done
rm -rf root
for deb in ./*.deb; do
  dpkg-deb -x "$deb" root
done
LD_LIBRARY_PATH=root/usr/lib/x86_64-linux-gnu root/usr/sbin/ocserv --version | head -1
echo "ocserv in $DEBS/root"
