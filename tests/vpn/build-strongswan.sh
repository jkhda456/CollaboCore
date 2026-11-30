#!/usr/bin/env bash
# build-strongswan.sh: the IKEv2 server tests/test_vpn.py runs the engine against: strongSwan's
# charon with its userspace IPsec (kernel-libipsec), built into ~/.cache/collabo-vpn-test, so it
# needs no root: its tun device is tests/vpn/tunshim.c's socketpair, and its IKE ports are
# above 1024 (the test's strongswan.conf).
#
# One change to strongSwan, for this bench only: kernel-libipsec installs a route through its tun
# device for every CHILD_SA and fails the CHILD_SA when it cannot (no CAP_NET_ADMIN here). That
# route only steers this computer's own packets into the tun device, which here is the test's
# socketpair anyway, so its failure is made a log line. IKE and ESP are strongSwan's own.
#
# Needs: curl, python3, clang (or cc), make, and OpenSSL's headers (libssl-dev; without root:
# `apt-get download libssl-dev` unpacked with dpkg-deb -x into DEBS, see below).
set -euo pipefail
VERSION=${STRONGSWAN_VERSION:-6.1.0}
CACHE=${COLLABO_VPN_CACHE:-$HOME/.cache/collabo-vpn-test}
PREFIX=$CACHE/strongswan
DEBS=$CACHE/debs/root
BUILD=$CACHE/build
mkdir -p "$BUILD"
cd "$BUILD"
if [[ ! -f strongswan-$VERSION.tar.bz2 ]]; then
  if [[ -f $HOME/workspace/original/strongswan-$VERSION.tar.bz2 ]]; then
    cp "$HOME/workspace/original/strongswan-$VERSION.tar.bz2" .
  else
    curl -fsSLO "https://download.strongswan.org/strongswan-$VERSION.tar.bz2"
  fi
fi
rm -rf "strongswan-$VERSION"
python3 -I -c 'import tarfile, sys; tarfile.open(sys.argv[1]).extractall(".", filter="data")' "strongswan-$VERSION.tar.bz2"
cd "strongswan-$VERSION"
python3 -I - src/libcharon/plugins/kernel_libipsec/kernel_libipsec_ipsec.c <<'EOF'
import sys
path = sys.argv[1]
text = open(path).read()
old = """			DBG1(DBG_KNL, "installing route failed: %R src %H dev %s",
				 dst_ts, route->src_ip, route->if_name);
			remove_exclude_route(this, route);
			route_entry_destroy(route);
			this->mutex->unlock(this->mutex);
			return FALSE;"""
if old not in text:
    sys.exit("kernel_libipsec_ipsec.c: the route failure is not where this script expects it")
open(path, "w").write(text.replace(old, old.replace("return FALSE;", "return TRUE; /* collaboCore test bench: no root for routes */")))
EOF
CC=${CC:-$(command -v clang-19 || command -v clang || command -v cc)}
INCLUDES=""
LIBS=""
if [[ -d $DEBS/usr/include/openssl ]]; then
  INCLUDES="-I$DEBS/usr/include -I$DEBS/usr/include/x86_64-linux-gnu"
  LIBS="-L$DEBS/usr/lib/x86_64-linux-gnu"
  # The shared libraries this computer has (the .deb's own .so links point next to them).
  for lib in ssl crypto; do
    rm -f "$DEBS/usr/lib/x86_64-linux-gnu/lib$lib.a"
    ln -sf "/usr/lib/x86_64-linux-gnu/lib$lib.so.3" "$DEBS/usr/lib/x86_64-linux-gnu/lib$lib.so"
  done
fi
./configure --prefix="$PREFIX" --sysconfdir="$PREFIX/etc" --with-piddir="$PREFIX/run" CC="$CC" \
  CFLAGS="-O1 -g $INCLUDES" LDFLAGS="$LIBS" \
  --enable-openssl --enable-kernel-libipsec --enable-eap-identity --enable-eap-mschapv2 \
  --enable-eap-md5 --enable-eap-tls --enable-eap-peap --enable-eap-ttls --enable-md4 --enable-des \
  --enable-curve25519 --enable-chapoly \
  --enable-swanctl --disable-systemd --disable-stroke --disable-ikev1 > ../configure.log
make -j"$(nproc)" > ../make.log
make install > ../install.log
mkdir -p "$PREFIX/run"
echo "strongSwan $VERSION in $PREFIX"
