#!/usr/bin/env bash
# The tools of tools.cpio written in Rust (and openssl), run in the guest: xz, zstd, lz4 and 7z
# round trips, collabo-data's jq, plutil and yq, collabo-data-parquet's parquet-* tools, git-lfs (clean/smudge filters, a push to a
# file:// remote and a clone from it, ls-files, fsck, prune), and rsync (local copies, the daemon
# and its exec hooks). Needs a built runtime (dist/runtime).
#
#   tools/rust/tests/test_guest.sh [RUNTIME_DIR]   TOOLS_IMAGE=...  another tools.cpio
#   NET=1 tools/rust/tests/test_guest.sh           also download LFS objects over HTTPS
#                                                  (huggingface.co, a public test repository)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
RT="${1:-$(ls -d "$ROOT"/dist/runtime/collabo-core-*/ | head -1)}"
RT="${RT%/}"
IMG="${TOOLS_IMAGE:-$RT/app/images/tools.cpio}"
fails=0

guest() {  # guest SECONDS 'script' -> its output (after the prompt)
  local t="$1" out
  out="$(timeout "$t" "$RT/bin/collabo-core-engine" exec --kernel "$RT/app/images/vmlinux.wasm" \
    --initramfs "$RT/app/images/initramfs.cpio" --initramfs "$IMG" ${NETFLAG:---no-network} -- sh -c "$2" 2>&1)" || true
  sed -n '/^root@collabo:~# /,$p' <<<"$out" | sed '1s/^root@collabo:~# //' | tr -d '\r'
}

check() {  # check NAME OUTPUT PATTERN
  if grep -qE "$3" <<<"$2"; then
    echo "ok   $1"
  else
    echo "FAIL $1"; sed 's/^/     /' <<<"$2" | tail -15; fails=$((fails + 1))
  fi
}

out="$(guest 300 '
cd /tmp && head -c 300000 /dev/urandom > r && cat /etc/services /etc/services > t
for c in xz zstd lz4; do $c -k -c r > r.$c && $c -d -c r.$c | cmp - r && echo "$c-ok"; done
lz4 -12 -BD -c t | lz4cat | cmp - t && lz4 -l -c t | unlz4 -c | cmp - t && echo lz4hc-ok
tar cf - t | lz4 > t.tar.lz4 && file -z t.tar.lz4 | grep -q "tar archive" && echo lz4file-ok
xz -9e -c t | xzcat | cmp - t && echo xz9-ok
7z a -bd -mx=5 a.7z r t >/dev/null && mkdir x && cd x && 7z x -bd ../a.7z >/dev/null && cmp r ../r && cmp t ../t && echo 7z-ok')"
check "xz round trip" "$out" "^xz-ok"
check "zstd round trip" "$out" "^zstd-ok"
check "lz4 round trip" "$out" "^lz4-ok"
check "lz4 -12 linked, legacy format" "$out" "^lz4hc-ok"
check "file -z through lz4" "$out" "^lz4file-ok"
check "xz -9e text" "$out" "^xz9-ok"
check "7z archive and extract" "$out" "^7z-ok"

out="$(guest 120 '
echo "{\"a\":[1,2,{\"b\":\"x\"}],\"s\":\"한글\"}" | jq -c "[.a[0]+.a[1], .a[2].b, (.s|length), (.s|test(\"글$\"))]"
printf "%s\n" "[.[] | . * 2]" "[1,2]" "[2,4]" "" "def f: reduce .[] as \$x (0; . + \$x); f" "[1,2,3]" "6" > /tmp/t.test
jq --run-tests /tmp/t.test | tail -1')"
check "jq filter" "$out" '^\[3,"x",2,true\]'
check "jq --run-tests" "$out" "2 of 2 tests passed"

out="$(guest 120 '
cd /tmp && echo "{\"name\":\"Demo\",\"n\":3,\"tags\":[\"x\"],\"on\":true}" > a.json
plutil -convert binary1 -o a.plist a.json && file a.plist && plutil -lint a.plist
plutil -insert tags.1 -string y a.plist && plutil -replace n -integer 4 a.plist
plutil -extract tags.1 raw a.plist && plutil -type on a.plist && plutil -p a.plist | grep -c "=>"
plutil -convert xml1 -o - a.plist | grep -c "<key>"
plutil -convert json -r -o - a.plist; echo
plutil -extract n raw -expect string a.plist 2>&1; echo "expect=$?"
collabo-data plutil -convert swift -o - a.plist | head -2
printf "a: 1\nb: [x, y]\n" | yq -o json -I0 .
collabo-data --list | tr "\n" " "; echo')"
check "plutil json to binary1" "$out" "a.plist: Apple binary property list"
check "plutil -lint" "$out" "^a.plist: OK"
check "plutil -insert, -replace, -extract raw" "$out" "^y$"
check "plutil -type" "$out" "^bool$"
check "plutil -p" "$out" "^6$"
check "plutil -convert xml1 to stdout" "$out" "^4$"
check "plutil -convert json -r" "$out" '"n" : 4,'
check "plutil -expect: the message, exit 1" "$out" "a.plist: Value at \[n\] expected to be string but is integer"
check "plutil -expect exit status" "$out" "^expect=1$"
check "collabo-data plutil -convert swift" "$out" "^let a : \[String : Any\] = \[$"
check "yq" "$out" '^\{"a":1,"b":\["x","y"\]\}$'
check "collabo-data --list" "$out" "^jq plutil yq parquet-concat parquet-fromcsv parquet-index parquet-layout parquet-read parquet-rewrite parquet-rowcount parquet-schema parquet-show-bloom-filter $"

out="$(guest 600 '
cd /tmp && printf "message m {\n required int32 id;\n optional binary name (STRING);\n optional double x;\n}\n" > s.txt
seq 1 20000 | sed "s/.*/&,name &,&.5/" > in.csv
parquet-fromcsv -s s.txt -i in.csv -o a.parquet -c zstd && echo fromcsv-ok
parquet-rowcount a.parquet 2>&1
parquet-read -n 2 -j a.parquet
parquet-schema a.parquet | grep -c "OPTIONAL"
parquet-layout a.parquet | grep -q "\"ZSTD" && echo layout-zstd-ok
parquet-read a.parquet | md5sum > a.sum
for c in none snappy gzip brotli lz4 lz4-raw zstd; do
  parquet-rewrite -i a.parquet -o r.parquet --compression $c && parquet-read r.parquet | md5sum | cmp -s - a.sum && echo "rewrite-$c-ok"
done
parquet-rewrite -i a.parquet -o z.parquet --compression zstd --compression-level 19 --writer-version 2.0 &&
  parquet-read - < z.parquet | md5sum | cmp -s - a.sum && echo zstd19-stdin-ok
head -n 10000 in.csv | zstd -q -c > in.zst && tail -n 10000 in.csv | zstd -q -19 -c >> in.zst
parquet-fromcsv -s s.txt -i in.zst -o b.parquet -C zstd && parquet-read b.parquet | md5sum | cmp -s - a.sum && echo csv-zstd-ok
parquet-concat c.parquet a.parquet b.parquet && parquet-rowcount c.parquet 2>&1
parquet-rewrite -i a.parquet -o f.parquet --bloom-filter-enabled true && parquet-show-bloom-filter f.parquet id -- 5 -3
parquet-index f.parquet id | head -2 | tail -1 | cut -c1-20
parquet-read nope.parquet 2>&1 | grep -o "Unable to open file"; parquet-read nope.parquet 2>/dev/null; echo "status=$?"
collabo-data parquet-rowcount c.parquet 2>&1 | sed "s/^/via-front: /"
echo "[1]" | collabo-data-parquet jq -c ".[0]+1" | sed "s/^/via-part: /"
ls -l /usr/bin/jq /usr/bin/parquet-read | sed "s/.* -> /link: /"')"
check "parquet-fromcsv -c zstd" "$out" "^fromcsv-ok$"
check "parquet-rowcount" "$out" "^File a.parquet: rowcount=20000$"
check "parquet-read -j" "$out" '^\{"id":2,"name":"name 2","x":2.5\}$'
check "parquet-schema" "$out" "^2$"
check "parquet-layout" "$out" "^layout-zstd-ok$"
for c in none snappy gzip brotli lz4 lz4-raw zstd; do check "parquet-rewrite --compression $c" "$out" "^rewrite-$c-ok$"; done
check "zstd level 19, parquet-read from stdin" "$out" "^zstd19-stdin-ok$"
check "parquet-fromcsv -C zstd (two frames, zstd's)" "$out" "^csv-zstd-ok$"
check "parquet-concat" "$out" "^File c.parquet: rowcount=40000$"
check "parquet-show-bloom-filter" "$out" "^Value 5 is present in bloom filter$"
check "parquet-show-bloom-filter, absent" "$out" "^Value -3 is absent in bloom filter$"
check "parquet-index" "$out" "^Page     0 at offset"
check "parquet-read panic: message" "$out" "^Unable to open file$"
check "parquet-read panic: status 101" "$out" "^status=101$"
check "collabo-data hands parquet-* to collabo-data-parquet" "$out" "^via-front: File c.parquet: rowcount=40000$"
check "collabo-data-parquet hands jq to collabo-data" "$out" "^via-part: 2$"
check "jq links to collabo-data" "$out" "^link: collabo-data$"
check "parquet-read links to collabo-data-parquet" "$out" "^link: collabo-data-parquet$"

out="$(guest 60 'printf abc | openssl dgst -sha256')"
check "openssl dgst" "$out" "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

out="$(guest 600 '
set -e
git config --global user.email t@example.com && git config --global user.name t
git config --global init.defaultBranch main
git lfs install >/dev/null && echo installed
cd /tmp && git init -q --bare remote.git && git init -q r && cd r
git lfs track "*.bin" >/dev/null
for i in 1 2 3; do head -c $((i * 40000)) /dev/urandom > f$i.bin; done
echo plain > plain.txt
git add . && git commit -qm one
git show HEAD:f1.bin | head -1
git lfs ls-files
git remote add origin file:///tmp/remote.git
git push -q origin main 2>&1 | tail -1
cd /tmp && git clone -q file:///tmp/remote.git c && cd c
cmp f2.bin /tmp/r/f2.bin && echo clone-content-ok
git lfs fsck
echo changed > f1.bin && git commit -qam two && git lfs status --porcelain; git push -q origin main 2>&1 | tail -1
git lfs prune --dry-run 2>&1 | tail -1
git lfs env | grep -c "^Endpoint=file:///tmp/remote.git"')"
check "git lfs install" "$out" "^installed"
check "git-lfs clean filter (pointer in the commit)" "$out" "^version https://git-lfs.github.com/spec/v1"
check "git lfs ls-files" "$out" " \* f3.bin"
check "git lfs push (file:// remote)" "$out" "Uploading LFS objects: 100% \(3/3\)"
check "git clone with the smudge filter" "$out" "^clone-content-ok"
check "git lfs fsck" "$out" "^Git LFS fsck OK"
check "git lfs env" "$out" "^1$"

if [[ -n "${NET:-}" ]]; then
  out="$(NETFLAG=" " guest 900 '
git lfs install >/dev/null; cd /tmp
GIT_LFS_SKIP_SMUDGE=1 git clone -q https://huggingface.co/hf-internal-testing/tiny-random-bert hf && cd hf
git lfs pull -I "*.bin" 2>&1 | tail -1
sha256sum pytorch_model.bin')"
  check "git lfs pull over HTTPS" "$out" "^9922e8996d0c7e24c7f4e7a5d9c5b7303549f4ee94de0f1138b103014b51be13"
fi

# rsync: local and --relative copies; the daemon through $RSYNC_CONNECT_PROG (listing, download,
# upload with the exec hooks and a name converter), as a --no-detach listener (connections are
# processes started again by the accept loop) and detached (a new session, by /proc/self/exe).
out="$(guest 300 '
cd /tmp && mkdir rt && cd rt
mkdir -p src/sub && echo hello > src/a && head -c 300000 /dev/urandom > src/sub/big && ln -s a src/link
rsync -a src/ dst/ && diff -r src dst && echo rsync-local-ok
rsync -a --relative /tmp/rt/src/sub rel/ && cmp rel/tmp/rt/src/sub/big src/sub/big && echo rsync-relative-ok
mkdir mod up && cp -a src/. mod/
printf "#!/bin/sh\nwhile read c a; do case \$c in uid|gid) echo root;; *) echo 0;; esac; done\n" > nc.sh && chmod +x nc.sh
cat > d.conf <<C
use chroot = no
uid = 0
gid = 0
pid file =
log file = /tmp/rt/d.log
[m]
  path = /tmp/rt/mod
  comment = guest module
[u]
  path = /tmp/rt/up
  read only = no
  early exec = echo early > /tmp/rt/hooks
  pre-xfer exec = echo "pre \$RSYNC_REQUEST" >> /tmp/rt/hooks
  post-xfer exec = echo "post \$RSYNC_EXIT_STATUS" >> /tmp/rt/hooks
  name converter = /tmp/rt/nc.sh
C
export RSYNC_CONNECT_PROG="rsync --config=/tmp/rt/d.conf --daemon"
rsync rsync://localhost/ | grep "guest module"
rsync -a rsync://localhost/m/ dl/ && diff -r mod dl && echo rsync-download-ok
rsync -a src/ rsync://localhost/u/ && cmp src/sub/big up/sub/big && readlink up/link
sleep 1; cat hooks; unset RSYNC_CONNECT_PROG
rsync --daemon --no-detach --port=8873 --config=/tmp/rt/d.conf & sleep 2
rsync -a rsync://127.0.0.1:8873/m/ dl2/ && diff -r mod dl2 && echo rsync-listener-ok; kill $!
rsync --daemon --port=8874 --config=/tmp/rt/d.conf && sleep 2 && rsync rsync://127.0.0.1:8874/ | grep -c "guest module"')"
check "rsync local copy" "$out" "^rsync-local-ok"
check "rsync --relative" "$out" "^rsync-relative-ok"
check "rsync daemon module list" "$out" "^m +	guest module"
check "rsync daemon download" "$out" "^rsync-download-ok"
check "rsync daemon upload (munged symlink)" "$out" "^/rsyncd-munged/a"
check "rsync early/pre-xfer/post-xfer exec" "$(tr '\n' ' ' <<<"$out")" "early pre u/ post 0"
check "rsync daemon listener" "$out" "^rsync-listener-ok"
check "rsync detached daemon" "$out" "^1$"

if [[ $fails -gt 0 ]]; then
  echo "FAIL: $fails check(s) failed"; exit 1
fi
echo "rust tools in the guest: all checks passed"
