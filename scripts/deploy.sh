#!/usr/bin/env bash
# Deploy to a folder: the source tree (as `build.py export` copies it) and the build output
# (dist/: runtime, web, release archives; addons/<name>/out: the add-on images), then check what
# arrived.
#
#   python3 build.py deploy [DIR]              source + dist/ + addons/*/out
#   python3 build.py deploy [DIR] --release    rebuild dist/release (archives, checksums) first
#   python3 build.py deploy [DIR] --source     only the source      --dist   only dist/
#   python3 build.py deploy [DIR] --addons     only addons/*/out    (these three combine: --dist --addons)
#   python3 build.py deploy [DIR] --check      only compare; exit 1 if DIR differs
#   DRY=1 python3 build.py deploy [DIR]        list what would change
#
# DIR: the argument, else $COLLABO_DEPLOY_DIR, else the first line of .deploy-target (a local file,
# not committed: each machine has its own target, e.g. a VirtualBox shared folder).
# DIR must already hold CollaboCore32.bmp (as a copy of this tree does): deploy does not start
# otherwise, because rsync --delete would empty a wrong folder. A new target: `build.py export DIR`.
#
# The source copy deletes what no longer exists in the tree (dist/ and addons/*/out at the target
# excepted). dist/ is mirrored, except that runtimes and release archives of platforms this machine
# does not have are left alone: the target accumulates every platform (e.g. win-x64 built on Windows
# next to linux-x64 from here), and its release index (VERSION, SHA256SUMS) is rewritten to cover
# them. Each add-on built here (addons/<name>/out/<name>.cpio) has its out/ mirrored; the out/ of
# one not built here (e.g. llvm, built on another PC) is left alone at the target. Files are
# compared by content, not size or time, because a shared folder keeps neither modes nor reliable
# times. Afterwards dist/release/SHA256SUMS and every runtime's manifest.json are checked against
# the files at the target (the add-ons have no index of their own: rsync's content comparison and
# its checksum of each file sent are their check).
set -euo pipefail
PYTHON="${PYTHON:-python3}"   # build.py passes its own interpreter
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

DEST="" SOURCE="" DIST="" ADDONS="" RELEASE="" CHECK=""
for arg in "$@"; do
  case "$arg" in
    --release) RELEASE=1 ;;
    --source) SOURCE=1 ;;
    --dist) DIST=1 ;;
    --addons) ADDONS=1 ;;
    --check) CHECK=1 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) DEST="$arg" ;;
  esac
done
# None of the three named: all of them. ONLY: the add-ons were asked for by name.
ONLY="$SOURCE$DIST$ADDONS"
[[ -n "$ONLY" ]] || SOURCE=1 DIST=1 ADDONS=1
if [[ -z "$DEST" ]]; then DEST="${COLLABO_DEPLOY_DIR:-}"; fi
if [[ -z "$DEST" && -f "$ROOT/.deploy-target" ]]; then DEST="$(head -1 "$ROOT/.deploy-target" | tr -d '\r')"; fi
[[ -n "$DEST" ]] || { echo "no target: python3 build.py deploy DIR, COLLABO_DEPLOY_DIR=DIR, or put DIR in .deploy-target" >&2; exit 2; }
DEST="${DEST/#\~/$HOME}"
[[ -d "$DEST" ]] || { echo "the target $DEST does not exist (is the shared folder mounted?)" >&2; exit 1; }
DEST="$(cd "$DEST" && pwd)"
[[ "$DEST" != "$ROOT" ]] || { echo "the target is this tree" >&2; exit 2; }
# rsync --delete removes whatever DIR holds that this tree does not, so a mistyped or unmounted
# target would be emptied. Only a folder that already holds a copy of collaboCore (its logo,
# CollaboCore32.bmp, at the top) is deployed to; a new one is filled first with `build.py export DIR`.
MARK=CollaboCore32.bmp
[[ -f "$DEST/$MARK" ]] || {
  echo "the target $DEST has no $MARK, so it does not look like a collaboCore copy; nothing done" >&2
  echo "(a new target: python3 build.py export $DEST first)" >&2
  exit 1
}
command -v rsync >/dev/null || { echo "rsync is needed" >&2; exit 1; }

if [[ -n "$RELEASE" && -z "$CHECK" && -z "${DRY:-}" ]]; then
  bash "$ROOT/scripts/release.sh"
fi
if [[ -n "$DIST" ]]; then
  [[ -d "$ROOT/dist/runtime" || -d "$ROOT/dist/web" ]] || { echo "nothing built in dist/ (python3 build.py)" >&2; exit 1; }
  # An archive older than what it packs was not rebuilt after the last build.
  if [[ -f "$ROOT/dist/release/VERSION" ]] \
     && [[ -n "$(find "$ROOT/dist/runtime" "$ROOT/dist/web" -type f -newer "$ROOT/dist/release/VERSION" -print -quit 2>/dev/null)" ]]; then
    echo "note: dist/release is older than dist/runtime or dist/web; --release rebuilds it" >&2
  fi
fi
if [[ -n "$ADDONS" ]]; then
  # Built here: an out/ with the add-on's image, as `addons/build.py status` counts it. An out/
  # at the target of an add-on not built here (another PC's build, or one since removed from the
  # tree) is left alone and named; one no longer wanted is deleted there by hand.
  built=() kept_addons=()
  for folder in "$ROOT"/addons/*/; do
    name="$(basename "$folder")"
    [[ ! -f "$folder/out/$name.cpio" ]] || built+=("$name")
  done
  for there in "$DEST"/addons/*/out/; do
    [[ -d "$there" ]] || continue
    name="$(basename "$(dirname "$there")")"
    [[ " ${built[*]} " == *" $name "* ]] || kept_addons+=("$name")
  done
  if [[ ${#built[@]} == 0 ]]; then
    [[ -z "$ONLY" ]] || { echo "no add-on built here (python3 addons/build.py build)" >&2; exit 1; }
    echo "note: no add-on built here, so no addons/*/out to deploy" >&2
    ADDONS=""
  fi
fi

# mirror WHAT RSYNC-ARGUMENT... (the last one the destination): rsync, then what it changed
# (entries left as they were are not listed); SHOWN says whether it listed anything.
# A file the host keeps read-only cannot be deleted or replaced through a VirtualBox shared folder:
# unlink/rename fail with "Protocol error" (EPROTO), and the mode the guest sees (fmode=0770) does
# not show it. chmod u+w clears the host's read-only flag, so those are made writable and rsync
# runs once more. A part that still fails is named in FAILED; the other parts are deployed all the
# same, and the deploy ends with exit 1. (Before, `rsync | grep || true` hid every failure: a
# read-only dist/third_party at the target stayed undeleted from 09-22 on.)
FAILED=()
mirror() {
  local what="$1"; shift
  local dest="${!#}" listing status=0 path paths=()
  listing="$(rsync "$@" 2>&1)" || status=$?
  if [[ $status != 0 && -z "${DRY:-}" && -z "$CHECK" ]]; then
    mapfile -t paths < <(sed -nE \
      -e 's/.*(unlink|rmdir)\((.*)\) failed: Protocol error.*/\2/p' \
      -e 's/.*rename "[^"]*" -> "(.*)": Protocol error.*/\1/p' <<<"$listing")
    if [[ ${#paths[@]} != 0 ]]; then
      # What this first pass did, without the errors the second one is to settle.
      grep -vE '^\.[df]|^rsync(:| error:)|^cannot delete non-empty directory' <<<"$listing" || true
      for path in "${paths[@]}"; do chmod u+w "$dest/$path" 2>/dev/null || true; done
      echo "   ${#paths[@]} file(s) read-only at the host, made writable; rsync again"
      status=0
      listing="$(rsync "$@" 2>&1)" || status=$?
    fi
  fi
  SHOWN="$(grep -vE '^\.[df]' <<<"$listing" || true)"
  [[ -z "$SHOWN" ]] || printf '%s\n' "$SHOWN"
  if [[ $status != 0 ]]; then
    echo "!! $what: rsync failed (exit $status), see above; the other parts go on" >&2
    FAILED+=("$what")
  fi
}

echo "== deploy $ROOT  ->  $DEST"
changes=0
if [[ -n "$SOURCE" ]]; then
  if [[ -n "$CHECK" ]]; then
    # Itemized changes only: Y is one of > * c, X a file type (not rsync's "cannot delete
    # non-empty directory", which a protected addons/<name>/out of a removed add-on causes).
    out="$(DRY=1 bash "$ROOT/scripts/export-source.sh" "$DEST" | grep -E '^(>|\*|c[fdLDS])' || true)"
    [[ -z "$out" ]] || { echo "$out"; changes=1; }
  else
    bash "$ROOT/scripts/export-source.sh" "$DEST"
  fi
fi
if [[ -n "$DIST" ]]; then
  options=(-rt --no-perms --no-owner --no-group --checksum --delete --itemize-changes)
  [[ -z "${DRY:-}" && -z "$CHECK" ]] || options+=(--dry-run)
  # Other machines' platforms, and the release index (rewritten below for all of them).
  kept=()
  for there in "$DEST"/dist/runtime/collabo-core-*/ "$DEST"/dist/release/collabo-core-*; do
    [[ -e "$there" ]] || continue
    name="$(basename "$there")"
    case "$there" in
      */runtime/*) [[ -d "$ROOT/dist/runtime/$name" ]] || kept+=("runtime/$name") ;;
      *) [[ -e "$ROOT/dist/release/$name" ]] || kept+=("release/$name") ;;
    esac
  done
  for path in "${kept[@]}"; do options+=(--filter="P /$path" --filter="P /$path/**"); done
  if [[ ${#kept[@]} != 0 ]]; then
    echo "   kept at the target (not built here): ${kept[*]}"
    # Rewritten there for all platforms (below), so not copied or compared as they are here.
    options+=(--exclude=/release/VERSION --exclude=/release/SHA256SUMS)
  fi
  echo "== dist/"
  mkdir -p "$DEST/dist"
  mirror dist/ "${options[@]}" "$ROOT/dist/" "$DEST/dist/"
  [[ -z "$SHOWN" || -z "$CHECK" ]] || changes=1
fi
if [[ -n "$ADDONS" ]]; then
  # One rsync for all of them: --relative keeps <name>/out in the paths and --delete then
  # reaches only into each out/, never into the add-on's sources beside it.
  options=(-rtR --no-perms --no-owner --no-group --checksum --delete --itemize-changes)
  [[ -z "${DRY:-}" && -z "$CHECK" ]] || options+=(--dry-run)
  sources=()
  for name in "${built[@]}"; do sources+=("$ROOT/addons/./$name/out/"); done
  echo "== addons/*/out: ${built[*]}"
  [[ ${#kept_addons[@]} == 0 ]] || echo "   kept at the target (not built here): ${kept_addons[*]}"
  mkdir -p "$DEST/addons"
  mirror 'addons/*/out' "${options[@]}" "${sources[@]}" "$DEST/addons/"
  [[ -z "$SHOWN" || -z "$CHECK" ]] || changes=1
fi

# The parts whose rsync failed (mirror), named once more at the end.
failed() {
  [[ ${#FAILED[@]} != 0 ]] || return 0
  echo "!! not deployed completely: ${FAILED[*]} (rsync errors above)" >&2
  exit 1
}
if [[ -n "$CHECK" ]]; then
  failed
  [[ $changes == 0 ]] || { echo "the target differs from this tree" >&2; exit 1; }
  echo "== the target matches"
  exit 0
fi
[[ -z "${DRY:-}" ]] || { failed; exit 0; }

# What arrived is what was built.
if [[ -n "$DIST" ]]; then
  # The release index covers this machine's archives and the ones kept from others.
  if [[ -d "$DEST/dist/release" ]]; then
    [[ ${#kept[@]} == 0 ]] || cp "$ROOT/dist/release/VERSION" "$DEST/dist/release/VERSION" 2>/dev/null || true
    bash "$ROOT/scripts/release.sh" --index "$DEST/dist/release"
  fi
  if [[ -f "$DEST/dist/release/SHA256SUMS" ]]; then
    (cd "$DEST/dist/release" && sha256sum --quiet -c SHA256SUMS) && echo "== dist/release: checksums ok"
  fi
  "$PYTHON" - "$DEST/dist/runtime" <<'PY'
import hashlib, json, os, sys
base = sys.argv[1]
bad = 0
for name in sorted(os.listdir(base)) if os.path.isdir(base) else []:
    manifest = os.path.join(base, name, "manifest.json")
    if not os.path.isfile(manifest):
        continue
    files = json.load(open(manifest))["files"]
    for rel, digest in files.items():
        path = os.path.join(base, name, *rel.split("/"))
        if not os.path.isfile(path) or hashlib.sha256(open(path, "rb").read()).hexdigest() != digest:
            print(f"  mismatch: {name}/{rel}")
            bad += 1
    print(f"== dist/runtime/{name}: {len(files)} files {'ok' if not bad else 'NOT ok'}")
sys.exit(1 if bad else 0)
PY
fi
failed
echo "== deployed to $DEST"
