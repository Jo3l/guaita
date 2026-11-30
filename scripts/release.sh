#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
#
# Product version: one number in three files plus the two lockfiles.
#
#   ./scripts/release.sh patch        # 0.1.0 -> 0.1.1, commit and tag v0.1.1
#   ./scripts/release.sh minor -y --push
#   ./scripts/release.sh 1.2.3
#   ./scripts/release.sh check        # CI: the three files agree
#
# It never runs on its own: the commit and the tag happen here because you asked.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

CARGO=core/Cargo.toml
LOCK=core/Cargo.lock
PACKAGE=panel/package.json
NPM_LOCK=panel/package-lock.json
CONSTANTS=panel/utils/constants.ts

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh [patch|minor|major|X.Y.Z] [options]

  patch, minor, major   bump that part (default: patch)
  X.Y.Z                 set an explicit version
  check                 only verify that every file carries the same version (CI)

  -y, --yes             do not ask before committing
  -m, --message TEXT    extra paragraph for the commit message
  --push                push the commit and the tag to origin/main
  -h, --help            this help
EOF
}

die() {
  printf 'release: %s\n' "$*" >&2
  exit 1
}

cargo_version() { sed -n 's/^version = "\(.*\)"$/\1/p' "$CARGO" | head -n1; }
constants_version() { sed -n 's/^export const APP_VERSION = "\(.*\)";$/\1/p' "$CONSTANTS"; }
lock_version() { awk '/^name = "guaita"$/{found=1; next} found && /^version = /{gsub(/[",]/, ""); print $3; exit}' "$LOCK"; }
package_version() { python3 -c 'import json; print(json.load(open("panel/package.json"))["version"])'; }
npm_lock_version() { python3 -c 'import json; data=json.load(open("panel/package-lock.json")); print(data["packages"][""]["version"])'; }

check_versions() {
  local expected bad=0
  expected="$(cargo_version)"
  [ -n "$expected" ] || die "no version found in $CARGO"
  local files=(
    "core/Cargo.toml:$expected"
    "core/Cargo.lock:$(lock_version)"
    "panel/package.json:$(package_version)"
    "panel/package-lock.json:$(npm_lock_version)"
    "panel/utils/constants.ts:$(constants_version)"
  )
  local entry file version
  for entry in "${files[@]}"; do
    file="${entry%%:*}"
    version="${entry#*:}"
    if [ "$version" != "$expected" ]; then
      printf 'release: %s has %s, expected %s\n' "$file" "${version:-nothing}" "$expected" >&2
      bad=1
    fi
  done
  [ "$bad" -eq 0 ] || die "the versions disagree; fix them before committing"
  printf '%s\n' "$expected"
}

next_version() {
  python3 - "$1" "$2" <<'PY'
import sys
current, part = sys.argv[1], sys.argv[2]
chunks = current.split(".")
if part.count(".") == 2 and all(chunk.isdigit() for chunk in part.split(".")):
    if part == current:
        raise SystemExit("that is already the version")
    print(part)
    raise SystemExit
if len(chunks) != 3 or not all(chunk.isdigit() for chunk in chunks):
    raise SystemExit(f"cannot read the current version: {current}")
major, minor, patch = (int(chunk) for chunk in chunks)
if part == "major":
    major, minor, patch = major + 1, 0, 0
elif part == "minor":
    minor, patch = minor + 1, 0
elif part == "patch":
    patch += 1
else:
    raise SystemExit(f"unknown part: {part}")
print(f"{major}.{minor}.{patch}")
PY
}

write_version() {
  python3 - "$1" <<'PY'
import re
import sys

version = sys.argv[1]

def rewrite(path, pattern, replacement, count=0):
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    updated, changed = re.subn(pattern, replacement, text, count=count, flags=re.MULTILINE)
    if changed == 0:
        raise SystemExit(f"release: {path} does not carry the version")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(updated)
    return changed

# Cargo.toml: the first `version = "..."` is the package version.
rewrite("core/Cargo.toml", r'^version = "[^"]+"$', f'version = "{version}"', count=1)
# Cargo.lock: only the guaita package block.
rewrite(
    "core/Cargo.lock",
    r'(name = "guaita"\nversion = )"[^"]+"',
    rf'\1"{version}"',
    count=1,
)
# package.json: the first `"version"` is the package version.
rewrite("panel/package.json", r'("version": )"[^"]+"', rf'\1"{version}"', count=1)
# package-lock.json: root and packages[""] carry it; both are the first two.
changed = rewrite("panel/package-lock.json", r'("version": )"[^"]+"', rf'\1"{version}"', count=2)
if changed != 2:
    raise SystemExit("release: package-lock.json needs its root and package versions")
# constants.ts: what the panel shows.
rewrite(
    "panel/utils/constants.ts",
    r'^export const APP_VERSION = "[^"]*";$',
    f'export const APP_VERSION = "{version}";',
    count=1,
)
PY
}

part="patch"
message=""
yes=0
push=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h | --help)
      usage
      exit 0
      ;;
    -y | --yes)
      yes=1
      ;;
    --push)
      push=1
      ;;
    -m | --message)
      shift
      [ $# -gt 0 ] || die "-m needs a text"
      message="$1"
      ;;
    check | --check)
      version="$(check_versions)"
      printf 'release: every file carries %s\n' "$version"
      exit 0
      ;;
    -*)
      die "unknown option: $1 (see --help)"
      ;;
    *)
      part="$1"
      ;;
  esac
  shift
done

[ "$(git rev-parse --abbrev-ref HEAD)" = "main" ] || die "releases are cut from main"
[ -z "$(git status --porcelain)" ] || die "the working tree has changes; commit or stash them first"

current="$(cargo_version)"
next="$(next_version "$current" "$part")" || die "cannot work out the next version"
printf 'release: %s -> %s\n' "$current" "$next"

write_version "$next"
check_versions >/dev/null

git add "$CARGO" "$LOCK" "$PACKAGE" "$NPM_LOCK" "$CONSTANTS"
if [ "$yes" -eq 0 ]; then
  printf 'release: commit and tag v%s? [y/N] ' "$next"
  read -r answer
  case "$answer" in
    y | Y | yes | YES) ;;
    *)
      git restore --staged "$CARGO" "$LOCK" "$PACKAGE" "$NPM_LOCK" "$CONSTANTS"
      die "cancelled (the files keep the new version)"
      ;;
  esac
fi

git commit -m "chore: versión $next" ${message:+-m "$message"}
git tag -a "v$next" -m "v$next"
printf 'release: commit and tag v%s ready\n' "$next"

if [ "$push" -eq 1 ]; then
  git push origin main
  git push origin "v$next"
  printf 'release: v%s pushed; the image will be tagged %s, latest and sha\n' "$next" "$next"
else
  printf 'release: push it with `git push origin main && git push origin v%s`\n' "$next"
fi
