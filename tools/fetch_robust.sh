#!/usr/bin/env bash
set -uo pipefail
WORKDIR="${WORKDIR:-$HOME/unixnu-sheng-build}"
mkdir -p "$WORKDIR/src"
fetch_repo() {
  local name="$1" url="$2" sha="$3"
  local dst="$WORKDIR/src/$name"
  if [ ! -d "$dst/.git" ]; then
    for n in 1 2 3; do git clone -q "$url" "$dst" && break; sleep 5; done
  fi
  cd "$dst" || return 1
  git fetch -q origin "$sha" 2>/dev/null || true
  if ! git checkout -q --force "$sha"; then
    git fetch origin "$sha" && git checkout -q --force "$sha"
  fi
  echo "[$name] $(git log -1 --oneline)"
  git submodule sync --recursive >/dev/null 2>&1 || true
  local ok=0
  for attempt in 1 2 3 4; do
    if git submodule update --init --recursive --jobs 4; then ok=1; break; fi
    echo "[$name] submodule update attempt $attempt failed; retry"
    sleep 6
  done
  if [ "$ok" != 1 ]; then
    echo "[$name] trying per-gitlink sha fetch"
    grep -v '^#' .gitmodules | grep 'path = ' | sed 's/.*= //' | while read -r sp; do
      sp=$(echo "$sp" | tr -d '\r')
      sha2=$(git ls-tree HEAD "$sp" 2>/dev/null | awk '{print $3}')
      mkdir -p "$sp"
      if [ ! -d "$sp/.git" ] && [ ! -f "$sp/.git" ]; then
        url2=$(git config -f .gitmodules --get "submodule.$sp.url")
        git clone -q "$url2" "$sp" 2>/dev/null || true
      fi
      [ -n "$sha2" ] && git -C "$sp" fetch -q origin "$sha2" 2>/dev/null || true
      [ -n "$sha2" ] && git -C "$sp" checkout -q --force "$sha2" 2>/dev/null || true
    done
    git submodule update --init --recursive --jobs 4 || true
  fi
  git submodule status --recursive | head -40
}
fetch_repo UniXNU        https://github.com/UniXNU/UniXNU.git        f383c9fad229bee0e9b2161fd05c6eaf78bc858e
fetch_repo UniXNU-sheng  https://github.com/mccding/UniXNU-sheng.git cb28c7320913f7be4594d447c3f5886ba8ce4b81
fetch_repo uefi-sheng    https://github.com/UniXNU/uefi-sheng.git    e0dcc1144a02979a356271fa620bddb945475460
echo "== fetch complete =="
for d in "$WORKDIR"/src/*; do echo "$(du -sh "$d")"; done
