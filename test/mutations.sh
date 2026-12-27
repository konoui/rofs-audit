#!/bin/bash
# Builds rofs-audit with one deliberate mistake at a time in the eBPF program, and checks
# that the self-test or test/compare.sh notices each of them. A mistake that nothing
# notices shows what the tests do not cover. "none" is the program without a mistake.
#
#   test/mutations.sh [name]...
set -euo pipefail
cd "$(dirname "$0")/.."
. test/lib.sh

# name, and a Perl substitution for bpf/audit.bpf.c
mutations=(
  'none               '
  'no-want-write      s/return record\(.*HOOK_WANT_WRITE, 0\);/return 0;/'
  'no-want-write-file s/return record\(.*HOOK_WANT_WRITE_FILE, file\);/return 0;/'
  'no-open            s/return record\(.*HOOK_OPEN_WRITE, file\);/return 0;/'
  'no-access          s/return record\(sb, HOOK_ACCESS, 0\);/return 0;/'
  'wrong-arguments    s/bpf_get_func_arg_cnt\(ctx\) == 3/1/'
  'other-filesystem   s/0x794c7630/0x794c7631/'
  'no-runtime-files   s/IS\("hosts"\).*;/0;/'
  'no-hostname        s/ \|\| IS\("hostname"\)//'
  'access-by-name     s/void \*alias = .*;/void *alias = 0;/'
  'settle-any-open    s/if \(BPF_CORE_READ\(.*nameidata\)\)/if (1)/'
  'settle-any-id      s/if \(e->id\[0\] != p->id\[0\].*\n.*return;//'
  'settle-truncate    s/ \|\| flags & O_TRUNC\)\);/));/'
  'settle-created     s/FMODE_WRITE \| FMODE_CREATED\)/FMODE_WRITE)/'
  'settle-mkdir       s/ret == -EEXIST/1/g'
  'special-files      s/type != S_IFREG && //'
)
# Older kernels call mnt_want_write() every time, which has the same effect.
if printf '%s\n' 6.12 "$(docker info --format '{{.KernelVersion}}')" | sort -CV; then
  mutations+=('settle-old-open    s/if \(p\)\n\t\tp->sb = 0;/if (0 \&\& p)\n\t\tp->sb = 0;/')
fi

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

# try <name> <substitution>: prints what noticed the mistake. A test that fails without
# saying what is wrong with the audit does not count.
try() {
  local name=$1 copy=$dir/$1 by reason
  mkdir "$copy"
  cp -R bpf cmd internal test go.mod go.sum "$copy"
  perl -0pi -e "$2" "$copy/bpf/audit.bpf.c"
  if [ "$name" != none ] && cmp -s bpf/audit.bpf.c "$copy/bpf/audit.bpf.c"; then
    echo "$name: FAIL: the substitution changes nothing"
    return 1
  fi
  (
    cd "$copy"
    bpf/build.sh
    build ./cmd/rofs-audit
  ) >"$copy/log" 2>&1 || { echo "$name: FAIL: does not build"; cat "$copy/log"; return 1; }
  if ! docker run --rm --privileged -v "$copy/rofs-audit:/rofs-audit:ro" alpine /rofs-audit check >"$copy/log" 2>"$copy/errors"; then
    by=self-test
  elif ! SEED=1 "$copy/test/compare.sh" >"$copy/log" 2>"$copy/errors"; then
    by=compare.sh
  elif [ "$name" = none ]; then
    echo "none: passes"
    return
  else
    echo "$name: FAIL: nothing noticed it"
    return 1
  fi
  reason=$(grep -hE '^(rofs-audit: the audit missed|MISSED|WRONG)' "$copy/errors" "$copy/log" | sed -n 1p || true)
  if [ "$name" = none ] || [ -z "$reason" ]; then
    echo "$name: FAIL: $by failed:"
    tail -n 20 "$copy/log" "$copy/errors"
    return 1
  fi
  echo "$name: noticed by $by: $reason"
}

bpf/build.sh "$dir" # so that the copies find the compiler ready
failed=0 running=()
for mutation in "${mutations[@]}"; do
  name=${mutation%% *}
  if [ $# -gt 0 ] && [[ " $* " != *" $name "* ]]; then continue; fi
  try "$name" "${mutation#* }" &
  running+=($!)
  if [ ${#running[@]} = 3 ]; then
    for pid in "${running[@]}"; do wait "$pid" || failed=1; done
    running=()
  fi
done
for pid in ${running[@]+"${running[@]}"}; do wait "$pid" || failed=1; done
exit $failed
