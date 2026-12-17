#!/bin/sh
# scripts/smoke.sh - end-to-end CLI smoke test (synthetic fixtures only).
#
# Builds the native binary into a temp dir and exercises the public contract:
#   - exit codes 0/1/2 for every verb
#   - manifest determinism and coreutils sha256sum/sha512sum interop
#   - verify: happy path, tamper, missing file, malformed manifest, strict
#   - compare: identical, changed, malformed, usage errors
# No network, no execution of artifact content, no real data.
set -eu
RM=rm
GO="${GO:-go}"
if ! command -v "$GO" >/dev/null 2>&1; then
    for cand in "$HOME/.local/airlock-go/usr/lib/go-1.22/bin" /usr/local/go/bin /usr/lib/go/bin; do
        if [ -x "$cand/go" ]; then GO="$cand/go"; break; fi
    done
fi
REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO"
export GOPROXY=off

WORK=$(mktemp -d)
cleanup() { "$RM" -rf "$WORK"; }
trap cleanup EXIT

BIN="$WORK/airlock"
echo "== building native smoke binary"
"$GO" build -o "$BIN" ./cmd/airlock

NOK=0 FAIL=0
OUTF="$WORK/stdout"
ERRF="$WORK/stderr"

check() {
    name=$1 want=$2
    shift 2
    if "$@" >"$OUTF" 2>"$ERRF"; then got=0; else got=$?; fi
    if [ "$got" = "$want" ]; then
        NOK=$((NOK+1))
        printf "ok   %-56s exit=%s\n" "$name" "$got"
    else
        FAIL=$((FAIL+1))
        printf "FAIL %-56s want=%s got=%s\n" "$name" "$want" "$got"
        sed "s/^/       | /" "$ERRF" | head -3 || true
    fi
}

check_eq() {
    name=$1 want=$2
    if [ "$want" = "$3" ]; then
        NOK=$((NOK+1))
        printf "ok   %-56s match\n" "$name"
    else
        FAIL=$((FAIL+1))
        printf "FAIL %-56s\n     want: %s\n     got:  %s\n" "$name" "$want" "$3"
    fi
}

check_has() {
    name=$1 pattern=$2 file=${3:-$OUTF}
    if grep -q "$pattern" "$file"; then
        NOK=$((NOK+1))
        printf "ok   %-56s contains\n" "$name"
    else
        FAIL=$((FAIL+1))
        printf "FAIL %-56s missing pattern: %s\n" "$name" "$pattern"
    fi
}

# ---- synthetic fixture tree (regular files only) ----
TREE="$WORK/tree"
mkdir -p "$TREE/sub"
printf "alpha content\n" > "$TREE/a.txt"
printf "beta content, longer line for digest diversity\n" > "$TREE/sub/b.txt"
: > "$TREE/empty.txt"
printf "gamma\n" > "$TREE/gamma.txt"

check_files_eq() {
    name=$1; a=$2; b=$3
    if cmp -s "$a" "$b"; then
        NOK=$((NOK+1))
        printf "ok   %-56s identical\n" "$name"
    else
        FAIL=$((FAIL+1))
        printf "FAIL %-56s files differ\n" "$name"
    fi
}

# ---- version / help ----
check "version exits 0" 0 "$BIN" version
check_has "version output names the program" "^airlock "
check "help exits 0" 0 "$BIN" help
check "help checksum exits 0" 0 "$BIN" help checksum
check "help verify exits 0" 0 "$BIN" help verify
check "help compare exits 0" 0 "$BIN" help compare
check "unknown verb exits 2" 2 "$BIN" nosuchverb

# ---- checksum ----
check "checksum single file exits 0" 0 "$BIN" checksum "$TREE/a.txt"
check_eq "single-file line matches coreutils sha256sum" \
    "$(sha256sum "$TREE/a.txt")" "$(cat "$OUTF")"
check "checksum -dir exits 0" 0 "$BIN" checksum -dir "$TREE" -out "$WORK/man.sums"
check_eq "manifest has exactly one line per file" 4 "$(wc -l < "$WORK/man.sums")"
cut -c 67- "$WORK/man.sums" > "$WORK/paths.got"
printf "a.txt\nempty.txt\ngamma.txt\nsub/b.txt\n" > "$WORK/paths.want"
check_files_eq "manifest paths relative+sorted" "$WORK/paths.want" "$WORK/paths.got"
"$BIN" checksum -dir "$TREE" -out "$WORK/d1.sums"
"$BIN" checksum -dir "$TREE" -out "$WORK/d2.sums"
check_files_eq "two -dir runs are byte-identical" "$WORK/d1.sums" "$WORK/d2.sums"
"$BIN" checksum -dir "$TREE" -jobs 4 -out "$WORK/j4.sums"
check_files_eq "-jobs 4 output identical to -jobs 1" "$WORK/d1.sums" "$WORK/j4.sums"
"$BIN" checksum -algo sha512 "$TREE/a.txt" > "$WORK/s512.got"
check_eq "sha512 line matches coreutils sha512sum" \
    "$(sha512sum "$TREE/a.txt" | cut -c 1-128)" "$(cut -c 1-128 "$WORK/s512.got")"
check "checksum missing file exits 1" 1 "$BIN" checksum "$WORK/nope.txt"
check "checksum bad algo exits 2" 2 "$BIN" checksum -algo bogus "$TREE/a.txt"
check "checksum -out into missing dir exits 2" 2 "$BIN" checksum -out "$WORK/nodir/x.sums" "$TREE/a.txt"
check "checksum empty exclude pattern exits 2" 2 "$BIN" checksum -dir "$TREE" -exclude ""
check "checksum -dir with file args exits 2" 2 "$BIN" checksum -dir "$TREE" "$TREE/a.txt"

# ---- verify ----
check "verify happy path exits 0" 0 "$BIN" verify -manifest "$WORK/man.sums" -root "$TREE"
check "verify -quiet exits 0" 0 "$BIN" verify -manifest "$WORK/man.sums" -root "$TREE" -quiet
check "verify -jobs 2 exits 0" 0 "$BIN" verify -manifest "$WORK/man.sums" -root "$TREE" -jobs 2
"$BIN" verify -manifest "$WORK/man.sums" -root "$TREE" -quiet > "$WORK/v1.txt"
"$BIN" verify -manifest "$WORK/man.sums" -root "$TREE" -quiet -jobs 2 > "$WORK/v2.txt"
check_files_eq "verify report unaffected by -jobs" "$WORK/v1.txt" "$WORK/v2.txt"
check "verify subset via relative positional exits 0" 0 "$BIN" verify -manifest "$WORK/man.sums" -root "$TREE" a.txt
check "verify subset via absolute positional exits 1 (entries are root-relative)" 1 "$BIN" verify -manifest "$WORK/man.sums" -root "$TREE" "$TREE/a.txt"
check "verify missing manifest exits 1" 1 "$BIN" verify -manifest "$WORK/missing.sums" -root "$TREE"
printf "garbage line\n" > "$WORK/bad.sums"
check "verify malformed manifest exits 1" 1 "$BIN" verify -manifest "$WORK/bad.sums" -root "$TREE"
check "verify missing -manifest exits 2" 2 "$BIN" verify
cp -r "$TREE" "$WORK/tree2"
printf "tampered\n" > "$WORK/tree2/a.txt"
check "verify tampered file exits 1" 1 "$BIN" verify -manifest "$WORK/man.sums" -root "$WORK/tree2"
rm "$WORK/tree2/sub/b.txt"
check "verify missing file exits 1" 1 "$BIN" verify -manifest "$WORK/man.sums" -root "$WORK/tree2"
cp -r "$TREE" "$WORK/tree3"
printf "extra\n" > "$WORK/tree3/extra.txt"
check "verify -strict unlisted file exits 1" 1 "$BIN" verify -manifest "$WORK/man.sums" -root "$WORK/tree3" -strict
check "verify -strict with exclude exits 0" 0 "$BIN" verify -manifest "$WORK/man.sums" -root "$WORK/tree3" -strict -exclude "extra.txt"
check "verify -strict clean tree exits 0" 0 "$BIN" verify -manifest "$WORK/man.sums" -root "$TREE" -strict
"$BIN" verify -manifest "$WORK/man.sums" -root "$TREE" -format json -quiet > "$WORK/v.json"
check_has "verify json opens with {" "^{" "$WORK/v.json"
check_has "verify json closes with }" "^}$" "$WORK/v.json"
if [ "$(id -u)" != 0 ]; then
    cut -c 1-64 "$WORK/man.sums" | head -1 > "$WORK/digest.a"
    printf "%s  unreadable.txt\n" "$(cat "$WORK/digest.a")" > "$WORK/unread.mf"
    mkdir -p "$WORK/tree5"
    cp "$TREE/a.txt" "$WORK/tree5/unreadable.txt"
    chmod 000 "$WORK/tree5/unreadable.txt"
    check "verify unreadable file exits 1 (non-root)" 1 "$BIN" verify -manifest "$WORK/unread.mf" -root "$WORK/tree5"
    chmod 644 "$WORK/tree5/unreadable.txt"
fi

# ---- checksum exclusions ----
check "checksum -exclude all-txt exits 0" 0 "$BIN" checksum -dir "$TREE" -exclude "*.txt" -out "$WORK/excl.sums"
check_eq "exclude *.txt leaves zero entries" 0 "$(wc -l < "$WORK/excl.sums")"
check "checksum -exclude sub/* exits 0" 0 "$BIN" checksum -dir "$TREE" -exclude "sub/*" -out "$WORK/excl2.sums"
check_eq "exclude sub/* leaves three entries" 3 "$(wc -l < "$WORK/excl2.sums")"
check_eq "exclude sub/* drops sub/b.txt" 0 "$(grep -c "sub/b.txt" "$WORK/excl2.sums" || true)"
check "checksum invalid exclude pattern exits 2" 2 "$BIN" checksum -dir "$TREE" -exclude "$(printf "\133")"

# ---- compare ----
"$BIN" checksum -dir "$TREE" -out "$WORK/c1.sums"
"$BIN" checksum -dir "$TREE" -out "$WORK/c2.sums"
check "compare identical exits 0" 0 "$BIN" compare "$WORK/c1.sums" "$WORK/c2.sums"
cp -r "$TREE" "$WORK/tree6"
printf "tampered\n" > "$WORK/tree6/a.txt"
printf "added file\n" > "$WORK/tree6/new.txt"
rm "$WORK/tree6/gamma.txt"
"$BIN" checksum -dir "$WORK/tree6" -out "$WORK/c6.sums"
set +e
"$BIN" compare "$WORK/c1.sums" "$WORK/c6.sums" > "$WORK/cmp.txt" 2>"$WORK/cmp.err"
cmp_rc=$?
set -e
check_eq "compare changed+added+removed exits 1" 1 "$cmp_rc"
check_has "compare report flags CHANGED" "CHANGED" "$WORK/cmp.txt"
check_has "compare report flags ADDED" "ADDED" "$WORK/cmp.txt"
check_has "compare report flags REMOVED" "REMOVED" "$WORK/cmp.txt"
set +e
"$BIN" compare -format json "$WORK/c1.sums" "$WORK/c6.sums" > "$WORK/cmp.json" 2>"$WORK/cmpjson.err"
set -e
check_has "compare json opens with {" "^{" "$WORK/cmp.json"
check_has "compare json closes with }" "^}$" "$WORK/cmp.json"
check "compare malformed manifest exits 1" 1 "$BIN" compare "$WORK/c1.sums" "$WORK/bad.sums"
check "compare missing manifest exits 1" 1 "$BIN" compare "$WORK/c1.sums" "$WORK/missing.sums"
check "compare one arg exits 2" 2 "$BIN" compare "$WORK/c1.sums"

# ---- summary ----
echo
printf "smoke: %d passed, %d failed\n" "$NOK" "$FAIL"
test "$FAIL" -eq 0 || exit 1
echo "SMOKE OK"
