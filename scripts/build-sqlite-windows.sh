#!/bin/sh
# Run in the same pinned, network-disabled MinGW builder as PJSUA2.
set -eu
test "$#" = 2
input=$1
output=$2
test -f "$input" && test ! -L "$input"
test -d "$output" && test ! -e "$output/sqlite3.dll"
printf '%s  %s\n' c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782 "$input" | sha256sum --strict --check -
scratch=$(mktemp -d)
trap 'rm -f "$scratch/sqlite3.c" "$scratch/sqlite3.dll" "$scratch/pe.txt"; rmdir "$scratch"' EXIT
unzip -p "$input" sqlite-amalgamation-3550000/sqlite3.c > "$scratch/sqlite3.c"
export SOURCE_DATE_EPOCH=0 LC_ALL=C
cc=x86_64-w64-mingw32-gcc-posix
"$cc" --version | head -n 1
(
cd "$scratch"
"$cc" -std=c11 -O2 -shared -s -static -static-libgcc -fstack-protector-strong \
    -frandom-seed=sqlite-3550000 -ffile-prefix-map="$scratch"=. \
    -Wl,--no-insert-timestamp,--dynamicbase,--nxcompat,--high-entropy-va,--image-base,0x180000000 \
    '-DSQLITE_API=__declspec(dllexport)' -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_AUTOINIT \
    -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5 \
    -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_RTREE \
    sqlite3.c -o sqlite3.dll -lssp
)
x86_64-w64-mingw32-objdump -p "$scratch/sqlite3.dll" > "$scratch/pe.txt"
for item in HIGH_ENTROPY_VA DYNAMIC_BASE NX_COMPAT sqlite3_initialize sqlite3_prepare_v2 sqlite3_open_v2; do
    grep -q "$item" "$scratch/pe.txt"
done
grep 'DLL Name:' "$scratch/pe.txt"
if grep 'DLL Name:' "$scratch/pe.txt" | grep -Eiv ' (kernel32|msvcrt|advapi32|user32|bcrypt)\.dll$'; then
    printf '%s\n' 'Unexpected DLL dependency' >&2
    exit 1
fi
install -m0644 "$scratch/sqlite3.dll" "$output/sqlite3.dll"
sha256sum "$output/sqlite3.dll"
