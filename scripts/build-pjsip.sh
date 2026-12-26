#!/usr/bin/env bash
set -euo pipefail
if [[ "${VOICEPROBE_CONTROLLED_BUILD:-}" != marc-home ]]; then
 echo 'Construction PJSIP réservée au LAB Marc-Home. Utiliser le binaire qualifié ; aucun fallback source automatique.' >&2
 exit 1
fi
BUILD_SCRIPT_DIRECTORY=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PJSIP_PREFIX=${VOICEPROBE_PJSIP_PREFIX:-/opt/voiceprobe/pjsip}
PYTHON_EXEC=${VOICEPROBE_PYTHON:-/opt/voiceprobe/venv/bin/python}
BUILD_DIR=${VOICEPROBE_BUILD_DIR:-/var/tmp/voiceprobe-pjsip-build}
LOCK="$BUILD_SCRIPT_DIRECTORY/compatibility.json"
if [[ ! -f "$LOCK" ]]; then LOCK="$BUILD_SCRIPT_DIRECTORY/../agent/installer/compatibility.json"; fi
read -r PJSIP_VERSION PJSIP_REVISION PJSIP_SHA256 < <("$PYTHON_EXEC" -c '
import json, sys
meta=json.load(open(sys.argv[1]))
print(meta["pjsip_version"],meta["pjsip_revision"],meta["pjsip_source_sha256"])
' "$LOCK")
[[ "$PJSIP_REVISION" =~ ^[0-9a-f]{40}$ && "$PJSIP_SHA256" =~ ^[0-9a-f]{64}$ ]]
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
if [[ ! -f pjproject-${PJSIP_REVISION}.tar.gz ]];then
 curl --proto '=https' --proto-redir '=https' --retry 3 --retry-all-errors -fsSL https://codeload.github.com/pjsip/pjproject/tar.gz/${PJSIP_REVISION} -o pjproject-${PJSIP_REVISION}.tar.gz
fi
echo "$PJSIP_SHA256  pjproject-${PJSIP_REVISION}.tar.gz" | sha256sum -c -
tar xzf pjproject-${PJSIP_REVISION}.tar.gz
cd "pjproject-$PJSIP_REVISION"
if [ ! -f "$BUILD_SCRIPT_DIRECTORY/rtp-observer.h" ]; then
  VOICEPROBE_OBSERVER_HEADER="$BUILD_SCRIPT_DIRECTORY/../agent/installer/rtp-observer.h"
fi
"$PYTHON_EXEC" "$BUILD_SCRIPT_DIRECTORY/instrument-pjsip.py" "$PWD" "${VOICEPROBE_OBSERVER_HEADER:-$BUILD_SCRIPT_DIRECTORY/rtp-observer.h}"
printf '#define PJSUA_MAX_CALLS 128\n#define PJSUA_MAX_ACC 32\n#define PJSUA_MAX_CONF_PORTS 512\n' > pjlib/include/pj/config_site.h
case "$(uname -m)" in
 x86_64|amd64) architecture_flags='-fPIC -O2 -march=x86-64 -mtune=generic';;
 aarch64|arm64) architecture_flags='-fPIC -O2 -march=armv8-a -mtune=generic';;
 *) printf 'Architecture de construction non qualifiée.\n' >&2; exit 1;;
esac
./configure --prefix="$PJSIP_PREFIX" CFLAGS="$architecture_flags" CXXFLAGS="$architecture_flags" --disable-video --disable-sound --disable-libyuv --disable-ffmpeg --disable-v4l2 --disable-openh264
make dep
# The upstream lib target builds PJSUA2 without standalone utilities. Its
# pjsua-stress executable needs glibc execinfo.h, absent on musl.
make -j"${VOICEPROBE_BUILD_JOBS:-2}" lib
make install
cd pjsip-apps/src/swig/python
PATH="$(dirname "$PYTHON_EXEC"):$PATH" make
"$PYTHON_EXEC" setup.py install
"$PYTHON_EXEC" -c 'import pjsua2; print("PJSUA2 binding available")'

install -d -m 0755 "$PJSIP_PREFIX"
printf '%s\n' "$PJSIP_VERSION;calls=128;accounts=32;conf_ports=512;rtp_observer=2" > "$PJSIP_PREFIX/voiceprobe-build.txt"
