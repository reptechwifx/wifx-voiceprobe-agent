# The Docker Agent uses a separate musl build. No native glibc SDK or build
# toolchain is part of the Synology image. Keep the PJSIP recipe common.
ARG BASE_IMAGE=alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
FROM $BASE_IMAGE AS sdk
RUN apk upgrade --no-cache && apk add --no-cache \
    bash build-base linux-headers curl ca-certificates openssl-dev opus-dev \
    python3 python3-dev py3-setuptools swig \
    && python3 -m venv --without-pip --system-site-packages /opt/voiceprobe/venv
COPY scripts/build-pjsip.sh scripts/instrument-pjsip.py agent/installer/rtp-observer.h agent/installer/rtcp-safe.h agent/installer/compatibility.json /recipe/
RUN VOICEPROBE_CONTROLLED_BUILD=marc-home VOICEPROBE_BUILD_JOBS=4 bash /recipe/build-pjsip.sh \
    && mkdir /export \
    && /opt/voiceprobe/venv/bin/python -c 'import pjsua2,shutil,pathlib; p=pathlib.Path(pjsua2.__file__); shutil.copy(p,"/export"); shutil.copy(next(p.parent.glob("_pjsua2*.so")),"/export")' \
    && strip --strip-unneeded /export/_pjsua2*.so \
    && cp /var/tmp/voiceprobe-pjsip-build/pjproject-*/COPYING /export/COPYING

FROM $BASE_IMAGE AS runtime
RUN apk upgrade --no-cache && apk add --no-cache \
    python3 py3-requests py3-websockets py3-numpy ca-certificates openssl \
    libstdc++ opus iproute2 traceroute \
    && tool="$(apk info -L traceroute | awk '/(^|\/)traceroute$/ {print "/"$0; exit}')" \
    && test -x "$tool" && "$tool" --version 2>&1 | grep -i 'traceroute' \
    && ln -sf "$tool" /usr/bin/traceroute.db \
    && addgroup -g 1000 probe && adduser -D -G probe -u 1000 probe \
    && install -d -m 0700 -o 1000 -g 1000 /var/lib/voiceprobe
COPY --from=sdk /export/ /opt/voiceprobe/pjsip/
WORKDIR /opt/voiceprobe
ENV PYTHONPATH=/opt/voiceprobe/agent/src:/opt/voiceprobe/pjsip \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN python3 - <<'PY'
import requests, numpy, pjsua2 as pj
from websockets.asyncio.client import connect
ep = pj.Endpoint()
ep.libCreate()
cfg = pj.EpConfig()
cfg.logConfig.level = cfg.logConfig.consoleLevel = 0
ep.libInit(cfg)
ep.libStart()
ep.audDevManager().setNullDev()
assert ep.libVersion().full == '2.18' and hasattr(pj.Call, 'getVoiceProbeStats')
assert all(any(c.codecId.startswith(k) for c in ep.codecEnum2()) for k in ('G722/', 'PCMA/', 'PCMU/'))
ep.libDestroy()
PY
COPY agent/VERSION agent/LICENSE ./
COPY agent/src/ agent/src/
COPY agent/web/ agent/web/
COPY agent/VERSION agent/LICENSE agent/NOTICE.md agent/
COPY scripts/configure-agent.py infrastructure/agent/container-entrypoint.py scripts/
COPY agent/installer/manage.py agent/installer/healthcheck.py installer/
ARG SOURCE_REVISION
RUN printf '%s\n' "$SOURCE_REVISION" > agent/BUILD_ID \
    && chmod -R a+rX,go-w .
# An umask of 077 on the signing host must not leave root-only code or
# metadata in the image. Check the same account used in production.
USER 1000:1000
RUN --network=none python3 -B - <<'PY'
import os
from pathlib import Path
from transport_security import websocket_connector
import main, version
assert os.geteuid() == 1000 and os.getegid() == 1000
assert version.BUILD_ID == os.environ['SOURCE_REVISION']
for path in Path('.').rglob('*'):
    assert os.access(path, os.R_OK) and not os.access(path, os.W_OK), path
websocket_connector()
PY

FROM scratch
COPY --from=runtime / /
ARG SOURCE_REVISION
ARG AGENT_VERSION
LABEL net.wifx.project="voiceprobe-agent" org.opencontainers.image.revision="$SOURCE_REVISION" org.opencontainers.image.version="$AGENT_VERSION"
# Even an existing WORKDIR can add an empty layer to a scratch image.
# The entrypoint restores the application directory before bootstrap.
ENV PYTHONPATH=/opt/voiceprobe/agent/src:/opt/voiceprobe/pjsip \
    PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
VOLUME ["/var/lib/voiceprobe"]
USER 1000:1000
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=4 CMD ["python3","/opt/voiceprobe/installer/healthcheck.py"]
ENTRYPOINT ["python3","/opt/voiceprobe/scripts/container-entrypoint.py"]
CMD ["python3","/opt/voiceprobe/agent/src/main.py"]
