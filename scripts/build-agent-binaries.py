#!/usr/bin/env python3
"""Construit PJSUA2 2.18 uniquement sur Marc-Home ; aucun upload, aucun build client."""
if __name__ == '__main__':
    from storage_maintenance import guard
    guard(10)

import argparse
from agent_build_container import run_container
from storage_maintenance import Maintenance
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
TARGETS={'ubuntu-24.04-amd64-cp312':('ubuntu:24.04','3.12'),'debian-12-amd64-cp311':('debian:bookworm-slim','3.11'),'debian-13-arm64-cp313':('debian:trixie-slim','3.13')}
DOCKERFILE='''ARG BASE_IMAGE
FROM ${BASE_IMAGE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get upgrade -y --no-install-recommends \\
    && apt-get install -y --no-install-recommends python3 python3-dev python3-venv build-essential swig curl ca-certificates libssl-dev libasound2-dev libopus-dev \\
    && rm -rf /var/lib/apt/lists/*
# BuildKit verifies both wheels before any Python code from them runs.
# Avoid bootstrapping the venv from old bundled copies in the distribution.
ADD --checksum=sha256:5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb https://files.pythonhosted.org/packages/81/58/267b69da183283de67d6f1567dca30b7725f556a5a96451a096e426097e4/pip-26.3.1-py3-none-any.whl /build-tools/
ADD --checksum=sha256:ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2 https://files.pythonhosted.org/packages/ef/55/6dc6d6bb953bdfc52519a0059592c52b6e3b8ad51cf8256dffceb55b0610/setuptools-84.2.1-py3-none-any.whl /build-tools/
RUN --network=none python3 -m venv --without-pip /opt/voiceprobe/venv \\
    && PYTHONPATH=$(echo /build-tools/pip-*.whl) /opt/voiceprobe/venv/bin/python -m pip install \\
        --no-cache-dir --no-index --ignore-installed --no-deps --only-binary=:all: /build-tools/*.whl \\
    && /opt/voiceprobe/venv/bin/python -I -m pip check
COPY build-pjsip.sh instrument-pjsip.py rtp-observer.h rtcp-safe.h compatibility.json /
RUN VOICEPROBE_CONTROLLED_BUILD=marc-home /bin/bash /build-pjsip.sh
ARG VP_STORAGE_CAMPAIGN
ARG VP_STORAGE_ROOT
LABEL net.wifx.project=voiceprobe net.wifx.storage.workspace="$VP_STORAGE_ROOT" net.wifx.storage.campaign="$VP_STORAGE_CAMPAIGN" net.wifx.storage.disposable=true
'''
EXPORT='''import pjsua2 as p,sys,sysconfig,platform,json,subprocess,shutil,pathlib,os
source=json.loads(pathlib.Path('/compatibility.json').read_text())
project=pathlib.Path('/var/tmp/voiceprobe-pjsip-build')/('pjproject-'+source['pjsip_revision'])
root=pathlib.Path('/out');module=pathlib.Path(p.__file__);extension=next(module.parent.glob('_pjsua2*.so'))
e=p.Endpoint();e.libCreate();c=p.EpConfig();c.logConfig.level=0;c.logConfig.consoleLevel=0;e.libInit(c);e.libStart();e.audDevManager().setNullDev()
assert e.libVersion().full==source['pjsip_version']
assert hasattr(p.Call,'getVoiceProbeStats')
assert all(any(x.codecId.startswith(k) for x in e.codecEnum2()) for k in ('G722/','PCMA/','PCMU/'));e.libDestroy()
for path in (module,extension):shutil.copy2(path,root/path.name)
subprocess.run(['strip','--strip-unneeded',str(root/extension.name)],check=True)
shared=subprocess.check_output(['ldd',str(root/extension.name)],text=True);assert 'not found' not in shared
metadata={'platform':sys.argv[1],'pjsip_version':source['pjsip_version'],'pjsip_revision':source['pjsip_revision'],'python':'.'.join(map(str,sys.version_info[:2])),'soabi':sysconfig.get_config_var('SOABI'),'glibc':platform.libc_ver()[1],'shared_libraries':shared,'source_sha256':source['pjsip_source_sha256'],'calls':128,'accounts':32,'codecs':['G722','PCMA','PCMU'],'cpu_baseline':'armv8-a generic' if platform.machine()=='aarch64' else 'x86-64 generic','architecture':platform.machine(),'builder_image_id':sys.argv[4],'rtcp_patch_sha256':(project/'voiceprobe-rtcp-patch.sha256').read_text().strip(),'rtcp_arithmetic':'vp-rtcp-safe-v1','rtcp_arithmetic_sha256':(project/'voiceprobe-rtcp-safe.sha256').read_text().strip(),'rtp_observer_protocol':2,'rtp_playout_distribution_protocol':2,'observer_sha256':(project/'voiceprobe-observer.sha256').read_text().strip()}
(root/'binary.json').write_text(json.dumps(metadata,indent=2)+'\\n');shutil.copy2(project/'COPYING',root/'COPYING')
for path in root.iterdir():os.chown(path,int(sys.argv[2]),int(sys.argv[3]));path.chmod(0o644)
'''
def main(args):
    docker=['docker','--host','unix:///var/run/docker.sock']
    if json.loads(subprocess.check_output(docker+['info','--format','{{json .}}']))['Name']!='docker-desktop':raise ValueError('Docker Desktop Marc-Home requis.')
    if args.output.exists():raise ValueError('Destination existante refusée ; conserver les paquets immuables.')
    args.output.mkdir(parents=True,mode=0o700);sdk=args.output/args.platform;sdk.mkdir(mode=0o755)
    default,python=TARGETS[args.platform];base=args.base or default
    architecture='arm64' if args.platform=='debian-13-arm64-cp313' else 'amd64'
    baseinfo=json.loads(subprocess.check_output(docker+['image','inspect','--platform','linux/'+architecture,base]))[0]
    if baseinfo['Architecture']!=architecture or baseinfo['Os']!='linux':raise ValueError('Architecture de la base différente de la cible.')
    base_reference=(baseinfo.get('RepoDigests') or [base])[0]
    image='voiceprobe-agent-sdk:'+args.platform+'-'+os.urandom(6).hex()
    with tempfile.TemporaryDirectory(prefix='builder-',dir=os.environ.get('VP_STORAGE_SCRATCH', str(args.output))) as tmp:
        context=Path(tmp);(context/'Dockerfile').write_text(DOCKERFILE);shutil.copy2(ROOT/'scripts/build-pjsip.sh',context/'build-pjsip.sh');shutil.copy2(ROOT/'scripts/instrument-pjsip.py',context/'instrument-pjsip.py');shutil.copy2(ROOT/'agent/installer/rtp-observer.h',context/'rtp-observer.h');shutil.copy2(ROOT/'agent/installer/rtcp-safe.h',context/'rtcp-safe.h')
        shutil.copy2(ROOT/'agent/installer/compatibility.json',context/'compatibility.json')
        with (args.output/'build-private.log').open('wb') as log:
            subprocess.run(docker+['build','--provenance=false','--pull=false','--platform','linux/'+architecture,
                '--build-arg','BASE_IMAGE='+base_reference,'--build-arg','VP_STORAGE_ROOT='+str(ROOT),
                '--build-arg','VP_STORAGE_CAMPAIGN='+os.environ['VP_STORAGE_CAMPAIGN'],'-t',image,str(context)],
                check=True,stdout=log,stderr=subprocess.STDOUT)
    # The platform manifest ID of a multi-platform index may not be locally addressable.
    # Keep both the selected platform and the actual engine ID under control.
    built=json.loads(subprocess.check_output(docker+['image','inspect',image]))[0]
    if built['Architecture']!=architecture or built['Os']!='linux':
        raise ValueError('Architecture du SDK incompatible.')
    Maintenance().register('image', built['Id'])
    export_runtime(docker,args.output,args.platform,architecture,python,image,built['Id'],base_reference,baseinfo['Id'])


def export_runtime(docker, output, platform, architecture, python, image, image_id, base_reference, base_id):
    sdk=output/platform
    run_container(docker,['--platform','linux/'+architecture,'--pull=never','--mount','type=bind,src='+str(sdk.resolve())+',dst=/out',image,'/opt/voiceprobe/venv/bin/python','-c',EXPORT,platform,str(os.getuid()),str(os.getgid()),image_id])
    metadata=json.loads((sdk/'binary.json').read_text())
    if metadata['python']!=python:raise ValueError('Version Python produite incompatible.')
    (output/'provenance.json').write_text(json.dumps({'base_image':base_id,'builder_image':image_id,'builder_reference':image,'base_reference':base_reference,'platform':platform},indent=2))
    subprocess.run(['python3',str(ROOT/'scripts/build-agent-python-runtime.py'),'--platform',platform,'--sdk-dir',str(sdk),'--builder-image',image,'--output',str(output/(platform+'-offline.tar.gz'))],check=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--platform',required=True,choices=TARGETS);p.add_argument('--output',required=True,type=Path);p.add_argument('--base');main(p.parse_args())
