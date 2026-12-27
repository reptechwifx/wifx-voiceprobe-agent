#!/usr/bin/env python3
"""Sources exactes Agent : collecte locale contrôlée, aucune publication ni décision de licence implicite."""
if __name__ == '__main__':
    from storage_maintenance import guard
    guard(5)

import argparse,concurrent.futures,email,gzip,hashlib,io,json,os,re,shutil,subprocess,tarfile,urllib.parse,zipfile
from pathlib import Path
import requests
from urllib3.util.retry import Retry
LOCK=json.loads((Path(__file__).resolve().parents[1]/'agent/installer/compatibility.json').read_text())
PJSIP_SHA=LOCK['pjsip_source_sha256']
PJSIP_ARCHIVE='pjproject-'+LOCK['pjsip_revision']+'.tar.gz'
HOSTS={'snapshot.debian.org','pypi.org','files.pythonhosted.org','codeload.github.com','raw.githubusercontent.com','distfiles.alpinelinux.org'}
CACHE=None
def sha(path,algorithm='sha256'):
    with path.open('rb') as f:return hashlib.file_digest(f,algorithm).hexdigest()
def name(value):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,200}',value):raise ValueError('Nom de source refusé.')
    return value
def session():
    s=requests.Session();s.trust_env=False
    retries=Retry(total=3,backoff_factor=.5,status_forcelist=[429,500,502,503,504],allowed_methods=['GET'])
    s.mount('https://',requests.adapters.HTTPAdapter(max_retries=retries))
    return s
def url(value):
    p=urllib.parse.urlsplit(value)
    if p.scheme!='https' or p.hostname not in HOSTS or p.username or p.password or p.port or p.query or p.fragment:raise ValueError('Source amont HTTPS hors périmètre.')
    return value
def metadata(value):
    r=session().get(url(value),timeout=(15,90),allow_redirects=False);r.raise_for_status();return r.json()
def download(value,path,expected=None,algorithm='sha256',size=None,optional=False):
    url(value);temporary=path.with_name(path.name+'.part');path.parent.mkdir(parents=True,exist_ok=True)
    if CACHE is not None and expected and not path.exists():
        for cached in CACHE.rglob(path.name):
            if cached.is_file() and not cached.is_symlink() and sha(cached,algorithm)==expected and (size is None or cached.stat().st_size==size):shutil.copyfile(cached,path);break
    if not (path.is_file() and expected and sha(path,algorithm)==expected):
        try:
            with session().get(value,stream=True,timeout=(15,180),allow_redirects=False) as r:
                if optional and r.status_code==404:return None
                if r.status_code!=200:raise ValueError('Téléchargement amont refusé HTTP'+str(r.status_code))
                with temporary.open('wb') as f:
                    for data in r.iter_content(1024*1024):f.write(data)
                    f.flush();os.fsync(f.fileno())
            if expected and sha(temporary,algorithm)!=expected:raise ValueError('Empreinte amont incorrecte.')
            if size is not None and temporary.stat().st_size!=size:raise ValueError('Source incomplète.')
            temporary.replace(path)
        finally:temporary.unlink(missing_ok=True)
    return {'name':path.name,'url':value,'sha256':sha(path),'bytes':path.stat().st_size}
def verify_dsc(path):
    text=path.read_text();count=0
    if 'Checksums-Sha256:\n' not in text:raise ValueError('Source Debian sans SHA256.')
    for line in text.split('Checksums-Sha256:\n',1)[1].splitlines():
        if not line.startswith(' '):break
        digest,size,filename=line.split();p=path.parent/name(filename)
        if not re.fullmatch('[a-f0-9]{64}',digest) or not p.is_file() or p.stat().st_size!=int(size) or sha(p)!=digest:raise ValueError('Source Debian incohérente avec son .dsc.')
        count+=1
    if not count:raise ValueError('Liste SHA256 Debian vide.')
    return count
def main():
    global CACHE
    from agent_build_container import run_container
    import agent_apk_sources
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--image',required=True);p.add_argument('--sdk',required=True,action='append',type=Path);p.add_argument('--output',required=True,type=Path);p.add_argument('--cache',type=Path);p.add_argument('--openblas-revision',required=True);p.add_argument('--openblas-sha256',required=True);args=p.parse_args();os.umask(0o077);CACHE=args.cache
    if not re.fullmatch('voiceprobe-agent-runtime:[A-Za-z0-9_.-]+',args.image) or not re.fullmatch('[a-f0-9]{8,40}',args.openblas_revision) or not re.fullmatch('[a-f0-9]{64}',args.openblas_sha256):raise ValueError('Références qualifiées explicites requises.')
    platforms=[]
    for path in args.sdk:
        with tarfile.open(path) as archive:
            platforms.append(json.load(archive.extractfile('pjsip/binary.json'))['platform'])
    if sorted(platforms)!=['debian-12-amd64-cp311','debian-13-arm64-cp313']:
        raise ValueError('Les deux SDK Debian sont obligatoires.')
    dk=['docker','--host','unix:///var/run/docker.sock'];info=json.loads(subprocess.check_output(dk+['info','--format','{{json .}}']))
    if info['Name']!='docker-desktop':raise ValueError('Collecte contrôlée Marc-Home/Docker Desktop requise.')
    image=json.loads(subprocess.check_output(dk+['image','inspect',args.image]))[0]
    if image['Config'].get('Labels',{}).get('net.wifx.project')!='voiceprobe-agent' or image['Architecture']!='amd64':raise ValueError('Image Agent AMD64 identifiée requise.')
    def inspect_tool(command,*arguments):
        return run_container(dk,['--pull=never','--network','none','--read-only','--cap-drop','ALL',
            '--security-opt','no-new-privileges:true','--tmpfs','/var/lib/voiceprobe','--entrypoint',command,
            image['Id'],*arguments],capture=True).decode()
    alpine='ID=alpine' in inspect_tool('cat','/etc/os-release').splitlines()
    if alpine:
        rows=agent_apk_sources.installed(inspect_tool('cat','/lib/apk/db/installed'))
    else:
        raw=inspect_tool('dpkg-query','-W','-f=${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n')
        rows=[dict(zip(['binary','version','source','source_version'],line.split('\t'))) for line in raw.splitlines()]
    collect_sources(args,rows,alpine)


def collect_sources(args,rows,alpine):
    import agent_apk_sources
    root=args.output;root.mkdir(mode=0o700,parents=True,exist_ok=False);sources=root/'sources';sources.mkdir();notices=root/'notices';notices.mkdir()
    (root/'binary-inventory.json').write_text(json.dumps(rows,indent=2))
    python=[]
    for sdk_path in args.sdk:
        with tarfile.open(sdk_path) as sdk:
            for member in sdk:
                if not member.isfile() or not member.name.endswith('.whl'):continue
                with zipfile.ZipFile(io.BytesIO(sdk.extractfile(member).read())) as wheel:
                    meta=email.message_from_bytes(wheel.read(next(n for n in wheel.namelist() if n.endswith('.dist-info/METADATA'))));python.append((meta['Name'],meta['Version']))
                    for filename in wheel.namelist():
                        if not filename.endswith('/') and any(x in filename.lower() for x in ['license','copying','notice']):
                            target=notices/name(meta['Name']+'-'+meta['Version'])/filename.replace('/','_');target.parent.mkdir(exist_ok=True);target.write_bytes(wheel.read(filename))
    upstream=[]
    for package,version in sorted(set(python)):
        data=metadata('https://pypi.org/pypi/'+urllib.parse.quote(package,safe='')+'/'+urllib.parse.quote(version,safe='')+'/json');matches=[x for x in data['urls'] if x['packagetype']=='sdist']
        if len(matches)!=1:raise ValueError('Source Python absente ou ambiguë.')
        entry=matches[0];upstream.append(download(entry['url'],sources/name(entry['filename']),entry['digests']['sha256']))
    upstream.append(download('https://codeload.github.com/pjsip/pjproject/tar.gz/'+LOCK['pjsip_revision'],sources/PJSIP_ARCHIVE,PJSIP_SHA))
    upstream.append(download('https://codeload.github.com/OpenMathLib/OpenBLAS/tar.gz/'+args.openblas_revision,sources/('openblas-'+args.openblas_revision+'.tar.gz'),args.openblas_sha256))
    if ('numpy','2.2.6') in {(pkg.lower(),version) for pkg,version in python}:
        upstream.append(download('https://codeload.github.com/OpenMathLib/OpenBLAS/tar.gz/refs/tags/v0.3.29',
            sources/'OpenBLAS-0.3.29.tar.gz','38240eee1b29e2bde47ebb5d61160207dc68668a54cac62c076bb5032013b1eb'))
    def debian(pair):
        package,version=pair;folder=sources/'debian'/name(package);folder.mkdir(parents=True,exist_ok=True);items=metadata('https://snapshot.debian.org/mr/package/'+urllib.parse.quote(package,safe='')+'/'+urllib.parse.quote(version,safe='')+'/srcfiles');files=[]
        for item in items['result']:
            digest=item['hash']
            if not re.fullmatch('[a-f0-9]{40}',digest):raise ValueError('Identifiant snapshot invalide.')
            record=next(x for x in metadata('https://snapshot.debian.org/mr/file/'+digest+'/info')['result'] if x.get('name'));target=folder/name(record['name']);receipt=download('https://snapshot.debian.org/file/'+digest,target,digest,'sha1',record['size']);receipt['name']=str(target.relative_to(sources));files.append(receipt)
        dscs=list(folder.glob('*.dsc'));matches=[x for x in dscs if ('_'+version.removeprefix(version.split(':')[0]+':')+'.dsc' if ':' in version else '_'+version+'.dsc') in x.name]
        if len(matches)!=1:raise ValueError('Fichier .dsc exact absent ou ambigu.')
        checked=verify_dsc(matches[0]);receipt={'source':package,'version':version,'files':files,'dsc_sha256_entries_verified':checked};(folder/('receipt-'+hashlib.sha256(version.encode()).hexdigest()[:12]+'.json')).write_text(json.dumps(receipt,indent=2));return receipt
    if alpine:
        distribution='alpine'
        os_sources=agent_apk_sources.collect(rows,sources/distribution,download)
        agent_apk_sources.verify_tree(rows,sources/distribution)
    else:
        distribution='debian'
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            os_sources=list(pool.map(debian,sorted({(r['source'],r['source_version']) for r in rows})))
    (sources/'SOURCE-INVENTORY.json').write_text(json.dumps({'upstream':upstream,distribution:os_sources},indent=2)+'\n')
    with tarfile.open(sources/PJSIP_ARCHIVE) as archive:
        for member in archive:
            relative=Path(member.name)
            if '..' in relative.parts or relative.is_absolute():raise ValueError('Chemin amont refusé.')
            if member.isfile() and any(x in relative.name.upper() for x in ['LICENSE','COPYING','COPYRIGHT','NOTICE','PJSIP_NOTES']):
                target=notices/'pjsip'/Path(*relative.parts[1:]);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(archive.extractfile(member).read())
    recipes=sources/'voiceprobe-pjsip-observer';recipes.mkdir()
    project=Path(__file__).resolve().parents[1]
    for source in ['scripts/instrument-pjsip.py','scripts/build-pjsip.sh','agent/installer/rtp-observer.h','agent/installer/rtcp-safe.h','agent/installer/compatibility.json']:
        shutil.copy2(project/source,recipes/Path(source).name)
    for entry in ['infrastructure/agent/Dockerfile','scripts/build-agent-binaries.py',
                  'scripts/prepare-agent-public-runtime.py','scripts/agent_build_container.py',
                  'scripts/agent_apk_sources.py','scripts/agent_source_review.py','scripts/collect-agent-corresponding-sources.py',
                  'scripts/build-agent-python-runtime.py','scripts/package-agent-release.py',
                  'scripts/package-agent-manager.py','scripts/storage_maintenance.py',
                  'scripts/cleanup-voiceprobe.py','infrastructure/storage-policy.json',
                  'scripts/build-pjsip.sh','scripts/instrument-pjsip.py',
                  'agent/installer/compatibility.json','agent/installer/rtp-observer.h',
                  'agent/installer/rtcp-safe.h','agent/installer/manage.py',
                  'agent/installer/healthcheck.py','agent/installer/bootstrap.sh.in','scripts/agent-native-bootstrap.sh.in',
                  'agent/NOTICE.md','agent/LICENSE','infrastructure/agent/container-entrypoint.py',
                  'docs/installation/agent-public-template.md','scripts/configure-agent.py']:
        target=sources/'build'/entry
        target.parent.mkdir(exist_ok=True,parents=True)
        shutil.copy2(project/entry,target)
    shutil.copytree(project/'agent/installer/requirements',sources/'build/agent/installer/requirements',
                    ignore=shutil.ignore_patterns('ubuntu-*'))
    import agent_source_review, tempfile
    bundle=root/'corresponding-sources.tar.gz'
    with tempfile.TemporaryDirectory(prefix='source-review-',dir=root) as temporary:
        staged=Path(temporary)/bundle.name
        reviewed=agent_source_review.bundle(sources,staged,scratch=temporary)
        staged.rename(bundle)
    print(json.dumps({'reviewed_archives':len(reviewed),'source_packages':len(os_sources),'python_dependencies':len(set(python)),'bundle_sha256':sha(bundle),'bundle_bytes':bundle.stat().st_size,'publication_performed':False,'license_and_public_test_fixture_review_still_required':True}))
if __name__=='__main__':
    try:main()
    except (ValueError,OSError,requests.RequestException,subprocess.CalledProcessError) as error:raise SystemExit('ÉCHEC CONTRÔLÉ : collecte de sources refusée ('+type(error).__name__+').')
