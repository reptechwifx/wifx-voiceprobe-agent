#!/usr/bin/env python3
"""Gestionnaire Agent autonome : HTTPS signé, releases, sauvegardes et reprise."""
import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import runpy
import secrets
import shlex
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

INSTALLER_VERSION = '1.0.6'
MAX_ARTIFACT = 1024 * 1024 * 1024
MIN_FREE = 512 * 1024 * 1024

# Installed from this signed manager, never downloaded or supplied by the Agent.
# One read-only program serves as bounded worker and unprivileged traceroute proxy.
DOCKER_NETWORK_PROFILE = 'isolated-net-raw-v1'
DOCKER_NETWORK_PROGRAM = r'''#!/usr/bin/python3
import argparse, ctypes, ipaddress, json, os, re, select, socket, stat, struct, subprocess, sys, threading, time
from pathlib import Path

SOCKET='/run/voiceprobe-network/diagnostics.sock'
RAW=1<<13

def process_state(pid='self'):
    values=dict(line.split(':',1) for line in Path('/proc/'+str(pid)+'/status').read_text().splitlines() if ':' in line)
    return {key:values[key].strip() for key in ('Uid','Gid','CapPrm','CapEff','CapBnd')}

def no_new_privileges():
    libc=ctypes.CDLL(None,use_errno=True)
    result=libc.prctl(39,0,0,0,0)  # PR_GET_NO_NEW_PRIVS, available since Linux 3.5.
    if result not in (0,1):raise OSError(ctypes.get_errno(),'PR_GET_NO_NEW_PRIVS unavailable')
    return bool(result)

def peer(value):
    address=ipaddress.ip_address(value)
    if address.is_unspecified or address.is_multicast or address.is_link_local or (address.is_reserved and not address.is_loopback):
        raise ValueError('Invalid numeric unicast peer')
    return str(address)

def trace(request,verification=False,client=None):
    # Keep the historical fixed profile. Protocol 2 carries bounded integer
    # milliseconds and a destination port, never arbitrary CLI fragments.
    common={'operation','method','peer','queries','hops','sport'}
    timed=set(request)==common|{'wait_ms','interval_ms','port'}
    if request.get('operation')!='trace' or (not timed and set(request)!=common|{'wait'}):raise ValueError('Unknown request')
    method=request['method'];address=peer(request['peer'])
    if method not in ('udp','icmp') or type(request['queries']) is not int or not 1<=request['queries']<=10 or type(request['hops']) is not int or not 1<=request['hops']<=20:
        raise ValueError('Invalid method or bounds')
    if type(request['sport']) is not int or request['sport'] not in (65001,65002):raise ValueError('Invalid source port')
    if timed:
        for name,low,high in [('interval_ms',10,1000),('wait_ms',20,2000),('port',1024,65535)]:
            if type(request[name]) is not int or not low<=request[name]<=high:raise ValueError('Invalid probe parameters')
        wait=str(request['wait_ms']/1000)+',0,0'
    else:
        if request['wait'] not in (.1,.5):raise ValueError('Invalid probe parameters')
        wait=str(request['wait'])
    args=['/usr/bin/traceroute.db','-n','-q',str(request['queries']),'-m',str(request['hops']),'-N','1','-t','184']
    args+=['-U','--sport='+str(request['sport']),'-p',str(request.get('port',65000))] if method=='udp' else ['-I']
    if timed:args+=['-z',str(request['interval_ms']/1000)]
    args+=['-w',wait,address,'100']
    process=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env={'PATH':'/usr/bin:/bin','LANG':'C'})
    observed=[]
    if verification:
        deadline=time.monotonic()+2
        while process.poll() is None and time.monotonic()<deadline:
            try:
                if Path('/proc/'+str(process.pid)+'/comm').read_text().strip().startswith('traceroute'):
                    observed.append(process_state(process.pid))
            except OSError:pass
            time.sleep(.005)
    deadline=time.monotonic()+(20 if timed else 16)
    while True:
        try:
            stdout,stderr=process.communicate(timeout=.2)
            break
        except subprocess.TimeoutExpired:
            # The Agent closes the proxy on its own (possibly shorter) deadline.
            if time.monotonic()>=deadline or client is not None and select.select([client],[],[],0)[0]:
                process.kill();process.communicate();return {'exit':124,'stdout':'','stderr':'Diagnostic time budget exceeded'}
    if len(stdout)+len(stderr)>65536:raise ValueError('Diagnostic output too large')
    return {'exit':process.returncode,'stdout':stdout,'stderr':stderr,'observed_processes':observed}

def serve():
    state=process_state()
    if os.geteuid()!=0 or os.getegid()!=1000 or not no_new_privileges() or any(int(state[k],16)!=RAW for k in ('CapPrm','CapEff','CapBnd')):
        raise RuntimeError('Isolated worker requires only NET_RAW and no-new-privileges')
    path=Path(SOCKET)
    if path.exists():
        info=path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=0 or info.st_gid!=1000:raise RuntimeError('Foreign socket')
        path.unlink()
    os.umask(0o117)
    server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);server.bind(SOCKET);server.listen(4)
    slots=threading.BoundedSemaphore(2)
    def handle(connection):
        try:
            connection.settimeout(2)
            _,uid,_=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if uid!=1000:raise ValueError('Unprivileged Agent only')
            raw=b''
            while b'\n' not in raw:
                block=connection.recv(2048)
                if not block or len(raw)+len(block)>2048:raise ValueError('Invalid request size')
                raw+=block
            request=json.loads(raw);connection.settimeout(22)
            if request=={'operation':'verify'}:
                results={}
                for method in ('udp','icmp'):
                    method_args=['-I'] if method=='icmp' else ['-U','--sport=65001','-p','65000']
                    result=trace(parse_request(['-n','-q','3','-m','1']+method_args+['-z','0.05','-w','0.1,0,0','127.0.0.1','100']),True,connection)
                    seen=result.pop('observed_processes',[])
                    if result['exit'] or not re.search(r'^\s*1\s+127\.0\.0\.1\s',result['stdout'],re.M) or not seen or any(int(s['CapEff'],16)!=RAW or int(s['Uid'].split()[1])!=0 for s in seen):
                        raise RuntimeError('Real diagnostic permissions not verified: '+method)
                    results[method]={'passed':True,'effective':[RAW]}
                answer={'profile':'isolated-net-raw-v1','worker_uid':0,'worker_gid':1000,'worker_capabilities':state,'worker_no_new_privileges':no_new_privileges(),'no_new_privileges_source':'prctl','loopback':results}
            elif isinstance(request,dict) and request.get('operation')=='trace':answer=trace(request,client=connection)
            else:raise ValueError('Unknown operation')
            connection.sendall(json.dumps(answer).encode()+b'\n')
        except Exception as error:
            try:connection.sendall(json.dumps({'exit':77,'stdout':'','stderr':'Isolated diagnostic refused: '+type(error).__name__}).encode()+b'\n')
            except OSError:pass
        finally:connection.close();slots.release()
    while True:
        connection,_=server.accept()
        if slots.acquire(blocking=False):threading.Thread(target=handle,args=(connection,),daemon=True).start()
        else:
            connection.sendall(b'{"exit":75,"stdout":"","stderr":"Diagnostic worker busy"}\n');connection.close()

def exchange(request):
    info=Path(SOCKET).lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=0 or info.st_gid!=1000 or stat.S_IMODE(info.st_mode)!=0o660:
        raise RuntimeError('Untrusted diagnostic socket')
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
        connection.settimeout(22);connection.connect(SOCKET)
        _,uid,gid=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if uid!=0 or gid!=1000:raise RuntimeError('Untrusted diagnostic worker')
        connection.sendall(json.dumps(request).encode()+b'\n');raw=b''
        while b'\n' not in raw:
            block=connection.recv(65536)
            if not block or len(raw)+len(block)>131072:raise RuntimeError('Invalid diagnostic response')
            raw+=block
    return json.loads(raw)

def milliseconds(value):
    match=re.fullmatch(r'([0-9])(?:\.([0-9]{1,3}))?',value)
    if not match:raise ValueError('Invalid time')
    return 1000*int(match[1])+int((match[2] or '').ljust(3,'0'))

def parse_request(argv):
    parser=argparse.ArgumentParser(add_help=False,allow_abbrev=False)
    parser.add_argument('-n',action='store_true');parser.add_argument('-q',type=int,default=10);parser.add_argument('-m',type=int,default=20);parser.add_argument('-N',type=int,default=1);parser.add_argument('-t',type=int,default=184)
    methods=parser.add_mutually_exclusive_group(required=True);methods.add_argument('-U',action='store_true');methods.add_argument('-I',action='store_true')
    parser.add_argument('--sport',type=int,default=65001);parser.add_argument('-p',type=int,default=65000);parser.add_argument('-w',default='0.5');parser.add_argument('-z');parser.add_argument('peer');parser.add_argument('packet_bytes',type=int)
    args=parser.parse_args(argv)
    if not args.n or args.N!=1 or args.t!=184 or args.packet_bytes!=100:raise ValueError('Unqualified traceroute options')
    request={'operation':'trace','method':'udp' if args.U else 'icmp','peer':peer(args.peer),'queries':args.q,'hops':args.m,'sport':args.sport}
    if args.z is not None and args.w.endswith(',0,0'):
        request.update(wait_ms=milliseconds(args.w[:-4]),interval_ms=milliseconds(args.z),port=args.p)
    elif args.z is None and args.p==65000 and args.w in ('0.1','0.5','.1','.5'):
        request.update(wait=float(args.w))
    else:raise ValueError('Invalid probe timing')
    return request

def proxy():
    if sys.argv[1:]==['--vp-verify']:
        if os.geteuid()!=1000 or not no_new_privileges():raise RuntimeError('Unprivileged Agent protection missing')
        state=process_state()
        if any(int(state[k],16) for k in ('CapPrm','CapEff','CapBnd')):raise RuntimeError('Agent has unexpected capabilities')
        answer=exchange({'operation':'verify'})
        if answer.get('profile')!='isolated-net-raw-v1':raise RuntimeError('Worker verification failed')
        answer.update({'uid':1000,'agent_no_new_privileges':True,'agent_capabilities':state})
        print(json.dumps(answer));return 0
    answer=exchange(parse_request(sys.argv[1:]))
    if type(answer.get('exit')) is not int or not 0<=answer['exit']<=255 or not isinstance(answer.get('stdout'),str) or not isinstance(answer.get('stderr'),str):raise RuntimeError('Invalid diagnostic result')
    sys.stdout.write(answer['stdout']);sys.stderr.write(answer['stderr']);return answer['exit']

if __name__=='__main__':
    try:
        if sys.argv[1:]==['--serve']:serve()
        else:sys.exit(proxy())
    except Exception as error:
        print('Isolated diagnostic unavailable: '+type(error).__name__,file=sys.stderr);sys.exit(77)
'''

LEGACY_OBSERVER = '#!/usr/bin/env python3\n"""Read-only status adapter for a hash-qualified legacy Agent; SIP engine unchanged."""\nimport hashlib\nimport importlib.util\nimport os\nfrom pathlib import Path\nimport sys\nimport threading\nimport time\n\nsource=Path(sys.argv[1]).resolve()\nallowed=ALLOWED_HASHES\nif hashlib.sha256(source.read_bytes()).hexdigest() not in allowed:\n    raise SystemExit(\'Version historique non qualifiée ; démarrage refusé sans modifier les données.\')\nsys.path.insert(0,str(source.parent))\nspec=importlib.util.spec_from_file_location(\'qualified_legacy_agent\',source)\nmodule=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)\noriginal_registration=module.ProbeAccount.onRegState\n\ndef observed_registration(account,parameter):\n    original_registration(account,parameter)\n    try:account._management_registration_active=bool(account.getInfo().regIsActive) and parameter.code==200\n    except module.pj.Error:account._management_registration_active=False\n\nmodule.ProbeAccount.onRegState=observed_registration\nagent=module.Agent()\n\ndef export():\n    while agent.running:\n        try:\n            status=agent.snapshot()\n            accounts={a.config[\'id\']:a for a in list(agent.accounts.values())}\n            for row in status.get(\'accounts\',[]):\n                row[\'registration_active\']=getattr(accounts.get(row[\'id\']),\'_management_registration_active\',False)\n            status.update({\'pid\':os.getpid(),\'sampled_at\':time.time(),\'prepared_calls\':len(agent.prepared),\'maintenance\':{\'protocol\':0,\'paused\':False,\'nonce\':None}})\n            module.atomic_json(agent.data/\'.management-status.json\',status)\n        except (OSError,ValueError):pass\n        time.sleep(1)\n\nthreading.Thread(target=export,daemon=True).start()\nagent.run()\n'
FREEZE_WATCHDOG = "import os,sys,time,signal\nfrom pathlib import Path\npid,expected,manager,owner_expected=sys.argv[1:]\ndef marker(pid):\n    try:return Path('/proc/'+pid+'/stat').read_text().rsplit(') ',1)[1].split()[19]\n    except (OSError,IndexError):return None\nwhile marker(pid)==expected:\n    if marker(manager)!=owner_expected:\n        try:os.kill(int(pid),signal.SIGCONT)\n        except ProcessLookupError:pass\n        break\n    time.sleep(.2)\n"

class Failure(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Failure(message)


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def atomic(path, value, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        descriptor = os.open(path.parent, os.O_DIRECTORY)
        try: os.fsync(descriptor)
        finally: os.close(descriptor)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


def command(args, *, data=None, timeout=180, message='Commande locale refusée.'):
    try:
        result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise Failure(message) from None
    need(result.returncode == 0, message)
    return result.stdout


def safe_directory(path, create=False):
    path = Path(path)
    need(path.is_absolute() and re.fullmatch(r'/[A-Za-z0-9_./-]+', str(path)) and '..' not in path.parts,
         'Chemin absolu simple requis ; traversée de chemin refusée.')
    for parent in [*reversed(path.parents), path]:
        need(not parent.is_symlink(), 'Chemin symbolique refusé.')
    if create: path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def diagnostic_permissions(path, mode, gid=0, normalize=False, directory=True, parent=False):
    """Only explicit Voice Probe diagnostic paths; never recursive or host ACL tools.

    DSM chmod converts Windows ACL to UNIX permissions. POSIX default ACLs need
    explicit removal as chmod alone leaves inheritance and named ACEs behind.
    Check the result through the open inode, including DSM's non-listed ACL EA.
    """
    safe_directory(path)
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    if directory:flags|=os.O_DIRECTORY
    try:
        fd=os.open(path,flags)
        try:
            info=os.fstat(fd)
            need(info.st_uid==0 and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink==1),
                 'Diagnostic : propriétaire root et objet dédié non symbolique requis : '+str(path))
            if normalize:
                os.fchown(fd,0,gid)
                os.fchmod(fd,mode)
                for name in ('system.posix_acl_access','system.posix_acl_default'):
                    try:os.removexattr(fd,name)
                    except OSError as exc:
                        if exc.errno not in (errno.ENODATA,errno.ENOTSUP):raise
                os.fchmod(fd,mode)
            info=os.fstat(fd)
            need(info.st_uid==0 and info.st_gid==gid and stat.S_IMODE(info.st_mode)==mode,
                 'Diagnostic : droits POSIX non conformes après contrôle : '+str(path))
            names=set(os.listxattr(fd))
            # Synology's virtual system.syno_acl_self may not appear in listxattr.
            # No permission/inheritance parser is trusted: only absent/empty ACLs.
            for name in names|{'system.posix_acl_access','system.posix_acl_default','system.syno_acl_self','system.syno_acl_noperm_self'}:
                if 'acl' not in name.lower():continue
                if parent and name=='system.posix_acl_default':continue
                try:value=os.getxattr(fd,name)
                except OSError as exc:
                    if exc.errno in (errno.ENODATA,errno.ENOTSUP):continue
                    raise
                # DSM GPL xattr ABI: native header is 4 bytes (u16 version,
                # alignment padding), not the packed 2-byte version field.
                empty_syno=not value or len(value)==4 and value[:2]==b'\x01\x00'
                need(name in ('system.syno_acl_self','system.syno_acl_noperm_self') and empty_syno,
                     'Diagnostic : ACL résiduelle ou inconnue ; sécurité non garantie : '+str(path))
            current=os.stat(path,follow_symlinks=False)
            need((current.st_dev,current.st_ino)==(info.st_dev,info.st_ino),'Diagnostic : objet remplacé pendant le contrôle.')
            return {'uid':info.st_uid,'gid':info.st_gid,'mode':oct(stat.S_IMODE(info.st_mode)),'acl':'absent_or_empty_verified'}
        finally:os.close(fd)
    except OSError as exc:
        raise Failure('Diagnostic : normalisation ou contrôle des permissions/ACL impossible : '+str(path)+' (errno '+str(exc.errno)+').') from None


def private_json(path):
    path = Path(path)
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077 and info.st_size < 4 * 1024 * 1024,
         'Fichier privé absent, trop volumineux ou permissions non sûres.')
    return json.loads(path.read_text())


def https_url(value):
    parsed = urllib.parse.urlsplit(value)
    need(parsed.scheme == 'https' and parsed.hostname and not parsed.username and not parsed.password
         and not parsed.query and not parsed.fragment and not any(c.isspace() for c in value),
         'URL HTTPS sans identifiants, paramètres ni fragment requise.')
    return value.rstrip('/')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise Failure('Redirection de distribution refusée ; utiliser son adresse HTTPS canonique.')


GITHUB_AGENT = 'reptechwifx/wifx-voiceprobe-agent'


def github_channel(value):
    return value in ('https://raw.githubusercontent.com/'+GITHUB_AGENT+'/main/channel/beta',
                     'https://raw.githubusercontent.com/'+GITHUB_AGENT+'/main/channel/stable')


def github_release(value):
    return bool(re.fullmatch(r'https://github\.com/'+GITHUB_AGENT+r'/releases/download/agent-[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', value))


class GithubAssetRedirect(urllib.request.HTTPRedirectHandler):
    """No auth headers; only the official repository's asset CDN redirects."""
    max_redirections = 3
    max_repeats = 2

    def __init__(self, release_base):
        need(github_release(release_base), 'Source GitHub Release non autorisée.')
        self.release_base = release_base

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        target = urllib.parse.urlsplit(newurl)
        origins = ('release-assets.githubusercontent.com', 'objects.githubusercontent.com')
        allowed_start = (req.full_url.startswith(self.release_base+'/') and old.hostname == 'github.com'
                         and not old.query)
        allowed_cdn = old.hostname in origins and old.path.startswith('/github-production-release-asset')
        need((allowed_start or allowed_cdn) and code in (301,302,303,307,308)
             and target.scheme == 'https' and target.hostname in origins and target.port in (None,443)
             and not target.username and not target.password and not target.fragment
             and target.path.startswith('/github-production-release-asset')
             and not any(c.isspace() or c == '\\' for c in newurl),
             'Redirection GitHub hors périmètre refusée ; aucun artefact exécuté.')
        need(not any(k.lower() in ('authorization','cookie','proxy-authorization') for k,v in req.header_items()),
             'Authentification interdite pour les téléchargements publics.')
        return urllib.request.Request(newurl, headers={'Accept':'application/octet-stream'})


def signature_bytes(public_key):
    """The RSA signature wire length is fixed by our provisioned public key."""
    info = command(['openssl', 'rsa', '-pubin', '-in', str(public_key), '-text', '-noout'],
                   message='Clé de signature RSA non reconnue.')
    bits = re.match(rb'^(?:RSA )?Public-Key: \(([0-9]{4,5}) bit\)\r?\n', info)
    need(bits and 2048 <= int(bits[1]) <= 16384, 'Taille de clé de signature RSA non reconnue.')
    return (int(bits[1])+7)//8


class Source:
    def __init__(self, base, public_key, ca=None):
        self.base = https_url(base)
        self.artifact_base = None
        self.artifact_opener = None
        self.key = Path(public_key)
        need(self.key.is_file() and not self.key.is_symlink(), 'Clé publique de distribution absente.')
        context = ssl.create_default_context()
        if ca: context.load_verify_locations(cafile=ca)
        self.context = context
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))

    def download(self, name, destination, *, expected=None, size=None, maximum=MAX_ARTIFACT):
        need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,159}', name), 'Nom d’artefact de distribution invalide.')
        if size is not None: need(type(size) is int and 0 < size <= maximum, 'Taille d’artefact non autorisée.')
        if expected is not None: need(re.fullmatch('[a-f0-9]{64}', expected), 'Empreinte d’artefact invalide.')
        destination = Path(destination)
        if expected and destination.is_file() and not destination.is_symlink() and digest(destination) == expected:
            return destination
        temporary = destination.with_name(destination.name + '.part-' + secrets.token_hex(6))
        try:
            h = hashlib.sha256(); total = 0
            catalog = name in ('release.json','release.sig','manager.manifest','manager.sig')
            base = self.base if catalog or self.artifact_base is None else self.artifact_base
            opener = self.opener if catalog or self.artifact_opener is None else self.artifact_opener
            with opener.open(base + '/' + name, timeout=30) as response, temporary.open('xb') as stream:
                need(response.status == 200, 'Téléchargement HTTPS refusé.')
                while data := response.read(1024 * 1024):
                    total += len(data)
                    need(total <= (size if size is not None else maximum), 'Téléchargement trop volumineux.')
                    stream.write(data); h.update(data)
                stream.flush(); os.fsync(stream.fileno())
            need(size is None or total == size, 'Téléchargement incomplet ; aucune bascule effectuée.')
            need(expected is None or h.hexdigest() == expected, 'SHA-256 incorrect ; aucune bascule effectuée.')
            os.chmod(temporary, 0o600); os.replace(temporary, destination)
            return destination
        except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError, http.client.IncompleteRead):
            raise Failure('Distribution inaccessible, certificat TLS refusé ou téléchargement interrompu.') from None
        finally:
            temporary.unlink(missing_ok=True)

    def verified_manifest(self, directory, name, signature, limit, error):
        path = self.download(name, Path(directory)/name, maximum=limit)
        signed = self.download(signature, Path(directory)/signature, maximum=4096)
        # Some OpenSSL CLIs consume only the expected prefix of the file.
        need(signed.stat().st_size == signature_bytes(self.key), error)
        command(['openssl','dgst','-sha256','-verify',str(self.key),'-signature',str(signed),str(path)],
                message=error)
        return path

    def manager_manifest(self, directory, minimum=0):
        path = self.verified_manifest(directory, 'manager.manifest', 'manager.sig', 16384,
                                      'Signature du gestionnaire invalide ; aucun code exécuté.')
        value={}
        for line in path.read_text().splitlines():
            key,separator,item=line.partition('=')
            need(separator and key not in value,'Manifeste du gestionnaire mal formé ou dupliqué.')
            value[key]=item
        need(set(value)=={'schema','sequence','expires','manager','manager_sha256','manager_bytes','source_revision','artifact_source'}
             and value['schema']=='1','Contrat du gestionnaire incompatible.')
        for key in ('sequence','expires','manager_bytes'):
            need(re.fullmatch('[0-9]{1,12}',value[key]),'Valeur du manifeste du gestionnaire invalide.')
            value[key]=int(value[key])
        need(value['sequence']>=minimum,'Gestionnaire plus ancien que celui déjà accepté ; replay refusé.')
        need(time.time()<value['expires']<=time.time()+370*86400,'Manifeste du gestionnaire expiré.')
        need(re.fullmatch(r'agent-manager-[a-f0-9]{12}\.py',value['manager']) and
             re.fullmatch('[a-f0-9]{64}',value['manager_sha256']) and
             re.fullmatch('[a-f0-9]{40}',value['source_revision']) and 0<value['manager_bytes']<=1024*1024,
             'Identité ou taille du gestionnaire invalide.')
        if value['artifact_source']:
            need(github_channel(self.base) and github_release(value['artifact_source']),
                 'Source du gestionnaire hors périmètre ; aucun code exécuté.')
            self.artifact_base=value['artifact_source']
            self.artifact_opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),GithubAssetRedirect(self.artifact_base),urllib.request.HTTPSHandler(context=self.context))
        return value

    def manifest(self, directory, minimum=0):
        path = self.verified_manifest(directory, 'release.json', 'release.sig', 256*1024,
                                      'Signature de manifeste invalide ; aucun artefact exécuté.')
        value = json.loads(path.read_text())
        need(isinstance(value, dict) and type(value.get('schema')) is int and value['schema'] == 1 and type(value.get('installer_protocol')) is int and value['installer_protocol'] == 1, 'Contrat de distribution incompatible.')
        need(type(value.get('sequence')) is int and value['sequence'] >= max(1, minimum), 'Manifeste plus ancien que celui déjà accepté ; replay refusé.')
        need(type(value.get('expires')) is int and time.time() < value['expires'] <= time.time()+370*86400,
             'Manifeste expiré ou horloge système incorrecte.')
        need(isinstance(value.get('version'),str) and isinstance(value.get('source_revision'),str) and
             re.fullmatch(r'\d+\.\d+-\d{3}', value['version']) and
             value.get('release_id') == value.get('version','')+'-'+value.get('source_revision','')[:12] and
             re.fullmatch('[a-f0-9]{40}',value.get('source_revision','')), 'Version/révision de distribution invalide.')
        need(type(value.get('data_schema')) is int and value['data_schema'] == 1 and value.get('rollback_compatible') is True,
             'Migration locale non qualifiée ou rollback incompatible ; mise à jour refusée.')
        need(isinstance(value.get('compatible_from'),list) and all(isinstance(v,str) and re.fullmatch(r'\d+\.\d+-\d{3}',v) for v in value['compatible_from']), 'Transitions de version non qualifiées.')
        if value.get('artifact_source') is not None:
            need(github_channel(self.base) and github_release(value['artifact_source']), 'Canal ou artefacts GitHub hors périmètre ; distribution refusée.')
            self.artifact_base = value['artifact_source']
            self.artifact_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), GithubAssetRedirect(self.artifact_base), urllib.request.HTTPSHandler(context=self.context))
        return value


def catalog_fingerprint(manifest):
    return hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def check_catalog_sequence(settings, manifest):
    # A successful rollback switches the installed release, never the accepted
    # sequence. Reapplying the same signed catalog must remain possible.
    sequence = settings.get('sequence', 0)
    need(manifest['sequence'] >= sequence, 'Séquence de distribution antérieure refusée.')
    if sequence != manifest['sequence']:
        return
    accepted = settings.get('accepted_catalog_sha256')
    previous = settings.get('release', {})
    if not accepted and previous.get('sequence') == sequence:
        accepted = catalog_fingerprint(previous)
    need(accepted == catalog_fingerprint(manifest),
         'Manifeste différent pour une séquence déjà acceptée. Une nouvelle séquence signée est nécessaire.')


def same_release(left,right):
    # Catalog renewal may extend validity/increase sequence; artifacts stay immutable.
    return {k:v for k,v in left.items() if k not in ('expires','sequence')} == {k:v for k,v in right.items() if k not in ('expires','sequence')}


def extract(archive, directory, maximum):
    directory = Path(directory)
    with tarfile.open(archive, 'r:gz') as source:
        members = source.getmembers()
        need(len(members) < 4096 and sum(m.size for m in members) <= maximum, 'Archive trop volumineuse.')
        names = set()
        for member in members:
            path = Path(member.name)
            need(member.name not in names and not path.is_absolute() and '..' not in path.parts
                 and (member.isfile() or member.isdir()), 'Archive contenant lien, chemin interdit ou doublon.')
            names.add(member.name)
        source.extractall(directory, **({'filter':'data'} if hasattr(tarfile,'data_filter') else {}))


def lan_address():
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as route:
            route.connect(('192.0.2.1',9)); address = route.getsockname()[0]
        ip = ipaddress.ip_address(address)
        if any(ip in ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
            return address
    except OSError: pass
    return '127.0.0.1'


class UnixHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/var/run/docker.sock')


class Engine:
    def call(self, method, path, value=None, file=None, raw=False):
        connection = UnixHTTP('localhost', timeout=600)
        headers = {}
        data = None
        if value is not None: data=json.dumps(value).encode();headers['Content-Type']='application/json'
        if file:
            headers.update({'Content-Type':'application/x-tar','Content-Length':str(Path(file).stat().st_size)})
            data = Path(file).open('rb')
        try:
            connection.request(method, '/v1.41'+path, body=data, headers=headers)
            response = connection.getresponse(); body=response.read(8*1024*1024+1)
            need(len(body)<=8*1024*1024, 'Réponse Docker trop volumineuse.')
            if response.status==404: return None
            need(200<=response.status<300, 'API Docker refusée (HTTP '+str(response.status)+') ; vérifier droits/capacités locales.')
            if not body: return {}
            if path.startswith('/images/load'):
                for line in body.splitlines():
                    event=json.loads(line);need(not event.get('error') and not event.get('errorDetail'),'Chargement de l’image Docker refusé.')
                return {}
            return body if raw else json.loads(body)
        except (OSError,http.client.HTTPException):
            raise Failure('Docker local indisponible ou opération interrompue.') from None
        finally:
            if file and data: data.close()
            connection.close()


def expected_pjsip(manifest):
    # Previous signed catalogs predate the explicit PJSIP field.
    expected='2.18' if manifest.get('version')=='0.9-030' else '2.16'
    need(manifest.get('pjsip_version',expected)==expected,
         'Version PJSIP non qualifiée pour cette distribution.')
    return expected


def network_diagnostics(version):
    return version in ('0.9-024','0.9-025','0.9-026','0.9-027','0.9-028','0.9-029','0.9-030')


def docker_network_diagnostics(version):
    return bool(re.fullmatch(r'0\.9-\d{3}',version or '') and int(version[4:])>=24)


class Native:
    def __init__(self, manager):
        self.m=manager;self.unit='voiceprobe-agent'+('' if manager.args.instance=='default' else '-'+manager.args.instance)+'.service'
        self.unit_path=Path('/etc/systemd/system')/self.unit

    def status(self):
        # is-active returns a nonzero exit code for transitional states and
        # for bus failures as well as for genuinely inactive units.
        info=command(['systemctl','show','--property=LoadState,ActiveState,MainPID',self.unit],
                     timeout=10,message='État systemd indisponible, aucune bascule.')
        fields=dict(row.split('=',1) for row in info.decode().splitlines() if '=' in row)
        if fields.get('LoadState')=='loaded' and fields.get('ActiveState')=='active':
            need(fields.get('MainPID','').isdigit() and int(fields['MainPID'])>1,
                 'PID du service actif inconnu, bascule reportée.')
            return True
        need(fields.get('LoadState') in ('loaded','not-found') and
             fields.get('ActiveState') in ('inactive','failed') and fields.get('MainPID')=='0',
             'État systemd transitoire ou indéterminé, bascule reportée.')
        return False

    def running_instance(self):
        if not self.status():return None
        pid=self.pid()
        need(pid>1,'Processus Agent non confirmé.')
        return pid,Path('/proc/'+str(pid)+'/stat').read_text().rsplit(') ',1)[1].split()[19]

    def pid(self):
        return int(command(['systemctl','show','--property=MainPID','--value',self.unit]).strip() or 0)

    def legacy_process(self,hashes,adapter_required,root):
        # A rollback stores the adapter directly in the installed unit. A fresh
        # capture has no unit_original, so prove the actual service and command.
        current=self.m.code/'current'
        main=current/'agent/src/main.py'
        observer=self.m.code/'admin/legacy-run.py'
        need(current.is_symlink() and current.resolve()==root
             and not main.is_symlink() and main.is_file() and digest(main) in hashes,
             'Source historique en cours non identifiée, arrêt refusé.')
        need(self.unit_path.is_file() and not self.unit_path.is_symlink(),
             'Unité historique absente ou symbolique, arrêt refusé.')
        lines=[s.strip() for s in self.unit_path.read_text().splitlines() if s.strip().startswith('ExecStart=')]
        python=str(self.m.code/'venv/bin/python')
        direct=[python,str(main)]
        adapted=[python,str(observer),str(main)]
        if lines==['ExecStart='+' '.join(adapted)]:
            need(adapter_required and observer.is_file() and not observer.is_symlink()
                 and observer.read_bytes()==LEGACY_OBSERVER.replace('ALLOWED_HASHES',repr(hashes)).encode(),
                 'Adaptateur historique non vérifié, arrêt refusé.')
            argv=adapted
        else:
            need(not adapter_required and lines==['ExecStart='+' '.join(direct)],
                 'Unité historique différente du processus attendu, arrêt refusé.')
            argv=direct
        instance=self.running_instance()
        need(instance and Path('/proc/'+str(instance[0])+'/cmdline').read_bytes().split(b'\0')==
             [os.fsencode(arg) for arg in argv]+[b''] and self.running_instance()==instance,
             'Commande historique en cours non confirmée, arrêt refusé.')
        return instance

    def freeze(self,instance):
        pid=self.pid()
        need(pid>1 and instance and pid==instance[0],'PID Agent invalide.')
        marker=lambda p:Path('/proc/'+str(p)+'/stat').read_text().rsplit(') ',1)[1].split()[19]
        subprocess.Popen([sys.executable,'-c',FREEZE_WATCHDOG,str(pid),marker(pid),str(os.getpid()),marker(os.getpid())],
                         stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,close_fds=True)
        need((pid,marker(pid))==instance and self.pid()==pid,'Processus historique remplacé avant suspension.')
        self.frozen_marker=instance
        os.kill(pid,signal.SIGSTOP)
        try:
            # SIGSTOP is asynchronous. Do not count SQLite rows until the task is stopped.
            deadline=time.monotonic()+2
            while time.monotonic()<deadline:
                fields=Path('/proc/'+str(pid)+'/stat').read_text().rsplit(') ',1)[1].split()
                need((pid,fields[19])==self.frozen_marker,'Processus historique remplacé, arrêt refusé.')
                if fields[0]=='T':return pid
                time.sleep(.02)
            raise Failure('Suspension historique non confirmée, arrêt refusé.')
        except BaseException:
            self.thaw(pid)
            raise

    def thaw(self, pid):
        try: actual=Path('/proc/'+str(pid)+'/stat').read_text().rsplit(') ',1)[1].split()[19]
        except (OSError,IndexError):return
        expected=getattr(self,'frozen_marker',None)
        need(expected==(pid,actual),'PID historique différent ; reprise automatique refusée.')
        os.kill(pid,signal.SIGCONT)

    def stop(self):
        command(['systemctl','stop',self.unit],timeout=60,message='Arrêt contrôlé du seul Agent refusé.')

    def start(self, release):
        need(not self.status(),'Service redevenu actif, bascule refusée.')
        # capture() serializes the native path for the recovery journal. Read
        # the qualified release before replacing even an existing current link.
        release=Path(release)
        network_capability=network_diagnostics(private_json(release/'qualified-release.json').get('version'))
        current=self.m.code/'current'; temporary=self.m.code/'current.new';temporary.unlink(missing_ok=True)
        temporary.symlink_to(release);os.replace(temporary,current)
        security='NoNewPrivileges=false\nCapabilityBoundingSet=CAP_NET_RAW' if network_capability else 'NoNewPrivileges=true'
        text='''[Unit]\nDescription=WIFX Voice Probe Agent\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=simple\nUser=voiceprobe\nGroup=voiceprobe\nWorkingDirectory=CODE/current\nEnvironment=PYTHONUNBUFFERED=1\nEnvironment=CONFIG_FILE=DATA/config.json\nExecStart=CODE/current/venv/bin/python CODE/current/agent/src/main.py\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=20\nSECURITY\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths=DATA\nUMask=0077\n[Install]\nWantedBy=multi-user.target\n'''.replace('CODE',str(self.m.code)).replace('DATA',str(self.m.data)).replace('SECURITY',security)
        self.unit_path.write_text(text);self.unit_path.chmod(0o644)
        command(['systemctl','daemon-reload']);command(['systemctl','enable',self.unit]);command(['systemctl','start',self.unit])

    def restore(self, previous):
        need(not self.status(),'Service redevenu actif, restauration refusée.')
        target=self.m.code/'current.new';target.unlink(missing_ok=True);target.symlink_to(previous['release']);os.replace(target,self.m.code/'current')
        self.unit_path.write_text(previous['unit']);self.unit_path.chmod(0o644)
        command(['systemctl','daemon-reload'])
        if previous.get('was_running',True):command(['systemctl','start',self.unit])

    def capture(self):
        if not (self.m.code/'current').exists() and not self.unit_path.exists():return None
        need((self.m.code/'current').is_symlink() and self.unit_path.is_file(), 'Installation native existante non reconnue ; aucune réécriture du service.')
        need((self.m.code/'current').resolve().is_relative_to((self.m.code/'releases').resolve()),'Release native hors du répertoire Agent ; aucune modification.')
        return {'release':str((self.m.code/'current').resolve()),'unit':self.unit_path.read_text(),'was_running':self.status()}


class Container:
    def __init__(self, manager):
        self.m=manager;self.engine=Engine();self.name='voiceprobe-agent-'+manager.args.instance

    def inspect(self):
        item=self.engine.call('GET','/containers/'+self.name+'/json')
        if item:
            labels=item['Config'].get('Labels') or {}
            need(labels.get('net.wifx.project')=='voiceprobe-agent' and labels.get('net.wifx.instance')==self.m.args.instance,
                 'Conteneur homonyme appartenant à une installation inconnue ; aucune modification.')
            caps=[value.removeprefix('CAP_') for value in item['HostConfig'].get('CapAdd') or []]
            need(item['HostConfig'].get('NetworkMode')=='host' and not item['HostConfig'].get('Privileged')
                 and caps in ([],['NET_RAW']) and not item['HostConfig'].get('PortBindings'),
                 'Mode réseau/privilèges Docker modifiés hors contrat ; aucune substitution.')
            owned_mounts={str(self.m.code/'network-code'):'/opt/voiceprobe-network',str(self.m.code/'network-socket'):'/run/voiceprobe-network'}
            need(all(v['Type']=='bind' and v['Destination']=='/var/lib/voiceprobe'
                     or v['Type']=='tmpfs' and v['Destination']=='/tmp'
                     or v['Type']=='bind' and owned_mounts.get(v.get('Source'))==v['Destination'] and v.get('RW') is False for v in item['Mounts']),
                 'Montage Docker supplémentaire non qualifié ; aucune ressource étrangère modifiée.')
            need(any(v['Type']=='bind' and v['Source']==str(self.m.data) and v['Destination']=='/var/lib/voiceprobe' for v in item['Mounts']),
                 'Persistance Docker différente de l’instance ; aucune modification.')
        return item

    def status(self):
        item=self.inspect();return bool(item and item['State']['Running'])

    def running_instance(self):
        item=self.inspect()
        if not item:return None
        state=item['State']
        need(not any(state.get(k) for k in ('Paused','Restarting','Dead','RemovalInProgress')),
             'État Docker transitoire ou suspendu, bascule reportée.')
        if not state['Running']:return None
        need(state.get('StartedAt') and state.get('Pid',0)>1,'Démarrage Docker non confirmé.')
        return item['Id'],state['StartedAt'],state['Pid']

    def freeze(self):
        item=self.inspect();need(item and item['State']['Running'],'Agent Docker inactif.')
        self.engine.call('POST','/containers/'+item['Id']+'/pause');return item['Id']

    def thaw(self, identifier):
        item=self.inspect()
        if item and item['Id']==identifier and item['State'].get('Paused'):
            self.engine.call('POST','/containers/'+identifier+'/unpause')

    def stop(self):
        item=self.inspect()
        if not item or not item['State']['Running']:return
        if item['State'].get('Paused'):
            # Kill a proven idle legacy process while frozen; prevent restart races.
            self.engine.call('POST','/containers/'+item['Id']+'/update',{'RestartPolicy':{'Name':'no'}})
            self.engine.call('POST','/containers/'+item['Id']+'/kill?signal=KILL')
        else:self.engine.call('POST','/containers/'+item['Id']+'/stop?t=20')
        for _ in range(30):
            if not self.status():return
            time.sleep(.2)
        raise Failure('Arrêt du conteneur Agent non confirmé.')

    def start(self, declaration, start=True):
        item=self.inspect()
        prior=declaration if declaration.get('config') else self.capture()
        if item:
            need(not item['State']['Running'],'Conteneur Agent encore actif ; remplacement refusé.')
            self.engine.call('DELETE','/containers/'+item['Id']+'?v=false&force=false')
        config={'Image':declaration['local_image_id'],'User':'1000:1000','Env':['CONFIG_FILE=/var/lib/voiceprobe/config.json'],
                'Labels':{'net.wifx.project':'voiceprobe-agent','net.wifx.instance':self.m.args.instance},
                'HostConfig':{'NetworkMode':'host','RestartPolicy':{'Name':'unless-stopped'},'Init':True,
                  'Binds':[str(self.m.data)+':/var/lib/voiceprobe:rw'],'SecurityOpt':['no-new-privileges:true'],'CapDrop':['ALL'],'ReadonlyRootfs':True,'Tmpfs':{'/tmp':'rw,noexec,nosuid,nodev,size=16777216'},
                  'LogConfig':{'Type':'json-file','Config':{'max-size':'10m','max-file':'3'}}}}
        if prior:
            config.update(prior.get('config',{}))
            config['Image']=declaration['local_image_id']
            config['Labels']={k:v for k,v in config['Labels'].items() if k not in ('org.opencontainers.image.version','org.opencontainers.image.revision')}
            config['HostConfig'].update(prior.get('host',{}))
        else:
            hostname=self.engine.call('GET','/info').get('Name','voiceprobe')
            config['Hostname']=(re.sub('[^A-Za-z0-9-]','-',hostname)+'-'+self.m.args.instance)[:63]
        if declaration.get('network_diagnostics'):
            self.start_network(declaration['local_image_id'])
            host=config['HostConfig']
            host['CapDrop']=['ALL']
            host['CapAdd']=[]
            host['SecurityOpt']=[option for option in (host.get('SecurityOpt') or [])
                                 if option.split('=',1)[0].split(':',1)[0]!='no-new-privileges']+['no-new-privileges:true']
            host['ReadonlyRootfs']=True
            config['User']='1000:1000'
            config['Labels']['net.wifx.network-profile']=DOCKER_NETWORK_PROFILE
            host['Binds'] += [str(self.m.code/'network-code')+':/opt/voiceprobe-network:ro',str(self.m.code/'network-socket')+':/run/voiceprobe-network:ro']
            environment=config.get('Env') or []
            image=self.engine.call('GET','/images/'+declaration['local_image_id']+'/json')
            defaults=image.get('Config',{}).get('Env') or []
            path=next((v[5:] for v in environment if v.startswith('PATH=')),next((v[5:] for v in defaults if v.startswith('PATH=')),'/usr/bin:/bin'))
            path=':'.join(p for p in path.split(':') if p!='/opt/voiceprobe-network/bin')
            config['Env']=[v for v in environment if not v.startswith('PATH=')]+['PATH=/opt/voiceprobe-network/bin:'+path]
        elif (prior or {}).get('config',{}).get('Labels',{}).get('net.wifx.network-profile')!=DOCKER_NETWORK_PROFILE:
            self.remove_network()
        if 'Healthcheck' not in config:
            check="""import json,os,time,urllib.request,ssl,sys
try:
 p='/var/lib/voiceprobe/';c=json.load(open(p+'config.json'));s=json.load(open(p+'.management-status.json'))
 assert 0<=time.time()-s['sampled_at']<15 and s['pjsip_version'] in ('2.16','2.18')
 h=c.get('bind','127.0.0.1');h='127.0.0.1' if h in ('0.0.0.0','auto','::') else h
 u=('https' if c.get('tls_cert') else 'http')+'://'+h+':'+str(c.get('port',18441))+'/login'
 context=ssl.create_default_context(cafile=c['tls_cert']) if c.get('tls_cert') else None
 r=urllib.request.urlopen(u,context=context,timeout=3);assert r.status==200
except Exception:
 print('Agent local/SIP non prêt ; consulter voiceprobe-agent diagnose sans secrets.');sys.exit(1)
"""
            config['Healthcheck']={'Test':['CMD','python3','-c',check],'Interval':15000000000,'Timeout':5000000000,'Retries':4,'StartPeriod':60000000000}
        result=self.engine.call('POST','/containers/create?name='+self.name,config)
        need(result and result.get('Id'),'Création du conteneur Agent refusée.')
        if start:self.engine.call('POST','/containers/'+result['Id']+'/start')

    def capture(self):
        item=self.inspect()
        if not item:return None
        keys=['Env','Cmd','Entrypoint','WorkingDir','User','Labels','Hostname','Healthcheck']
        host_keys=['Memory','MemorySwap','MemoryReservation','NanoCpus','CpuShares','CpuPeriod','CpuQuota','CpusetCpus','PidsLimit','RestartPolicy','LogConfig','ReadonlyRootfs','Init','SecurityOpt','CapDrop','CapAdd','Tmpfs']
        original_image=self.engine.call('GET','/images/'+item['Image']+'/json')
        need(original_image,'Image actuelle absente ; capture de configuration refusée.')
        defaults=set(original_image.get('Config',{}).get('Env') or [])
        item['Config']['Env']=[value for value in item['Config'].get('Env',[]) if value not in defaults]
        labels=original_image.get('Config',{}).get('Labels') or {}
        return {'local_image_id':item['Image'],'was_running':item['State']['Running'],
                'network_diagnostics':item['Config'].get('Labels',{}).get('net.wifx.network-profile')==DOCKER_NETWORK_PROFILE,
                'config':{k:item['Config'][k] for k in keys if k in item['Config']},
                'host':{k:item['HostConfig'][k] for k in host_keys if k in item['HostConfig']}}

    def network_container(self):
        item=self.engine.call('GET','/containers/voiceprobe-agent-network-'+self.m.args.instance+'/json')
        if item:
            labels=item['Config'].get('Labels') or {}
            need(labels.get('net.wifx.project')=='voiceprobe-agent-network' and labels.get('net.wifx.instance')==self.m.args.instance,
                 'Auxiliaire de diagnostic homonyme étranger ; aucune modification.')
            need(all(v.get('Destination')=='/var/lib/voiceprobe' and v.get('RW') is False for v in item.get('Mounts',[]) if v.get('Type')=='tmpfs'),
                 'Montage temporaire de l’auxiliaire inconnu ; aucune modification.')
            mounts={(v.get('Source'),v.get('Destination'),v.get('RW')) for v in item.get('Mounts',[]) if v.get('Type')!='tmpfs'}
            need(mounts=={(str(self.m.code/'network-code'),'/opt/voiceprobe-network',False),(str(self.m.code/'network-socket'),'/run/voiceprobe-network',True)},
                 'Montages de l’auxiliaire inconnus ; aucune modification.')
        return item

    def remove_network(self):
        item=self.network_container()
        if item:
            if item['State']['Running']:self.engine.call('POST','/containers/'+item['Id']+'/stop?t=2')
            self.engine.call('DELETE','/containers/'+item['Id']+'?v=false&force=false')

    def start_network(self,image_id):
        need(self.m.code.stat().st_uid==0 and not self.m.code.stat().st_mode&0o022,'Code du diagnostic root non modifiable par l’Agent requis.')
        # Parent is audited, never normalized. Only these dedicated diagnostic
        # paths may be changed, one inode at a time, parents before children.
        diagnostic_permissions(self.m.code,stat.S_IMODE(self.m.code.stat().st_mode),parent=True)
        code=safe_directory(self.m.code/'network-code',create=True)
        diagnostic_permissions(code,0o755,normalize=True)
        directory=safe_directory(code/'bin',create=True)
        diagnostic_permissions(directory,0o755,normalize=True)
        program=directory/'traceroute';expected=hashlib.sha256(DOCKER_NETWORK_PROGRAM.encode()).hexdigest()
        need(not program.is_symlink() and (not program.exists() or program.is_file() and program.stat().st_uid==0 and program.stat().st_nlink==1),'Programme diagnostic non sûr.')
        if not program.exists() or digest(program)!=expected:
            with tempfile.NamedTemporaryFile(dir=directory,prefix='.traceroute-',delete=False) as output:
                temporary=Path(output.name);output.write(DOCKER_NETWORK_PROGRAM.encode())
            try:
                diagnostic_permissions(temporary,0o755,normalize=True,directory=False)
                os.replace(temporary,program)
            finally:temporary.unlink(missing_ok=True)
        diagnostic_permissions(program,0o755,normalize=True,directory=False)
        sockets=safe_directory(self.m.code/'network-socket',create=True)
        diagnostic_permissions(sockets,0o750,gid=1000,normalize=True)
        self.m.settings['network_filesystem_verified']=self.verify_network_filesystem()
        item=self.network_container()
        if item and not self.network_worker_matches(item,image_id,expected):
            self.remove_network();item=None
        if not item:
            name='voiceprobe-agent-network-'+self.m.args.instance
            config={'Image':image_id,'User':'0:1000','Entrypoint':['/usr/bin/python3'],'Cmd':['/opt/voiceprobe-network/bin/traceroute','--serve'],
                    'Env':['PATH=/usr/bin:/bin','PYTHONPATH=','PYTHONDONTWRITEBYTECODE=1','PYTHONUNBUFFERED=1'],'Healthcheck':{'Test':['NONE']},
                    'Labels':{'net.wifx.project':'voiceprobe-agent-network','net.wifx.instance':self.m.args.instance,'net.wifx.network-code':expected},
                    'HostConfig':{'NetworkMode':'host','RestartPolicy':{'Name':'unless-stopped'},'ReadonlyRootfs':True,'Init':True,
                                  'CapDrop':['ALL'],'CapAdd':['NET_RAW'],'SecurityOpt':['no-new-privileges:true'],
                                  'Tmpfs':{'/var/lib/voiceprobe':'ro,nosuid,nodev,noexec,size=4096'},
                                  'Binds':[str(directory.parent)+':/opt/voiceprobe-network:ro',str(sockets)+':/run/voiceprobe-network:rw'],
                                  'LogConfig':{'Type':'json-file','Config':{'max-size':'1m','max-file':'2'}}}}
            result=self.engine.call('POST','/containers/create?name='+name,config)
            need(result and result.get('Id'),'Création de l’auxiliaire diagnostic refusée.')
            self.engine.call('POST','/containers/'+result['Id']+'/start')
        elif not item['State']['Running']:self.engine.call('POST','/containers/'+item['Id']+'/start')
        for _ in range(30):
            if (sockets/'diagnostics.sock').is_socket():return
            time.sleep(.1)
        raise Failure('Auxiliaire diagnostic non prêt ; aucune mise à jour vérifiée.')

    def network_worker_matches(self,worker,image_id,expected):
        host=worker['HostConfig'];security=[v.replace('=',':') for v in host.get('SecurityOpt') or []]
        return (worker['Image']==image_id and worker['Config'].get('User')=='0:1000'
                and worker['Config'].get('Entrypoint')==['/usr/bin/python3']
                and worker['Config'].get('Cmd')==['/opt/voiceprobe-network/bin/traceroute','--serve']
                and host.get('ReadonlyRootfs') and not host.get('Privileged') and host.get('NetworkMode')=='host'
                and host.get('CapDrop')==['ALL'] and [v.removeprefix('CAP_') for v in host.get('CapAdd') or []]==['NET_RAW']
                and bool({'no-new-privileges','no-new-privileges:true'}.intersection(security)) and 'no-new-privileges:false' not in security
                and host.get('Tmpfs',{}).get('/var/lib/voiceprobe')=='ro,nosuid,nodev,noexec,size=4096'
                and worker['Config'].get('Labels',{}).get('net.wifx.network-code')==expected)

    def network_profile_matches(self):
        try:self.verify_network_filesystem()
        except (Failure,OSError):return False
        item=self.inspect()
        if not item:return False
        host=item['HostConfig'];security=[v.replace('=',':') for v in host.get('SecurityOpt') or []]
        worker=self.network_container()
        if not worker:return False
        expected=hashlib.sha256(DOCKER_NETWORK_PROGRAM.encode()).hexdigest()
        mounts={(v.get('Source'),v.get('Destination'),v.get('RW')) for v in item.get('Mounts',[])}
        return (item['Config'].get('User')=='1000:1000' and host.get('ReadonlyRootfs') and host.get('CapDrop')==['ALL'] and not host.get('CapAdd')
                and bool({'no-new-privileges','no-new-privileges:true'}.intersection(security)) and 'no-new-privileges:false' not in security
                and item['Config'].get('Labels',{}).get('net.wifx.network-profile')==DOCKER_NETWORK_PROFILE
                and any(v.startswith('PATH=/opt/voiceprobe-network/bin:') for v in item['Config'].get('Env',[]))
                and {(str(self.m.code/'network-code'),'/opt/voiceprobe-network',False),(str(self.m.code/'network-socket'),'/run/voiceprobe-network',False)}<=mounts
                and worker['State']['Running'] and self.network_worker_matches(worker,item['Image'],expected)
                and (self.m.code/'network-code/bin/traceroute').is_file() and digest(self.m.code/'network-code/bin/traceroute')==expected)

    def verify_network_filesystem(self):
        need(not self.m.code.stat().st_mode&0o022,'Code du diagnostic root non modifiable par l’Agent requis.')
        proof={'.':diagnostic_permissions(self.m.code,stat.S_IMODE(self.m.code.stat().st_mode),parent=True)}
        paths=[(self.m.code/'network-code',0o755,0,True),(self.m.code/'network-code/bin',0o755,0,True),
               (self.m.code/'network-code/bin/traceroute',0o755,0,False),(self.m.code/'network-socket',0o750,1000,True)]
        proof.update({str(path.relative_to(self.m.code)):diagnostic_permissions(path,mode,gid,directory=directory)
                      for path,mode,gid,directory in paths})
        return proof

    def verify_network_profile(self):
        self.m.settings.pop('network_profile_verified',None)
        info=self.engine.call('GET','/info') or {}
        need(not any('rootless' in option.lower() for option in info.get('SecurityOptions',[])),
             'Docker rootless non qualifié pour ce profil réseau ; aucune annonce de succès vérifié.')
        need(self.network_profile_matches(),'Profil réseau Docker non conforme : Agent UID1000 sans capacités et auxiliaire isolé NET_RAW, tous deux protégés par no-new-privileges ; succès refusé.')
        item=self.inspect()
        execution=self.engine.call('POST','/containers/'+item['Id']+'/exec',
                                   {'AttachStdout':True,'AttachStderr':True,'User':'1000:1000','Cmd':['/opt/voiceprobe-network/bin/traceroute','--vp-verify']})
        need(execution and re.fullmatch('[a-f0-9]{64}',execution.get('Id','')),'Contrôle des permissions Docker indisponible.')
        output=self.engine.call('POST','/exec/'+execution['Id']+'/start',{'Detach':False,'Tty':False},raw=True)
        state=self.engine.call('GET','/exec/'+execution['Id']+'/json')
        need(state and state.get('ExitCode')==0 and not state.get('Running'),
             'Diagnostics UDP/ICMP isolés non vérifiés : contrôler PR_GET_NO_NEW_PRIVS, NET_RAW effectif et le socket. Aucun succès vérifié.')
        payload=b'';offset=0
        while offset<len(output):
            need(len(output)-offset>=8,'Réponse de contrôle Docker tronquée.')
            size=int.from_bytes(output[offset+4:offset+8],'big');offset+=8
            need(size<=len(output)-offset,'Réponse de contrôle Docker tronquée.')
            payload+=output[offset:offset+size];offset+=size
        try:proof=json.loads(payload)
        except (ValueError,UnicodeError):raise Failure('Preuve des permissions Docker invalide.') from None
        need(proof.get('profile')==DOCKER_NETWORK_PROFILE and proof.get('uid')==1000 and proof.get('agent_no_new_privileges') is True
             and proof.get('worker_no_new_privileges') is True and proof.get('no_new_privileges_source')=='prctl'
             and proof.get('loopback')=={'udp':{'passed':True,'effective':[8192]},'icmp':{'passed':True,'effective':[8192]}},
             'Diagnostics locaux Docker non vérifiés.')
        self.m.settings['network_profile_verified']=proof
        return proof

    def restore(self, previous):
        need(not self.status(),'Conteneur redevenu actif, restauration refusée.')
        self.start(previous,start=previous.get('was_running',True))


class DockerWorker:
    """Only the two managed helpers, never the probe or its network service."""
    def __init__(self, manager, remote):
        self.manager=manager
        self.engine=manager.backend.engine
        self.root=str(safe_directory(manager.args.data_root))
        self.role='voiceprobe-agent-remote-updater' if remote else 'voiceprobe-agent-updater'
        self.name=self.role+'-'+manager.args.instance
        self.remote=remote
        self.labels={'net.wifx.project':self.role,'net.wifx.instance':manager.args.instance}
        self.command=[str(manager.code/'admin/manage.py'),'remote-watch' if remote else 'watch',
                      '--strict','--backend','docker','--data-root',self.root,'--instance',manager.args.instance]
        self.binds=['/var/run/docker.sock:/var/run/docker.sock:rw',self.root+':'+self.root+':rw']

    def inspect(self, name=None):
        item=self.engine.call('GET','/containers/'+(name or self.name)+'/json')
        if not item:return None
        cfg=item['Config'];host=item['HostConfig'];labels=cfg.get('Labels') or {}
        cmd=cfg.get('Cmd') or []
        # The 1.0.5 scheduler added a second bind for the declared image volume.
        binds=sorted(host.get('Binds') or [])
        old_binds=self.binds+([] if self.remote else [self.root+':/var/lib/voiceprobe:rw'])
        valid_command=(cmd==self.command if self.remote else
                       len(cmd)==len(self.command)+2 and cmd[:-1]==self.command+['--at']
                       and re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',cmd[-1]))
        need(all(labels.get(k)==v for k,v in self.labels.items()) and cfg.get('User')=='0:0'
             and cfg.get('Entrypoint')==['python3'] and valid_command
             and host.get('NetworkMode')=='host' and not host.get('Privileged') and not host.get('Mounts')
             and not host.get('VolumesFrom') and not host.get('Devices')
             and all(cap.removeprefix('CAP_') in ('CHOWN','DAC_OVERRIDE','FOWNER') for cap in host.get('CapAdd') or [])
             and not host.get('PidMode') and not host.get('PortBindings')
             and binds in (sorted(self.binds),sorted(old_binds))
             and re.fullmatch('[0-9a-f]{64}',item['Id']),
             'Auxiliaire Docker différent du contrat de cette instance, intervention refusée.')
        return item

    def create(self, image, at=None, replaces=None):
        tmpfs={'/tmp':'rw,nosuid,nodev,noexec,mode=1777,size=32m'}
        if self.root!='/var/lib/voiceprobe':
            tmpfs['/var/lib/voiceprobe']='rw,nosuid,nodev,noexec,mode=0700,size=1m'
        host={'NetworkMode':'host','RestartPolicy':{'Name':'unless-stopped'},'Binds':self.binds,
              'ReadonlyRootfs':True,'Tmpfs':tmpfs,'SecurityOpt':['no-new-privileges:true'],
              'CapDrop':['ALL'],'CapAdd':['CHOWN','DAC_OVERRIDE','FOWNER'],
              'LogConfig':{'Type':'json-file','Config':{'max-size':'5m','max-file':'3'}}}
        # Stage the verified download on the private management filesystem,
        # not in the NAS RAM disk. The normal free-space checks still apply.
        config={'Image':image,'User':'0:0','Healthcheck':{'Test':['NONE']},'Entrypoint':['python3'],
                'Env':['TMPDIR='+str(self.manager.code)],
                'Cmd':self.command+([] if self.remote else ['--at',at]),'Labels':self.labels,'HostConfig':host}
        name=self.name
        if replaces:
            name+='-next'
            config['Env'].append('VP_WORKER_REPLACES='+replaces)
        item=self.engine.call('POST','/containers/create?name='+name,config)
        need(item and re.fullmatch('[a-f0-9]{64}',item['Id']),'Création du relais Docker refusée.')
        cid='/containers/'+item['Id']
        try:
            need(self.engine.call('POST',cid+'/start') is not None,'Démarrage de l’auxiliaire Docker refusé.')
        except Failure:
            created=self.inspect(item['Id'])
            if created and created['State']['Status']=='created' and created['Image']==image:
                self.engine.call('DELETE',cid+'?v=false&force=false')
            raise

    def refresh(self, previous, image):
        current=self.inspect()
        if not current or not current['State']['Running'] or current['Image']==image:return
        need(current['Image']==previous,'Image de gestion antérieure non reconnue, remplacement suspendu.')
        if not self.remote:
            plan=private_json(self.manager.code/'schedule.json')
            need(plan.get('enabled') is True and plan.get('at_utc')==current['Config']['Cmd'][-1],
                 'Planification non confirmée, remplacement suspendu.')
        need(not self.inspect(self.name+'-next') and not self.inspect(self.name+'-previous'),
             'Relève de l’auxiliaire déjà en cours.')
        self.create(image,current['Config']['Cmd'][-1],current['Id'])

    def take_over(self, old_id):
        # An updater can be a child of the old relay. Its lock must be released
        # before that relay can be stopped. No access to the call process here.
        need(re.fullmatch('[0-9a-f]{64}',old_id),'Identifiant de relève Docker invalide.')
        with (self.manager.code/'management.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            current=self.inspect()
            old=self.inspect(old_id)
            token='VP_WORKER_REPLACES='+old_id
            if current and token in (current['Config'].get('Env') or []) and not old:return
            settings=private_json(self.manager.settings_path)
            prior=settings.get('previous') or {}
            previous=prior.get('backend',{}).get('local_image_id')
            need(old and old['Id']==old_id and old['Image']==previous
                 and previous in prior.get('release',{}).get('docker',{}).get('image_ids',[]),
                 'Ancienne image de gestion non confirmée, aucun arrêt.')
            successor=self.inspect(self.name+'-next') or current
            need(successor and successor['Id']!=old_id and successor['State']['Running']
                 and token in (successor['Config'].get('Env') or [])
                 and successor['Image'] in settings['release']['docker']['image_ids']
                 and successor['Config']['Cmd']==old['Config']['Cmd'],
                 'Nouvel auxiliaire Docker non confirmé, aucun arrêt.')
            def rename(item, name):
                need(self.engine.call('POST','/containers/'+item['Id']+'/rename?name='+name) is not None,
                     'Renommage de l’auxiliaire Docker refusé.')
            retired=self.name+'-previous'
            if current and current['Id']==old_id:
                need(old['State']['Running'],'Ancien auxiliaire désactivé, relève suspendue.')
                rename(old,retired)
            need((self.inspect(retired) or {}).get('Id')==old_id,'Ancien auxiliaire Docker différent.')
            if not current or current['Id']!=successor['Id']:
                try:rename(successor,self.name)
                except Failure:
                    if not self.inspect():rename(old,self.name)
                    raise
            active=self.inspect()
            need(active and active['Id']==successor['Id'] and active['State']['Running'],
                 'Nouvel auxiliaire Docker absent, ancien conservé.')
            if old['State']['Running']:self.engine.call('POST','/containers/'+old_id+'/stop?t=30')
            stopped=self.inspect(retired)
            if stopped and stopped['Id']==old_id and not stopped['State']['Running']:
                self.engine.call('DELETE','/containers/'+old_id+'?v=false&force=false')


class Manager:
    def __init__(self,args):
        self.args=args;self.stage='initialisation';self.password=None;self.frozen=None;self.previous=None
        need(os.geteuid()==0,'Exécuter avec sudo ou le compte SSH autorisé root.')
        need(platform.machine() in ('x86_64','amd64','aarch64','arm64'),'Architecture non qualifiée : Linux 64 bits requis ; aucune compilation automatique.')
        need(args.backend!='docker' or platform.machine() in ('x86_64','amd64'),'Docker ARM64 non qualifié ; utiliser Debian13 ARM64 natif.')
        need(re.fullmatch('[a-z][a-z0-9-]{0,31}',args.instance),'Nom d’instance invalide.')
        if args.backend=='native':
            need(args.instance=='default','Instances natives multiples non qualifiées ; utiliser les instances Docker distinctes.')
            self.code=Path('/opt/voiceprobe') if args.instance=='default' else Path('/opt/voiceprobe/instances')/args.instance
            self.data=Path('/var/lib/voiceprobe') if args.instance=='default' else Path('/var/lib/voiceprobe/instances')/args.instance
        else:
            base=safe_directory(args.data_root)
            need('voiceprobe' in base.parts or any('voiceprobe' in p for p in base.parts),'Répertoire Docker dédié à Voice Probe requis.')
            self.code=base/'instances'/args.instance/'management';self.data=base/'instances'/args.instance/'data'
        safe_directory(self.code);safe_directory(self.data)
        self.settings_path=self.code/'management.json';self.state_path=self.code/'update-state.json';self.settings={}
        if self.settings_path.exists():
            self.settings=private_json(self.settings_path)
            need(self.settings.get('backend')==args.backend and self.settings.get('instance')==args.instance,'État d’une autre installation/instance ; aucune modification.')
        self.backend=Native(self) if args.backend=='native' else Container(self)
        self.cfg=self.data/'config.json'

    def progress(self,number,message):
        self.stage=message;print('['+str(number)+'/7] '+message+'.',flush=True)
        if getattr(self,'remote_operation',None):self.remote_result(self.remote_operation,'running')

    def source(self):
        base=self.args.source or self.settings.get('source')
        key=self.args.key or self.settings.get('public_key')
        need(base and key,'Source officielle non provisionnée : préciser une source HTTPS et sa clé publique de confiance. Aucun téléchargement GitLab privé implicite.')
        if self.settings.get('public_key') and self.args.key:
            before=command(['openssl','pkey','-pubin','-in',self.settings['public_key'],'-outform','DER'],message='Clé de confiance installée illisible.')
            after=command(['openssl','pkey','-pubin','-in',str(key),'-outform','DER'],message='Clé de confiance proposée illisible.')
            need(before==after,'Changement de clé de signature refusé ; rotation de confiance à qualifier explicitement.')
        return Source(base,key,self.args.ca_file or self.settings.get('distribution_ca'))

    def platform_key(self):
        info=platform.freedesktop_os_release();version='.'.join(map(str,sys.version_info[:2]));abi=sys.implementation.cache_tag
        cpu=platform.machine();userspace=command(['dpkg','--print-architecture'],message='Architecture userspace Debian indéterminée.').decode().strip()
        with Path('/proc/self/exe').open('rb') as stream:executable=stream.read(20)
        machine=int.from_bytes(executable[18:20],'little')
        need(executable[:4]==b'\x7fELF' and executable[4:6]==b'\x02\x01' and sys.maxsize>2**32,
             'Python/userspace 64 bits little-endian requis ; armhf refusé.')
        architecture='arm64' if cpu in ('aarch64','arm64') and userspace=='arm64' and machine==183 else 'amd64' if cpu in ('x86_64','amd64') and userspace=='amd64' and machine==62 else None
        need(architecture,'CPU, userspace et binaire Python incohérents ; aucun binaire étranger installé.')
        allowed={('ubuntu','24.04','3.12','amd64'):'ubuntu-24.04-amd64-cp312',('debian','12','3.11','amd64'):'debian-12-amd64-cp311',('debian','13','3.13','arm64'):'debian-13-arm64-cp313'}
        key=allowed.get((info.get('ID'),info.get('VERSION_ID'),version,architecture))
        need(key,'Plateforme non qualifiée : Debian13/Python3.13 ARM64, Debian12/Python3.11 AMD64 ou Ubuntu24.04/Python3.12 AMD64 requis.')
        need(Path('/run/systemd/system').is_dir() and shutil.which('systemctl'),'systemd natif actif requis ; choisir le mode Docker sur DSM.')
        return key

    def free_space(self,required):
        base=self.code
        while not base.exists():base=base.parent
        need(shutil.disk_usage(base).free>=required+MIN_FREE,'Espace disque insuffisant pour préparer, sauvegarder et conserver le rollback.')
        base=self.data
        while not base.exists():base=base.parent
        need(shutil.disk_usage(base).free>=MIN_FREE,'Espace de persistance insuffisant ; conserver les données et libérer de l’espace.')

    def read_status(self,fresh=True):
        try:
            result=private_json(self.data/'.management-status.json')
            need(isinstance(result,dict),'Statut Agent invalide.')
            sampled=result.get('sampled_at')
            if fresh:need(type(sampled) in (int,float) and 0<=time.time()-sampled<8,'Statut Agent périmé.')
            return result
        except (OSError,ValueError,Failure,OverflowError,RecursionError):return None

    def version_at(self,release):
        for candidate in [Path(release)/'agent/VERSION',Path(release)/'VERSION']:
            if candidate.is_file():return candidate.read_text().strip()
        return 'inconnue'

    def persistent_proof(self):
        cfg=private_json(self.cfg)
        key=Path(cfg.get('identity_private_key',''))
        if self.args.backend=='docker' and str(key)=='/var/lib/voiceprobe/identity.key':key=self.data/'identity.key'
        need(key.is_file() and not key.is_symlink(),'Identité existante absente ; aucune régénération autorisée.')
        return {'id':cfg['id'],'identity_key_sha256':digest(key),'identity_fingerprint':cfg.get('identity_fingerprint'),
                'local_password_hash':cfg.get('local_password_hash'),'local_password_sha256':hashlib.sha256(str(cfg.get('local_password','')).encode()).hexdigest(),
                'controller_url':cfg.get('controller_url'),'token_sha256':hashlib.sha256(str(cfg.get('token','')).encode()).hexdigest(),'port':cfg.get('port'),
                'sip_port':cfg.get('sip_port',5060),'rtp_base_port':cfg.get('rtp_base_port',4000)}

    def data_path(self,value):
        if value and self.args.backend=='docker':
            path=Path(value)
            if path.is_relative_to('/var/lib/voiceprobe'):
                return str(self.data/path.relative_to('/var/lib/voiceprobe'))
        return value

    def expected_accounts(self):
        if not self.cfg.exists():return 0
        cfg=private_json(self.cfg)
        if not cfg.get('token') or cfg.get('adoption_state')!='adopted':return 0
        context=ssl.create_default_context(cafile=self.data_path(cfg.get('ca_file')))
        request=urllib.request.Request(https_url(cfg['controller_url'])+'/api/agent/config',headers={'Authorization':'Bearer '+cfg['token'],'Accept':'application/json'})
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=context))
        try:
            with opener.open(request,timeout=15) as response:data=json.loads(response.read(4*1024*1024))
            need(data.get('id')==cfg['id'],'Le Controller retourne une autre identité.')
            return len(data.get('accounts',[]))
        except (OSError,urllib.error.URLError,ValueError):
            raise Failure('Controller indisponible ou authentification refusée avant mise à jour ; Agent existant conservé.') from None

    def idle_database(self):
        path=self.data/'state.sqlite'
        need(path.is_file() and not path.is_symlink(),'État local inconnu : absence de preuve d’inactivité ; arrêt refusé.')
        try:
            with sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True,timeout=2) as connection:
                count=connection.execute('SELECT count(*) FROM active').fetchone()[0]
            return count==0
        except sqlite3.Error:
            raise Failure('État SQLite illisible ; aucun arrêt de la sonde.') from None

    @staticmethod
    def maintenance_status(status):
        if not isinstance(status,dict):
            return None
        maintenance=status.get('maintenance')
        if not isinstance(maintenance,dict) or type(maintenance.get('protocol')) is not int or maintenance['protocol']!=1:
            return None
        return maintenance

    def confirmed_idle(self,status,nonce):
        maintenance=self.maintenance_status(status)
        return bool(maintenance and maintenance.get('nonce')==nonce and maintenance.get('paused') is True and
                    all(type(status.get(k)) is int and status[k]==0 for k in ('active_calls','prepared_calls')))

    def stop_if_idle(self,release,before_stop=None,*,legacy_root=None):
        """Reacquire a fresh lease on every stop, including rollback and recovery."""
        instance=self.backend.running_instance()
        if instance is None:
            if before_stop:before_stop()
            need(self.backend.running_instance() is None,'Agent redémarré pendant la préparation, bascule reportée.')
            return
        nonce=self.drain(release,legacy_root=legacy_root)
        try:
            if before_stop:before_stop()
            need(instance==self.backend.running_instance(),'Processus Agent remplacé pendant le drainage, arrêt refusé.')
            if self.frozen:
                need(self.args.backend=='native' and self.frozen==instance[0] and self.idle_database(),
                     'Inactivité historique non confirmée, arrêt refusé.')
            else:
                need(nonce,'Absence de preuve de drainage, arrêt refusé.')
                lease=private_json(self.data/'.update-request.json')
                status=self.read_status()
                need(lease.get('nonce')==nonce and lease.get('expires',0)>time.time()+5
                     and self.confirmed_idle(status,nonce)
                     and (self.args.backend!='native' or status.get('pid')==instance[0]),
                     'Preuve de drainage expirée ou remplacée, arrêt refusé.')
            self.backend.stop()
            self.frozen=None
            need(not self.backend.status(),'Arrêt de la sonde non confirmé, bascule refusée.')
        finally:
            if self.frozen:
                self.backend.thaw(self.frozen);self.frozen=None

    def stop_recovery_target(self,state):
        # During a rollback 'previous' is the modern version we must restore,
        # not the historical code now running. Use only the journalled target.
        target=state.get('target',{})
        root=None
        if state.get('operation')=='rollback' and target.get('version')=='0.9-003':
            saved=state.get('settings_before',{}).get('previous') or {}
            path=(saved.get('backend') or {}).get('release')
            need(self.args.backend=='native' and saved.get('release')==target
                 and isinstance(path,str) and Path(path).is_absolute(),
                 'Cible historique du retour non confirmée, arrêt refusé.')
            root=Path(path)
        self.stop_if_idle(target,legacy_root=root)

    def drain(self,release,*,legacy_root=None):
        if not self.backend.status():return
        # Missing samples also occur during boot, after a DHCP change and while
        # the exporter retries. Only a signed, positively identified old binary
        # can ever use the SQLite path. An unknown or stale sample proves nothing.
        status=self.read_status()
        if not self.maintenance_status(status):
            if legacy_root is None and self.previous and self.args.backend=='native':
                legacy_root=Path(self.previous['release'])
            main=legacy_root/'agent/src/main.py' if legacy_root else None
            legacy=(main and main.is_file() and not main.is_symlink() and
                    digest(main) in release.get('legacy_main_sha256',[]))
            # On rollback the hash-qualified 003 adapter only exports protocol 0.
            observation=status.get('maintenance') if status else None
            observer=(isinstance(observation,dict) and type(observation.get('protocol')) is int
                      and observation['protocol']==0)
            if legacy and (not (status and 'maintenance' in status) or observer):
                need(not self.args.scheduled,'Agent historique sans drainage : mise à jour planifiée reportée.')
                need(self.idle_database(),'Appels historiques actifs : mise à jour reportée, Agent conservé.')
                instance=self.backend.legacy_process(release['legacy_main_sha256'],observer,legacy_root)
                if observer:
                    need(status.get('pid')==instance[0] and all(type(status.get(k)) is int and status[k]==0
                         for k in ('active_calls','prepared_calls')),
                         'Adaptateur historique sans preuve d’inactivité, arrêt refusé.')
                self.frozen=self.backend.freeze(instance)
                try:
                    need(self.idle_database(),'Un appel vient de démarrer ; mise à jour reportée sans bascule.')
                except BaseException:
                    self.backend.thaw(self.frozen);self.frozen=None
                    raise
                print('Agent003 reconnu et figé à vide ; aucun drainage de campagne Controller revendiqué.',flush=True)
                return
            deadline=time.monotonic()+min(12,self.args.drain_timeout)
            while not self.maintenance_status(status) and time.monotonic()<deadline:
                time.sleep(.25)
                status=self.read_status()
            need(self.maintenance_status(status),
                 'Statut de maintenance absent, périmé ou incompatible. Agent historique non reconnu ou démarrage en cours. '
                 'Mise à jour reportée sans arrêt. Vérifier le diagnostic local et la version du gestionnaire.')
        nonce=secrets.token_hex(32)
        request=self.data/'.update-request.json'
        confirmed=False
        try:
            atomic(request,{'nonce':nonce,'expires':time.time()+self.args.drain_timeout+180})
            owner=self.cfg.stat();os.chown(request,owner.st_uid,owner.st_gid)
            deadline=time.monotonic()+self.args.drain_timeout
            while time.monotonic()<deadline:
                status=self.read_status()
                if self.confirmed_idle(status,nonce):
                    confirmed=True
                    return nonce
                time.sleep(.25)
            raise Failure('Fin des appels non confirmée dans le délai ; mise à jour reportée et tests locaux réautorisés.')
        finally:
            if not confirmed:request.unlink(missing_ok=True)

    def backup(self):
        directory=self.code/'backups'/(dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+secrets.token_hex(4))
        directory.mkdir(parents=True,mode=0o700)
        # Agent is stopped: SQLite and persistent configuration cannot race this copy.
        archive=directory/'persistent.tar.gz'
        with tarfile.open(archive,'w:gz') as target:
            for path in sorted(self.data.rglob('*')):
                need(not path.is_symlink(),'Lien symbolique inattendu dans les données ; sauvegarde refusée.')
                if path.is_file() and path.name not in ('.update-request.json','.management-status.json'):
                    target.add(path,arcname=str(path.relative_to(self.data)),recursive=False)
        archive.chmod(0o600)
        atomic(directory/'checksums.json',{'persistent.tar.gz':digest(archive)})
        atomic(directory/'previous.json',self.previous or {})
        self.verify_backup(directory)
        return directory

    def verify_backup(self,directory):
        directory=Path(directory);checks=private_json(directory/'checksums.json')
        need(set(checks)=={'persistent.tar.gz'} and digest(directory/'persistent.tar.gz')==checks['persistent.tar.gz'],
             'Sauvegarde corrompue ; aucune reprise ou restauration automatique.')
        with tempfile.TemporaryDirectory(prefix='voiceprobe-backup-') as folder:
            extract(directory/'persistent.tar.gz',folder,4*1024*1024*1024)
            cfg=Path(folder)/'config.json';need(cfg.is_file(),'Configuration absente de la sauvegarde.')
            db=Path(folder)/'state.sqlite'
            if db.exists():
                with sqlite3.connect(str(db)) as connection:need(connection.execute('PRAGMA quick_check').fetchone()[0]=='ok','Sauvegarde SQLite non intègre.')

    def dependencies(self,runtime):
        allowed={'python3','python3-venv','python3-requests','python3-websockets','python3-numpy','ca-certificates','openssl','iproute2','traceroute','libcap2-bin','libssl3','libssl3t64','libopus0','libasound2','libasound2t64','libstdc++6','libgcc-s1','libgfortran5','libquadmath0'}
        packages=runtime.get('dependencies',[])
        need(isinstance(packages,list) and packages and all(p in allowed for p in packages),'Dépendances non qualifiées ; aucun paquet arbitraire installé.')
        installed=subprocess.run(['dpkg-query','-W','-f=${db:Status-Status}\n',*packages],capture_output=True,text=True)
        if installed.returncode or installed.stdout.splitlines()!=['installed']*len(packages):
            command(['apt-get','update'],timeout=300,message='Index apt indisponible ; installation Agent non basculée.')
            command(['apt-get','-o','DPkg::Lock::Timeout=300','install','-y','--no-install-recommends',*packages],timeout=600,message='Installation des dépendances binaires refusée ; aucune compilation source.')
        try:pwd.getpwnam('voiceprobe')
        except KeyError:command(['useradd','--system','--home-dir','/var/lib/voiceprobe','--shell','/usr/sbin/nologin','voiceprobe'])

    def legacy_metadata(self,manifest):
        root=Path(self.previous['release']);main=root/'agent/src/main.py'
        need(main.is_file() and digest(main) in manifest.get('legacy_main_sha256',[]),
             'Code historique003 non reconnu ; aucune adaptation ou bascule.')
        build=(root/'agent/BUILD_ID').read_text().strip()
        need(re.fullmatch('[a-f0-9]{40}',build),'Révision historique non identifiée ; transition non qualifiée.')
        unit=self.previous['unit']
        expected='ExecStart='+str(self.code/'venv/bin/python')+' '+str(self.code/'current/agent/src/main.py')
        need(expected in unit.splitlines(),'Service historique différent du contrat qualifié ; aucune substitution.')
        directory=self.code/'admin'
        need(not directory.is_symlink(),'Répertoire d’administration symbolique, écriture refusée.')
        directory.mkdir(exist_ok=True,mode=0o755);directory.chmod(0o755)
        observer=directory/'legacy-run.py'
        need(not directory.is_symlink() and not observer.is_symlink()
             and (not observer.exists() or (observer.is_file() and observer.stat().st_nlink==1)),
             'Emplacement de l’adaptateur historique ambigu, écriture refusée.')
        observer.write_text(LEGACY_OBSERVER.replace('ALLOWED_HASHES',repr(manifest['legacy_main_sha256'])));observer.chmod(0o755)
        self.previous['unit_original']=unit
        self.previous['unit']=unit.replace(expected,'ExecStart='+str(self.code/'venv/bin/python')+' '+str(observer)+' '+str(self.code/'current/agent/src/main.py'))
        return {'version':'0.9-003','source_revision':build,'release_id':'0.9-003-'+build[:12],
                'data_schema':1,'rollback_compatible':True,'legacy_main_sha256':manifest['legacy_main_sha256']}

    def prepare_native(self,manifest,app,runtime_file,runtime):
        release=self.code/'releases'/manifest['release_id']
        if release.exists():
            need((release/'qualified-release.json').is_file() and same_release(private_json(release/'qualified-release.json'),manifest),'Release existante incohérente ; aucun écrasement.')
            if network_diagnostics(manifest['version']):
                need(((release/'bin').stat().st_mode & 0o555)==0o555,
                     'Outil réseau de la release native inaccessible au compte Agent.')
                need('cap_net_raw=ep' in command(['getcap',str(release/'bin/traceroute')]).decode(),
                     'Capacité ICMP absente de la release native existante.')
            self.runtime_test(release/'venv/bin/python',expected_pjsip(manifest))
            return release
        self.dependencies(runtime)
        (self.code/'releases').mkdir(parents=True,exist_ok=True,mode=0o755)
        (self.code/'releases').chmod(0o755)
        with tempfile.TemporaryDirectory(prefix='.stage-',dir=self.code/'releases') as temporary:
            stage=Path(temporary);stage.chmod(0o755)
            extract(app,stage,32*1024*1024)
            need((stage/'agent/src/main.py').is_file() and (stage/'agent/VERSION').read_text().strip()==manifest['version'],
                 'Archive Agent non conforme.')
            command(['python3','-m','venv',str(stage/'venv')],message='Création de l’environnement Python isolé refusée.')
            with tempfile.TemporaryDirectory(prefix='voiceprobe-runtime-') as binary_dir:
                extract(runtime_file,binary_dir,128*1024*1024)
                binary=Path(binary_dir)/'pjsip';info=json.loads((binary/'binary.json').read_text())
                need(info.get('platform')==self.platform_key() and info.get('pjsip_version')==expected_pjsip(manifest) and info.get('python')=='.'.join(map(str,sys.version_info[:2]))
                     and info.get('soabi')==sysconfig.get_config_var('SOABI') and info.get('glibc')==platform.libc_ver()[1],
                     'Binaire PJSUA2 incompatible avec la plateforme ou l’ABI Python.')
                wheels=binary/'wheels'
                need(wheels.is_dir() and (binary/'requirements.lock').is_file(),'Dépendances Python binaires qualifiées absentes ; aucune compilation.')
                command([str(stage/'venv/bin/python'),'-m','pip','--isolated','install','--no-compile','--no-index','--only-binary',':all:','--require-hashes','--find-links',str(wheels),'-r',str(binary/'requirements.lock')],timeout=180,message='Installation hors ligne des dépendances Python binaires refusée.')
                site=Path(command([str(stage/'venv/bin/python'),'-c','import sysconfig; print(sysconfig.get_path("purelib"))']).decode().strip())
                need(all(info.get(field)==manifest['runtimes'][info['platform']].get(field) for field in ('observer_sha256','rtcp_patch_sha256','rtcp_arithmetic','rtcp_arithmetic_sha256')),
                     'Instrumentation RTP/RTCP du runtime différente du catalogue signé.')
                modules=[p for p in binary.iterdir() if p.name=='pjsua2.py' or p.name.startswith('_pjsua2') and p.suffix=='.so']
                need(len(modules)==2,'Bindings PJSUA2 manquants ou ambigus.')
                extension=next(p for p in modules if p.suffix=='.so')
                with extension.open('rb') as stream:header=stream.read(20)
                with Path('/proc/self/exe').open('rb') as stream:python_header=stream.read(20)
                need(header[:6]==b'\x7fELF\x02\x01' and header[18:20]==python_header[18:20],
                     'Architecture ELF PJSUA2 différente du Python natif ; aucun chargement.')
                for module in modules:shutil.copy2(module,site/module.name)
                shutil.copy2(binary/'binary.json',stage/'pjsip-binary.json')
            self.runtime_test(stage/'venv/bin/python',expected_pjsip(manifest))
            for path in [stage,*stage.rglob('*')]:
                if not path.is_symlink():
                    path.chmod(0o755 if path.is_dir() or path.stat().st_mode&0o111 else 0o644)
            tool=stage/'bin/traceroute';tool.parent.mkdir(mode=0o755)
            tool.parent.chmod(0o755)
            shutil.copy2('/usr/bin/traceroute.db',tool)
            command(['setcap','cap_net_raw=ep',str(tool)],message='Attribution ciblée CAP_NET_RAW au traceroute Agent refusée.')
            need('cap_net_raw=ep' in command(['getcap',str(tool)]).decode(),
                 'Capacité ICMP du traceroute Agent non vérifiée.')
            atomic(stage/'qualified-release.json',manifest)
            shutil.move(str(stage),release)
        return release

    def runtime_test(self,python,pjsip_version):
        command([str(python),'-c',
          'import requests,websockets,numpy,pjsua2 as p,sys; from pathlib import Path; assert Path(p.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()); e=p.Endpoint(); e.libCreate(); c=p.EpConfig(); c.logConfig.level=0; c.logConfig.consoleLevel=0; e.libInit(c); e.libStart(); e.audDevManager().setNullDev(); assert e.libVersion().full==sys.argv[1]; assert hasattr(p.Call,"getVoiceProbeStats"); assert all(any(x.codecId.startswith(k) for x in e.codecEnum2()) for k in ("G722/","PCMA/","PCMU/")); e.libDestroy()',pjsip_version],
          timeout=30,message='Import/initialisation SIP ou codecs du binaire PJSUA2 refusés ; aucune compilation sur la cible.')

    def prepare_docker(self,manifest,archive):
        declaration=manifest['docker'];engine=self.backend.engine
        info=engine.call('GET','/info');need(info and info.get('OSType')=='linux' and info.get('Architecture') in ('x86_64','amd64'),
                                                'Moteur Docker Linux AMD64 requis.')
        need(not any('rootless' in option.lower() for option in info.get('SecurityOptions',[])),
             'Docker rootless non qualifié pour ce profil réseau ; installation inchangée.')
        image=engine.call('GET','/images/'+urllib.parse.quote(declaration['reference'],safe='')+'/json')
        if image is None:
            need(archive is not None,'Image signée locale absente ; retenter avec la distribution complète.')
            # Refuse archives that could load another project or a second image.
            with tarfile.open(archive,'r:gz') as source:
                entry=source.extractfile('manifest.json');need(entry,'Manifeste Docker absent.')
                entries=json.load(entry)
                need(len(entries)==1 and entries[0].get('RepoTags')==[declaration['reference']],
                     'Archive Docker contenant une image étrangère ou des tags inattendus.')
            engine.call('POST','/images/load?quiet=true',file=archive)
            image=engine.call('GET','/images/'+urllib.parse.quote(declaration['reference'],safe='')+'/json')
        need(image and image.get('Id') in declaration['image_ids'] and image.get('Architecture')=='amd64' and image.get('Os')=='linux'
             and image.get('RootFS',{}).get('Layers')==declaration['rootfs_diff_ids'], 'Image Docker différente de la distribution signée.')
        labels=image.get('Config',{}).get('Labels') or {}
        need(labels.get('net.wifx.project')=='voiceprobe-agent' and labels.get('org.opencontainers.image.version')==manifest['version']
             and labels.get('org.opencontainers.image.revision')==manifest['source_revision'], 'Identité/version de l’image Agent non conforme.')
        return {'local_image_id':image['Id'],'network_diagnostics':docker_network_diagnostics(manifest['version'])}

    def available_rtp_base(self):
        # New installations only: avoid system services such as mDNS5353/LLMNR5355.
        # Existing installations retain their precise RTP configuration.
        for base in range(20000,60001,4000):
            available=True
            for port in range(base,base+3180):
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
                    try:probe.bind(('0.0.0.0',port))
                    except OSError:available=False;break
            if available:return base
        raise Failure('Aucune plage RTP libre détectée ; aucune modification des services existants.')

    def configure_new(self,release,manifest):
        if self.cfg.exists():
            if not self.args.reset_initial_password:return False
            state=private_json(self.state_path) if self.state_path.exists() else {}
            need(self.args.action=='install' and not self.settings and not self.backend.status()
                 and state.get('phase') in ('failed_initial','recovered_initial') and state.get('initial_install') is True
                 and state.get('previous') is None,
                 'Réinitialisation initiale réservée à une installation jamais validée et arrêtée ; aucune modification des accès existants.')
            need(not self.args.non_interactive,'Utiliser reset-password avec un fichier privé pour une réinitialisation non interactive.')
            try:
                with open('/dev/tty','w'):pass
            except OSError:raise Failure('Terminal requis pour remettre le nouveau mot de passe initial.') from None
            password=''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789') for _ in range(28))
            cfg=private_json(self.cfg);owner=self.cfg.stat();salt=secrets.token_bytes(16)
            h=hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)
            cfg['local_password_hash']='scrypt$16384$8$1$'+salt.hex()+'$'+h.hex();cfg.pop('local_password',None)
            atomic(self.cfg,cfg);os.chown(self.cfg,owner.st_uid,owner.st_gid)
            self.password=password
            return True
        need(not self.args.non_interactive or self.args.password_file,'Mode non interactif : fournir un fichier privé --password-file ; aucun mot de passe généré ne sera journalisé.')
        if self.args.password_file:
            path=Path(self.args.password_file);private=path.lstat()
            need(stat.S_ISREG(private.st_mode) and not private.st_mode & 0o077,'Fichier de mot de passe non privé.')
            password=path.read_text().rstrip('\r\n')
        else:
            need(os.path.exists('/dev/tty'),'Terminal interactif requis pour afficher les identifiants initiaux.')
            try:
                with open('/dev/tty','w'):pass
            except OSError:raise Failure('Aucun terminal interactif pour remettre les identifiants ; utiliser --non-interactive --password-file.') from None
            password=''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789') for _ in range(28))
        need(16<=len(password)<=200,'Mot de passe de16à200 caractères requis.')
        controller=https_url(self.args.controller or 'https://vp.wifx.net')
        bind=self.args.bind or "auto"
        if bind != 'auto':
            address=ipaddress.ip_address(bind)
            need(address.version==4 and (address.is_private or address.is_loopback) and not address.is_unspecified,
                 'Écoute administrative : auto ou IPv4 privée/loopback requise.')
        ports={'port':self.args.port,'sip_port':self.args.sip_port,'rtp_base_port':self.args.rtp_base_port or self.available_rtp_base()}
        need(1024<=ports['port']<=65535 and 1024<=ports['sip_port']<=65535 and 1024<=ports['rtp_base_port']<=62000,
             'Ports Agent hors limites.')
        for typ,port in [(socket.SOCK_STREAM,ports['port']),(socket.SOCK_STREAM,ports['sip_port']),(socket.SOCK_DGRAM,ports['sip_port'])]:
            with socket.socket(socket.AF_INET,typ) as check:
                try:check.bind((bind if port==ports['port'] and bind!='auto' else '0.0.0.0',port))
                except OSError:raise Failure('Port HTTP/SIP occupé ; aucune ressource existante arrêtée. Choisir des ports distincts.') from None
        for port in range(ports['rtp_base_port'],ports['rtp_base_port']+3180):
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as check:
                try:check.bind(('0.0.0.0',port))
                except OSError:raise Failure('Plage RTP occupée ; choisir --rtp-base-port sans modifier les autres services.') from None
        safe_directory(self.data,create=True)
        helper=Path(release)/'scripts/configure-agent.py' if self.args.backend=='native' else Path('/opt/voiceprobe/scripts/configure-agent.py')
        python=str(Path(release)/'venv/bin/python') if self.args.backend=='native' else sys.executable
        settings={'controller_url':controller,'wss_url':'wss://'+urllib.parse.urlsplit(controller).netloc+'/ws','bind':bind,**ports,
                  'name':self.args.name or (self.backend.engine.call('GET','/info').get('Name','Voice Probe') if self.args.backend=='docker' else socket.gethostname()),'installation_type':'native' if self.args.backend=='native' else 'container'}
        ca=self.args.controller_ca or '/etc/ssl/certs/ca-certificates.crt'
        if self.args.controller_ca:
            target=self.data/'controller-ca.pem';shutil.copyfile(ca,target);target.chmod(0o600)
            ca=str(target) if self.args.backend=='native' else '/var/lib/voiceprobe/controller-ca.pem'
        settings['ca_file']=ca
        program='''import importlib.util,json,sys
from pathlib import Path
s=importlib.util.spec_from_file_location("configure",sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
x=json.load(sys.stdin);p=Path(sys.argv[2]);m.prepare(p,x.pop("password"),retain_credentials=False)
c=json.loads(p.read_text());c.update(x["config"])
if x["docker"]:c["identity_private_key"]="/var/lib/voiceprobe/identity.key"
m.atomic_json(p,c)
'''
        command([python,'-c',program,str(helper),str(self.cfg)],data=json.dumps({'password':password,'config':settings,'docker':self.args.backend=='docker'}).encode(),
                message='Préparation de l’identité locale refusée ; aucune clé existante remplacée.')
        if self.args.backend=='native':owner=pwd.getpwnam('voiceprobe');uid,gid=owner.pw_uid,owner.pw_gid
        else:uid=gid=1000
        for path in [self.data,*self.data.rglob('*')]:
            need(not path.is_symlink(),'Lien inattendu dans les données neuves.')
            os.chown(path,uid,gid)
        self.password=password
        return True

    def verify(self,manifest,expected_accounts=0,timeout=None,minimum_sample=0,network_profile=True):
        deadline=time.monotonic()+(timeout or self.args.timeout)
        previous_cfg=private_json(self.cfg);adopted=previous_cfg.get('adoption_state')=='adopted'
        while time.monotonic()<deadline:
            status=self.read_status()
            if (self.backend.status() and status and status.get('sampled_at',0)>=minimum_sample and status.get('version')==manifest['version'] and status.get('build_id')==manifest['source_revision']
                and status.get('pjsip_version')==expected_pjsip(manifest) and status.get('controller_connected') is True and
                (not adopted or status.get('wss_connected') is True) and
                len([a for a in status.get('accounts',[]) if a.get('registration_code')==200 and a.get('registration_active') is True])>=expected_accounts):
                try:
                    host=previous_cfg.get('bind','127.0.0.1');host='127.0.0.1' if host in ('auto','0.0.0.0','::') else host;scheme='https' if previous_cfg.get('tls_cert') else 'http'
                    connection=http.client.HTTPSConnection(host,previous_cfg.get('port',18441),context=ssl.create_default_context(cafile=self.data_path(previous_cfg['tls_cert'])),timeout=3) if scheme=='https' else http.client.HTTPConnection(host,previous_cfg.get('port',18441),timeout=3)
                    connection.request('GET','/login');response=connection.getresponse();response.read();connection.close()
                    if response.status==200:
                        if network_profile and self.args.backend=='docker' and docker_network_diagnostics(manifest['version']):self.backend.verify_network_profile()
                        return status
                except (OSError,ssl.SSLError):pass
            time.sleep(1)
        details=[]
        if status:
            details.append('service '+('actif' if self.backend.status() else 'inactif'))
            details.append('Controller connecté='+str(status.get('controller_connected') is True))
            code=status.get('controller_http_status')
            if type(code) is int and 100<=code<=599:details.append('Controller HTTP'+str(code))
            category=status.get('controller_error_category')
            if category in {'http','tls','timeout','network_dns','enrollment_format_identity'}:details.append('cause='+category)
        raise Failure('Vérification après démarrage échouée : service/interface, version, Controller HTTPS/WSS ou comptes SIP non conformes. '+', '.join(details))

    def retire_legacy_credentials(self):
        path=self.data/'install-credentials.json'
        if not path.exists():return
        value=private_json(path)
        need(set(value)<= {'username','password','note'} and value.get('username')=='admin'
             and isinstance(value.get('password'),str) and private_json(self.cfg).get('local_password_hash'),
             'Ancien fichier d’identifiants inconnu ; retrait automatique refusé.')
        path.unlink()
        print('Ancien fichier de remise des identifiants retiré ; hash et accès administrateur conservés, sauvegarde privée disponible.')

    def install_command(self, manager_source=None):
        directory=self.code/'admin';directory.mkdir(exist_ok=True,mode=0o755)
        destination=directory/'manage.py';temporary=directory/'manage.py.new';shutil.copyfile(manager_source or __file__,temporary);temporary.chmod(0o755);os.replace(temporary,destination)
        if self.args.backend=='native':
            path=Path('/usr/local/bin/voiceprobe-agent')
            script='''#!/bin/sh
# WIFX Voice Probe native management
voiceprobe_strict=0
for voiceprobe_arg in "$@"; do [ "$voiceprobe_arg" != --strict ] || voiceprobe_strict=1; done
if python3 MANAGER --strict --backend native "$@"; then exit 0; else voiceprobe_code=$?; fi
printf 'ÉCHEC CONTRÔLÉ : commande Agent non vérifiée ; session conservée.\\nVOICEPROBE_AGENT_RESULT=CONTROLLED_FAILURE\\n' >&2
[ "$voiceprobe_strict" -eq 0 ] || exit "$voiceprobe_code"
exit 0
'''.replace('MANAGER',shlex.quote(str(destination)))
            alias=Path('/usr/local/bin/voiceprobe-agent-native')
            need(not alias.is_symlink() and (not alias.exists() or
                 alias.is_file() and '--backend native' in alias.read_text() and str(destination) in alias.read_text()),
                 'Commande voiceprobe-agent-native homonyme inconnue ; aucune substitution.')
            alias.write_text(script);alias.chmod(0o755)
            own_native=path.is_file() and not path.is_symlink() and '--backend native' in path.read_text() and str(destination) in path.read_text()
            if not path.exists() and not path.is_symlink() or own_native:
                path.write_text(script);path.chmod(0o755);self.launcher='voiceprobe-agent'
            else:
                self.launcher='voiceprobe-agent-native'
                print('Commande existante conservée ; gestion native : sudo voiceprobe-agent-native.')
        # Docker/DSM host shim is installed by the verified POSIX bootstrap.

    def save_settings(self,source,manifest):
        key=self.code/'signing-public.pem'
        if source.key.resolve()!=key.resolve():shutil.copyfile(source.key,key)
        key.chmod(0o644)
        ca=self.args.ca_file or self.settings.get('distribution_ca')
        if ca:
            target=self.code/'distribution-ca.pem'
            if Path(ca).resolve()!=target.resolve():shutil.copyfile(ca,target)
            target.chmod(0o644);ca=str(target)
        self.settings.update({'schema':1,'backend':self.args.backend,'instance':self.args.instance,'source':source.base,
                'public_key':str(key),'distribution_ca':ca,'sequence':manifest['sequence'],'release':manifest,
                'accepted_catalog_sha256':catalog_fingerprint(manifest),
                'last_update':dt.datetime.now(dt.timezone.utc).isoformat()})
        atomic(self.settings_path,self.settings)

    def refresh_manager(self, source, folder, install=True):
        state_path=self.code/'manager-state.json'
        state=private_json(state_path) if state_path.exists() else {}
        manifest=source.manager_manifest(folder,state.get('sequence',0))
        if state.get('sequence')==manifest['sequence']:
            need(state.get('sha256')==manifest['manager_sha256'] and state.get('source_revision')==manifest['source_revision'],
                 'Gestionnaire différent sous une séquence déjà acceptée.')
        current=Path(__file__)
        if digest(current)==manifest['manager_sha256']:
            qualified=current
        else:
            qualified=source.download(manifest['manager'],folder/manifest['manager'],expected=manifest['manager_sha256'],size=manifest['manager_bytes'],maximum=1024*1024)
        if install:
            need(self.code.stat().st_uid==0 and not self.code.stat().st_mode&0o022,
                 'Répertoire du gestionnaire root non modifiable par l’Agent requis.')
            destination=self.code/'admin/manage.py'
            if not destination.is_file() or digest(destination)!=manifest['manager_sha256']:
                self.install_command(qualified)
            atomic(state_path,{'sequence':manifest['sequence'],'sha256':manifest['manager_sha256'],'source_revision':manifest['source_revision']})
        return qualified

    def update_manager(self):
        need(self.settings.get('release') and self.cfg.is_file(),'Installation gérée requise ; aucun Agent installé par cet amorçage.')
        with tempfile.TemporaryDirectory(prefix='voiceprobe-manager-') as temporary:
            self.refresh_manager(self.source(),Path(temporary))
        self.remote_enable()
        print('Gestionnaire signé vérifié et maintenance distante préparée ; version Agent, données et comptes inchangés.')
        return 'MANAGER_VERIFIED'

    def relay_update(self, qualified):
        try:
            namespace=runpy.run_path(str(qualified),run_name='voiceprobe_verified_manager')
            manager=namespace['Manager'](self.args)
            manager._verified_manager_sha256=digest(qualified)
        except Exception:
            raise Failure('Chargement du gestionnaire signé refusé ; aucune dépendance installée.') from None
        if getattr(self,'remote_operation',None):manager.remote_operation=self.remote_operation
        try:
            return manager.update()
        except namespace['Failure'] as rejected:
            raise Failure(str(rejected)) from None
        finally:
            self.stage=manager.stage;self.settings=manager.settings

    def update(self):
        self.progress(1,'Vérification du système et de l’installation')
        source=self.source()
        with tempfile.TemporaryDirectory(prefix='voiceprobe-download-') as folder:
            folder=Path(folder)
            qualified=self.refresh_manager(source,folder,install=not self.args.check)
            if getattr(self,'_verified_manager_sha256',None)!=digest(qualified):
                return self.relay_update(qualified)
            # Management and application catalogs have separate signed lifecycles.
            source=self.source()
            platform_key=self.platform_key() if self.args.backend=='native' else None
            manifest=source.manifest(folder,self.settings.get('sequence',0))
            check_catalog_sequence(self.settings,manifest)
            if getattr(self.args,'requested_version',None):need(manifest['version']==self.args.requested_version,'Version demandée différente du manifeste signé actuel.')
            self.progress(2,'Architecture et manifeste signé vérifiés')
            installed=self.settings.get('release',{})
            repair_profile=False
            if installed.get('release_id')==manifest['release_id']:
                need(same_release(installed,manifest),'Contenu différent sous un identifiant de release immuable ; publication refusée.')
                repair_profile=self.args.backend=='docker' and docker_network_diagnostics(manifest['version']) and not self.backend.network_profile_matches()
                if self.backend.status() and not repair_profile:
                    self.verify(manifest,self.expected_accounts())
                    if self.args.check:
                        print('CONTRÔLE OK : installation courante vérifiée ; aucun changement.')
                        return 'CHECK_OK'
                    self.settings.update({'sequence':manifest['sequence'],'release':manifest,
                                          'accepted_catalog_sha256':catalog_fingerprint(manifest)})
                    atomic(self.settings_path,self.settings)
                    print('DÉJÀ INSTALLÉ : contrôles effectués, aucun artefact téléchargé, identité et comptes conservés.')
                    return 'VERIFIED_SUCCESS'
            if self.args.backend=='native':
                runtime=manifest.get('runtimes',{}).get(platform_key)
                need(runtime,'Aucun binaire PJSUA2 qualifié pour cette plateforme ; arrêt sans compilation.')
                wanted=[manifest['agent'],runtime]
            else:wanted=[] if repair_profile else [manifest['docker']]
            total=sum(v['bytes'] for v in wanted)
            persistent=sum(p.stat().st_size for p in self.data.rglob('*') if p.is_file() and not p.is_symlink()) if self.data.exists() else 0
            self.free_space(total*4+int(persistent*1.1))
            need(shutil.disk_usage(tempfile.gettempdir()).free>=total+MIN_FREE,'Espace temporaire insuffisant pour le téléchargement vérifié.')
            artifacts=[]
            for value in wanted:
                artifacts.append(source.download(value['name'],folder/value['name'],expected=value['sha256'],size=value['bytes']))
            self.progress(3,'Artefacts téléchargés et intégrité vérifiée')
            if self.args.check:
                print('CONTRÔLE OK : distribution compatible vérifiée ; aucune installation, dépendance, image ou donnée modifiée.')
                return 'CHECK_OK'
            safe_directory(self.code,create=True)
            if self.args.backend=='native':self.code.chmod(0o755)
            self.previous=self.backend.capture()
            prior_state=private_json(self.state_path) if self.state_path.exists() else {}
            initial_recovery=not self.settings and prior_state.get('initial_install') is True
            if initial_recovery and self.previous and not self.previous.get('was_running',True):self.previous=None
            if initial_recovery and prior_state.get('initial_generated') and not self.args.reset_initial_password:
                raise Failure('Identifiants initiaux non remis après interruption ; relancer install --reset-initial-password pour générer un nouvel accès en mémoire, sans changer l’identité.')
            original=self.persistent_proof() if self.cfg.exists() else None
            expected=self.expected_accounts()
            if self.previous:
                version=self.version_at(self.previous['release']) if self.args.backend=='native' else (self.read_status() or {}).get('version','inconnue')
                need(version in manifest.get('compatible_from',[]),'Transition de version non qualifiée ; installation existante conservée.')
            current=self.settings.get('release',{})
            if self.previous and self.args.backend=='native' and version=='0.9-003' and not current:
                current=self.legacy_metadata(manifest)
            if current.get('release_id')==manifest['release_id'] and self.backend.status() and not repair_profile:
                self.verify(manifest,expected);print('DÉJÀ INSTALLÉ : contrôles effectués, identité et comptes conservés.')
                return 'VERIFIED_SUCCESS'
            prepared=self.prepare_native(manifest,artifacts[0],artifacts[1],runtime) if self.args.backend=='native' else self.prepare_docker(manifest,artifacts[0] if artifacts else None)
            self.progress(4,'Nouvelle version préparée sans compilation')
            created=self.configure_new(prepared if self.args.backend=='native' else '',manifest)
            if self.args.reset_initial_password and original:
                reset_proof=self.persistent_proof()
                original['local_password_hash']=reset_proof['local_password_hash'];original['local_password_sha256']=reset_proof['local_password_sha256']
            backup=None
            state={'phase':'prepared','settings_before':json.loads(json.dumps(self.settings)),'target':manifest,'prepared':str(prepared) if self.args.backend=='native' else prepared,'previous':self.previous,'original':original,'expected_accounts':expected,'initial_install':original is None or initial_recovery,'initial_generated':bool(created and not self.args.password_file) or bool(prior_state.get('initial_generated'))}
            atomic(self.state_path,state)
            try:
                self.stop_if_idle(manifest)
                state['phase']='stopped';atomic(self.state_path,state)
                backup=self.backup();state.update({'phase':'backed_up','backup':str(backup)});atomic(self.state_path,state)
                self.progress(5,'Sauvegarde vérifiée et appels terminés')
                started_after=time.time();self.backend.start(prepared);state['phase']='started';atomic(self.state_path,state)
                self.progress(6,'Seul l’Agent concerné a démarré')
                status=self.verify(manifest,expected,minimum_sample=started_after)
                if original:need(self.persistent_proof()==original,'Identité, adoption, mots de passe ou ports modifiés ; reprise suspendue.')
                self.settings['previous']={'backend':self.previous,'release':current,'backup':str(backup)} if self.previous and self.previous.get('was_running',True) else None
                self.retire_legacy_credentials()
                self.install_command();self.save_settings(source,manifest)
                state['phase']='success';atomic(self.state_path,state)
                self.refresh_workers()
                self.progress(7,'Interface et connexion Controller vérifiées')
                self.summary(manifest,status,created)
                return 'VERIFIED_SUCCESS'
            except BaseException as rejected:
                state['failure']=str(rejected)[:300] if isinstance(rejected,Failure) else type(rejected).__name__
                atomic(self.state_path,state)
                if self.frozen:
                    self.backend.thaw(self.frozen);self.frozen=None
                (self.data/'.update-request.json').unlink(missing_ok=True)
                if state['phase'] in ('stopped','backed_up','started') and self.previous:
                    if backup:self.verify_backup(backup)
                    self.stop_if_idle(manifest)
                    self.backend.restore(self.previous)
                    need(self.backend.status()==self.previous.get('was_running',True),'Échec de reprise de l’état précédent ; données et sauvegarde conservées.')
                    # Restore the captured historical service; never certify its old
                    # network profile as a successful new installation or mask the first error.
                    if current and self.previous.get('was_running',True):self.verify(current,expected,network_profile=False)
                    if original:need(self.persistent_proof()==original,'Données persistantes modifiées ; aucune restauration destructive automatique.')
                    state['phase']='rolled_back';state['rollback_network_profile_certified']=False;atomic(self.state_path,state)
                    print('RETOUR À LA VERSION PRÉCÉDENTE : état de service initial rétabli, données et sauvegarde conservées.')
                elif not self.previous and state['phase'] in ('backed_up','started'):
                    self.stop_if_idle(manifest)
                    if self.args.backend=='docker':self.backend.remove_network()
                    state['phase']='failed_initial';atomic(self.state_path,state)
                raise
            finally:
                (self.data/'.update-request.json').unlink(missing_ok=True)
                self.password=None

    def summary(self,manifest,status,created):
        cfg=private_json(self.cfg);scheme='https' if cfg.get('tls_cert') else 'http'
        print('\nWIFX Voice Probe Agent\n'+('Installation terminée.' if created else 'Mise à jour vérifiée.'))
        print('Version : '+manifest['version']+'\nÉtat : ACTIF\nController : '+cfg['controller_url'])
        if getattr(self,'launcher',None):print('Gestion : sudo '+self.launcher)
        print('Interface : '+scheme+'://'+('127.0.0.1' if cfg.get('bind')=='auto' else cfg.get('bind','127.0.0.1'))+':'+str(cfg.get('port',18441)))
        if created and self.password and not self.args.non_interactive:
            with open('/dev/tty','w') as terminal:
                terminal.write('\nUtilisateur : admin\nMot de passe : '+self.password+'\nConservez ces identifiants ; ce mot de passe ne sera pas réaffiché.\n');terminal.flush()
        elif created:print('Utilisateur : admin ; mot de passe fourni par le fichier privé opérateur.')
        print('Identité : '+str(status.get('id'))+' ; comptes enregistrés : '+str(sum(bool(a.get('registration_active')) for a in status.get('accounts',[]))))

    def report_status(self):
        status=self.read_status();running=self.backend.status()
        if status is None:
            print('État : '+('ACTIF, télémétrie privée absente/périmée (Agent historique)' if running else 'INACTIF'))
            if self.cfg.exists():print('Identité : '+str(private_json(self.cfg).get('id')))
            return 'STATUS_OK'
        fields={'version':'Version Agent','pjsip_version':'Version PJSIP','os':'Système','architecture':'Architecture','id':'Identité','controller_connected':'Controller connecté','wss_connected':'WSS connecté','active_calls':'Appels actifs','last_error':'Dernière erreur'}
        for key,label in fields.items():print(label+' : '+str(status.get(key)))
        accounts=status.get('accounts',[])
        print('Service : '+('ACTIF' if running else 'INACTIF')+'\nComptes SIP : '+str(len(accounts))+' ; enregistrés : '+str(sum(a.get('registration_active') is True and a.get('registration_code')==200 for a in accounts)))
        cfg=private_json(self.cfg);print('Interface : '+('https' if cfg.get('tls_cert') else 'http')+'://'+('127.0.0.1' if cfg.get('bind')=='auto' else cfg.get('bind','127.0.0.1'))+':'+str(cfg.get('port',18441)))
        print('Dernière mise à jour : '+str(self.settings.get('last_update','historique/non gérée')))
        if self.args.action=='diagnose':
            if self.args.backend=='docker':
                for remote in (True,False):
                    worker=DockerWorker(self,remote)
                    item=worker.inspect()
                    if item:
                        generation='conforme' if item['Image'] in self.settings['release']['docker']['image_ids'] else 'autre génération'
                        print(worker.role+' : '+('actif' if item['State']['Running'] else 'inactif')+', image '+generation)
            print('Stockage disponible : '+str(shutil.disk_usage(self.data).free)+' octets ; protocole maintenance : '+str(status.get('maintenance',{}).get('protocol','absent')))
            if self.settings.get('previous'):self.verify_backup(self.settings['previous']['backup']);print('Dernière sauvegarde : INTÈGRE')
        return 'STATUS_OK'

    def assert_legacy_rollback_reports(self, target):
        if target.get('version') not in ('0.9-003','0.9-004'):return
        path=self.data/'state.sqlite'
        if not path.exists():return
        need(not path.is_symlink(),'État SQLite symbolique : rollback refusé.')
        try:
            with sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True,timeout=2) as db:
                pending=db.execute("SELECT count(*) FROM reports WHERE payload LIKE '%\"incoming\"%'").fetchone()[0]
            need(pending==0,'Rapports entrants non synchronisés : conserver la version actuelle et réessayer après reconnexion au Controller.')
        except sqlite3.Error:
            raise Failure('État des rapports illisible : version actuelle conservée.') from None

    def assert_rollback_network_compatibility(self, target):
        cfg=private_json(self.cfg)
        if cfg.get('bind')!='auto' and 'management_allowed_networks' not in cfg:return
        version=re.fullmatch(r'0\.9-([0-9]{3})',str(target.get('version','')))
        need(version is not None and int(version.group(1))>=28,
             'Rollback refusé : la version cible ne prend pas en charge le bind automatique ou les ACL locales actuelles. Configuration et service conservés ; ne pas supprimer une restriction de sécurité pour forcer le retour.')

    def rollback(self):
        previous=self.settings.get('previous');need(previous and previous.get('backend'),'Aucune version précédente qualifiée disponible.')
        need(previous.get('release',{}).get('data_schema')==1 and self.settings['release'].get('rollback_compatible') is True,
             'Retour de schéma non qualifié ; aucune restauration destructive.')
        self.assert_rollback_network_compatibility(previous['release'])
        self.verify_backup(previous['backup']);self.previous=self.backend.capture();proof=self.persistent_proof()
        current=self.settings['release'];expected=self.expected_accounts()
        state={'phase':'prepared','settings_before':json.loads(json.dumps(self.settings)),'previous':self.previous,'target':previous['release'],'operation':'rollback'}
        atomic(self.state_path,state)
        try:
            self.stop_if_idle(current,lambda:self.assert_legacy_rollback_reports(previous['release']))
            state['phase']='stopped';atomic(self.state_path,state)
            backup=self.backup();state.update({'phase':'backed_up','backup':str(backup)});atomic(self.state_path,state)
            started=time.time();self.backend.restore(previous['backend']);state['phase']='started';atomic(self.state_path,state)
            self.verify(previous['release'],expected,minimum_sample=started)
            need(self.persistent_proof()==proof,'Données modifiées pendant le rollback ; reprise suspendue.')
            if current.get('sequence') == self.settings.get('sequence'):
                self.settings.setdefault('accepted_catalog_sha256', catalog_fingerprint(current))
            self.settings['release']=previous['release'];self.settings['previous']=None
            self.settings['last_update']=dt.datetime.now(dt.timezone.utc).isoformat();atomic(self.settings_path,self.settings)
            state['phase']='rollback_success';atomic(self.state_path,state)
        except BaseException:
            if self.frozen:self.backend.thaw(self.frozen);self.frozen=None
            if state['phase'] in ('stopped','backed_up','started'):
                self.stop_recovery_target(state)
                self.backend.restore(self.previous);self.verify(current,expected)
                state['phase']='rollback_failed_current_restored';atomic(self.state_path,state)
            raise
        finally:(self.data/'.update-request.json').unlink(missing_ok=True)
        print('ROLLBACK VÉRIFIÉ : binaires précédents actifs ; identité, configuration et historique conservés.')
        return 'VERIFIED_SUCCESS'

    def recover(self):
        if not self.state_path.exists():return
        state=private_json(self.state_path)
        if state.get('phase') in ('prepared','stopped','backed_up','started'):
            if not state.get('previous'):
                self.stop_recovery_target(state)
                (self.data/'.update-request.json').unlink(missing_ok=True)
                if self.args.backend=='docker':self.backend.remove_network()
                if 'settings_before' in state:
                    self.settings=state['settings_before']
                    if self.settings:atomic(self.settings_path,self.settings)
                    else:self.settings_path.unlink(missing_ok=True)
                state['phase']='recovered_initial';atomic(self.state_path,state)
                print('Installation initiale interrompue : identité conservée ; le mot de passe initial non remis devra être réinitialisé explicitement.')
                return
            if state.get('backup'):self.verify_backup(state['backup'])
            if state.get('phase')=='prepared' and state['previous'].get('was_running',True):
                if not self.backend.status():self.backend.restore(state['previous'])
            if state.get('phase') in ('stopped','backed_up','started'):
                self.stop_recovery_target(state)
                if state.get('operation')=='configure' and state.get('backup'):
                    owner=self.cfg.stat()
                    with tarfile.open(Path(state['backup'])/'persistent.tar.gz') as archive:
                        old_config=json.load(archive.extractfile('config.json'))
                    atomic(self.cfg,old_config);os.chown(self.cfg,owner.st_uid,owner.st_gid)
                restarted_after=time.time()
                self.backend.restore(state['previous'])
                if 'settings_before' in state:
                    self.settings=state['settings_before']
                    if self.settings:atomic(self.settings_path,self.settings)
                    else:self.settings_path.unlink(missing_ok=True)
                prior_release=self.settings.get('release')
                if prior_release and state['previous'].get('was_running',True):
                    # systemctl start returns before the Agent publishes its first status.
                    # Never classify this startup interval as an unknown legacy Agent.
                    self.verify(prior_release,state.get('expected_accounts',0),minimum_sample=restarted_after,network_profile=False)
                state['phase']='recovered_previous';atomic(self.state_path,state)
                print('Interruption détectée : version précédente vérifiée avant nouvelle tentative.')
            (self.data/'.update-request.json').unlink(missing_ok=True)

    def configuration(self, reset_password=False):
        need(self.settings.get('release') and self.cfg.exists(),'Instance gérée requise ; effectuer d’abord l’installation/reprise qualifiée.')
        old=private_json(self.cfg);updated=json.loads(json.dumps(old));password=None
        if reset_password:
            if self.args.password_file:
                p=Path(self.args.password_file);info=p.lstat()
                need(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077,'Fichier de mot de passe privé requis.')
                password=p.read_text().rstrip('\r\n')
            else:
                need(not self.args.non_interactive,'Réinitialisation non interactive : fournir --password-file.')
                try:
                    with open('/dev/tty','w'):pass
                except OSError:raise Failure('Terminal interactif requis pour remettre le nouveau mot de passe.') from None
                password=''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789') for _ in range(28))
            need(16<=len(password)<=200,'Mot de passe de 16 à 200 caractères requis.')
            import hashlib
            salt=secrets.token_bytes(16);h=hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)
            updated['local_password_hash']='scrypt$16384$8$1$'+salt.hex()+'$'+h.hex();updated.pop('local_password',None)
        else:
            need(any(x is not None for x in [self.args.controller,self.args.name,self.args.bind]) or bool({'--port','--sip-port','--rtp-base-port'}&self.args.provided),
                 'Préciser --name, --controller, --bind ou les ports à modifier.')
            if self.args.name is not None:updated['name']=self.args.name
            if self.args.controller and https_url(self.args.controller)!=old.get('controller_url'):
                url=https_url(self.args.controller);updated.update({'controller_url':url,'wss_url':'wss://'+urllib.parse.urlsplit(url).netloc+'/ws','token':'','adoption_state':'unconfigured'})
                updated.pop('credential_ack_pending',None);updated.pop('metadata_authority',None)
            if self.args.bind:
                if self.args.bind != 'auto':
                    ip=ipaddress.ip_address(self.args.bind)
                    need(ip.version==4 and not ip.is_unspecified and (ip.is_private or ip.is_loopback),'Adresse administrative privée IPv4 ou loopback requise.')
                updated['bind']=self.args.bind
            for option,key in [('--port','port'),('--sip-port','sip_port'),('--rtp-base-port','rtp_base_port')]:
                if option in self.args.provided:
                    value=getattr(self.args,key);need(value and 1024<=value<=(62000 if key=='rtp_base_port' else 65535),'Port hors limites.');updated[key]=value
        self.previous=self.backend.capture();need(self.previous,'Service Agent existant requis.')
        same_controller=updated.get('controller_url')==old.get('controller_url')
        expected=self.expected_accounts() if same_controller else 0
        state={'phase':'prepared','previous':self.previous,'settings_before':json.loads(json.dumps(self.settings)),
               'operation':'configure','expected_accounts':expected}
        atomic(self.state_path,state);owner=self.cfg.stat()
        try:
            self.stop_if_idle(self.settings['release'])
            state['phase']='stopped';atomic(self.state_path,state)
            backup=self.backup();state.update({'phase':'backed_up','backup':str(backup)});atomic(self.state_path,state)
            atomic(self.cfg,updated);os.chown(self.cfg,owner.st_uid,owner.st_gid)
            started=time.time();self.backend.start(self.previous['release'] if self.args.backend=='native' else self.previous)
            state['phase']='started';atomic(self.state_path,state)
            self.verify(self.settings['release'],expected,minimum_sample=started)
            state['phase']='configuration_success';atomic(self.state_path,state)
        except BaseException:
            if self.frozen:self.backend.thaw(self.frozen);self.frozen=None
            if state['phase'] in ('stopped','backed_up','started'):
                self.stop_if_idle(self.settings['release']);atomic(self.cfg,old);os.chown(self.cfg,owner.st_uid,owner.st_gid)
                restarted_after=time.time();self.backend.restore(self.previous)
                # A network outage can outlive the first health check. Reuse
                # the count verified before stopping the same installation.
                self.verify(self.settings['release'],expected if same_controller else self.expected_accounts(),minimum_sample=restarted_after)
                state['phase']='configuration_failed_previous_restored';atomic(self.state_path,state)
            raise
        finally:(self.data/'.update-request.json').unlink(missing_ok=True)
        if password and not self.args.non_interactive:
            with open('/dev/tty','w') as terminal:terminal.write('Utilisateur : admin\nNouveau mot de passe : '+password+'\n');terminal.flush()
        print(('Mot de passe réinitialisé' if reset_password else 'Configuration appliquée')+' ; identité conservée, sauvegarde privée vérifiée.')
        return 'VERIFIED_SUCCESS'

    def schedule(self, enable):
        need(self.settings.get('release'),'Installation gérée requise avant de planifier les mises à jour.')
        need(re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',self.args.at),'Heure UTC au format HH:MM requise.')
        name='voiceprobe-agent-update'+('' if self.args.instance=='default' else '-'+self.args.instance)
        if self.args.backend=='native':
            timer=Path('/etc/systemd/system')/(name+'.timer');service=Path('/etc/systemd/system')/(name+'.service')
            if enable:
                for unit in (timer,service):
                    need(not unit.is_symlink() and (not unit.exists() or unit.is_file() and 'WIFX Voice Probe' in unit.read_text()),'Unité de planification homonyme inconnue ; aucune substitution.')
                service.write_text('[Unit]\nDescription=WIFX Voice Probe scheduled Agent update\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/voiceprobe-agent-native update --strict --scheduled --instance '+self.args.instance+'\n')
                timer.write_text('[Unit]\nDescription=WIFX Voice Probe Agent update timer\n[Timer]\nOnCalendar=*-*-* '+self.args.at+':00 UTC\nPersistent=false\n[Install]\nWantedBy=timers.target\n')
                service.chmod(0o644);timer.chmod(0o644);command(['systemctl','daemon-reload']);command(['systemctl','enable','--now',name+'.timer'])
            elif timer.exists():
                need('WIFX Voice Probe' in timer.read_text(),'Timer homonyme inconnu ; aucune modification.')
                command(['systemctl','disable','--now',name+'.timer'])
        else:
            engine=self.backend.engine;worker=DockerWorker(self,False)
            current=worker.inspect()
            if enable:
                declaration=self.settings['release']['docker']
                image=engine.call('GET','/images/'+urllib.parse.quote(declaration['reference'],safe='')+'/json')
                need(image and image['Id'] in declaration['image_ids'],'Image de gestion locale manquante ; aucun pull implicite.')
            if current:
                if current['State']['Running']:engine.call('POST','/containers/'+current['Id']+'/stop?t=30')
                engine.call('DELETE','/containers/'+current['Id']+'?v=false&force=false')
            if enable:worker.create(image['Id'],self.args.at)
        atomic(self.code/'schedule.json',{'enabled':enable,'at_utc':self.args.at})
        print('Mises à jour planifiées '+('ACTIVÉES à '+self.args.at+' UTC' if enable else 'DÉSACTIVÉES')+' ; aucun autre service modifié.')
        return 'STATUS_OK'

    def watch(self):
        need(self.args.backend=='docker' and self.settings.get('release'),'Planificateur Docker réservé aux instances déjà installées.')
        while True:
            try:plan=private_json(self.code/'schedule.json')
            except OSError:time.sleep(10);continue
            if not plan.get('enabled'):return 'STATUS_OK'
            now=dt.datetime.now(dt.timezone.utc);day=now.strftime('%Y-%m-%d')
            if now.strftime('%H:%M')==plan['at_utc'] and plan.get('last_day')!=day:
                plan['last_day']=day;atomic(self.code/'schedule.json',plan)
                result=subprocess.run([sys.executable,str(self.code/'admin/manage.py'),'update','--strict','--scheduled','--backend','docker','--instance',self.args.instance,'--data-root',self.args.data_root])
                print('Résultat mise à jour planifiée : '+str(result.returncode),flush=True)
            time.sleep(15)

    def remote_result(self, request, state, error_code=None):
        result={'id':request['id'],'state':state,'target_version':request['target_version'],'stage':self.stage,'updated_at':time.time()}
        if error_code:result['error_code']=error_code
        if state=='updater_verified':result['installed_version']=(self.read_status() or {}).get('version')
        folder=self.code/'remote-operations';safe_directory(folder,create=True)
        atomic(folder/(request['id']+'.json'),result)
        atomic(self.data/'.remote-update-result.json',result,0o644)
        return result

    def remote_apply(self):
        path=self.data/'.remote-update-request.json'
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd) as stream:
            info=os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and not info.st_mode&0o077 and info.st_size<=4096,'Requête locale non sûre.')
            request=json.load(stream)
        need(isinstance(request,dict) and set(request)=={'kind','id','target_version','created_at','expires'} and request['kind']=='UPDATE_AGENT','Action de maintenance inconnue.')
        need(isinstance(request['id'],str) and str(uuid.UUID(request['id']))==request['id'] and isinstance(request['target_version'],str) and re.fullmatch(r'0\.9-\d{3}',request['target_version']),'Version ou identifiant de maintenance invalide.')
        journal=self.code/'remote-operations'/(request['id']+'.json')
        previous=private_json(journal) if journal.exists() else {}
        need(not previous or previous['target_version']==request['target_version'],'Identifiant réutilisé pour une autre version.')
        resumable=previous.get('state')=='running'
        if previous.get('state') in ('updater_verified','failed'):
            atomic(self.data/'.remote-update-result.json',previous,0o644)
            if path.lstat().st_ino==info.st_ino:path.unlink()
            return 'STATUS_OK'
        self.remote_operation=request
        self.remote_result(request,'running');self.args.requested_version=request['target_version']
        try:
            need(resumable or type(request['expires']) in (int,float) and time.time()<request['expires']<=time.time()+600 and type(request['created_at']) in (int,float) and time.time()-600<=request['created_at']<=time.time()+30,'Requête de maintenance expirée.')
            self.recover();result=self.update()
            need(result=='VERIFIED_SUCCESS' and (self.read_status() or {}).get('version')==request['target_version'],'Version finale non vérifiée.')
            self.remote_result(request,'updater_verified')
        except (Failure,OSError,ValueError,KeyError,subprocess.SubprocessError) as rejected:
            self.stage = str(rejected)[:200] if isinstance(rejected,Failure) else 'Erreur locale contrôlée : '+type(rejected).__name__
            self.remote_result(request,'failed','OFFICIAL_UPDATER_CONTROLLED_FAILURE');raise
        finally:
            try:
                if path.lstat().st_ino==info.st_ino:path.unlink()
            except FileNotFoundError:pass
        return result

    def remote_enable(self):
        need(self.settings.get('release') and self.cfg.is_file(),'Installation gérée requise avant activation distante.')
        need(self.code.stat().st_uid==0 and not self.code.stat().st_mode&0o022 and self.settings_path.stat().st_uid==0,'Gestionnaire et configuration root non modifiables par l’Agent requis.')
        if self.args.backend=='native':
            name='voiceprobe-agent-remote-update';service=Path('/etc/systemd/system')/(name+'.service');path=Path('/etc/systemd/system')/(name+'.path')
            for unit in [service,path]:need(not unit.is_symlink() and (not unit.exists() or 'WIFX Voice Probe remote' in unit.read_text()),'Unité homonyme étrangère.')
            service.write_text('[Unit]\nDescription=WIFX Voice Probe remote update\nStartLimitIntervalSec=60\nStartLimitBurst=3\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 '+str(self.code/'admin/manage.py')+' remote-apply --strict --backend native\nTimeoutStartSec=1800\nUMask=0077\n')
            path.write_text('[Unit]\nDescription=WIFX Voice Probe remote request\n[Path]\nPathExists='+str(self.data/'.remote-update-request.json')+'\nUnit='+name+'.service\n[Install]\nWantedBy=multi-user.target\n')
            service.chmod(0o644);path.chmod(0o644);command(['systemctl','daemon-reload']);command(['systemctl','enable','--now',name+'.path'])
        else:
            worker=DockerWorker(self,True)
            current=worker.inspect()
            if current:
                if not current['State']['Running']:
                    need(worker.engine.call('POST','/containers/'+current['Id']+'/start') is not None,
                         'Relais de maintenance Docker absent.')
            else:
                image=self.backend.capture()['local_image_id']
                need(image in self.settings['release']['docker']['image_ids'],'Image de gestion non qualifiée.')
                worker.create(image)
        atomic(self.data/'.remote-update-enabled.json',{'protocol':1,'backend':self.args.backend},0o644)
        print('Maintenance distante activée : uniquement les distributions signées du canal déjà configuré.')
        return 'STATUS_OK'

    def refresh_workers(self):
        if self.args.backend!='docker' or not self.settings.get('previous'):return
        prior=self.settings['previous']
        previous=prior['backend'].get('local_image_id')
        try:
            active=self.backend.inspect()
            need(active and active['State']['Running']
                 and active['Image'] in self.settings['release']['docker']['image_ids']
                 and previous in prior.get('release',{}).get('docker',{}).get('image_ids',[]),
                 'Origine des auxiliaires différente de la transition vérifiée.')
            for remote in (True,False):
                DockerWorker(self,remote).refresh(previous,active['Image'])
        except (Failure,OSError,ValueError,KeyError,TypeError):
            # Never roll back a verified probe because a separate worker was
            # deliberately stopped or is outside the supported contract.
            print('Relève des auxiliaires Docker à contrôler avec diagnose. Aucun arrêt forcé.',flush=True)

    def remote_watch(self):
        need(self.args.backend=='docker','Worker réservé aux instances Docker gérées.')
        while True:
            if (self.data/'.remote-update-request.json').exists():
                subprocess.run([sys.executable,str(self.code/'admin/manage.py'),'remote-apply','--strict','--backend','docker','--data-root',self.args.data_root,'--instance',self.args.instance],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            time.sleep(2)

    def execute(self):
        if self.args.action in ('watch','remote-watch') and os.environ.get('VP_WORKER_REPLACES'):
            need(self.args.backend=='docker','Relève réservée aux auxiliaires Docker.')
            DockerWorker(self,self.args.action=='remote-watch').take_over(os.environ['VP_WORKER_REPLACES'])
        if self.args.action=='watch':return self.watch()
        if self.args.action=='remote-watch':return self.remote_watch()
        if self.args.action in ('status','diagnose'):return self.report_status()
        if self.args.action=='version':
            status=self.read_status() or {}
            print('Installateur : '+INSTALLER_VERSION+'\nAgent : '+str(status.get('version','indisponible'))+'\nPJSIP : '+str(status.get('pjsip_version','indisponible')))
            return 'STATUS_OK'
        if self.args.check:return self.update()
        safe_directory(self.code,create=True)
        if self.args.backend=='native':self.code.chmod(0o755)
        with (self.code/'management.lock').open('a') as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise Failure('Autre opération Agent en cours ; aucune action concurrente.') from None
            if self.args.action=='enable-remote-update':return self.remote_enable()
            if self.args.action=='update-manager':return self.update_manager()
            if self.args.action=='remote-apply':return self.remote_apply()
            if self.args.action=='enable-schedule':return self.schedule(True)
            if self.args.action=='disable-schedule':return self.schedule(False)
            if self.args.action in ('configure','reset-password'):
                self.recover();return self.configuration(self.args.action=='reset-password')
            if self.args.action=='rollback':
                self.recover();return self.rollback()
            if not self.args.check:self.recover()
            return self.update()


class Parser(argparse.ArgumentParser):
    def error(self,message):raise Failure('Arguments invalides ; utiliser voiceprobe-agent help. Valeurs omises.')


def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv);strict='--strict' in args
    parser=Parser(description=__doc__)
    parser.add_argument('action',choices=['install','update','update-manager','status','diagnose','rollback','version','help','configure','reset-password','enable-schedule','disable-schedule','watch','enable-remote-update','remote-apply','remote-watch'],nargs='?',default='help')
    parser.add_argument('--backend',choices=['native','docker'],default='native')
    parser.add_argument('--instance',default='default');parser.add_argument('--data-root',default='/var/lib/voiceprobe-agent')
    parser.add_argument('--strict',action='store_true');parser.add_argument('--check',action='store_true')
    parser.add_argument('--source');parser.add_argument('--key');parser.add_argument('--ca-file');parser.add_argument('--controller-ca')
    parser.add_argument('--controller');parser.add_argument('--name');parser.add_argument('--bind')
    parser.add_argument('--port',type=int,default=18441);parser.add_argument('--sip-port',type=int,default=5060);parser.add_argument('--rtp-base-port',type=int)
    parser.add_argument('--timeout',type=int,default=90);parser.add_argument('--drain-timeout',type=int,default=330)
    parser.add_argument('--reset-initial-password',action='store_true')
    parser.add_argument('--at',default='02:00')
    parser.add_argument('--scheduled',action='store_true');parser.add_argument('--non-interactive',action='store_true');parser.add_argument('--password-file')
    manager=None
    try:
        parsed=parser.parse_args(args)
        parsed.provided={v.split('=',1)[0] for v in args if v.startswith('--')}
        if parsed.action=='help':parser.print_help();return 0
        need(5<=parsed.timeout<=600 and 1<=parsed.drain_timeout<=900,'Délais hors limites.')
        os.umask(0o077);manager=Manager(parsed);result=manager.execute()
        print('VOICEPROBE_AGENT_RESULT='+result)
        return 0
    except (KeyboardInterrupt,EOFError):message='Interruption contrôlée ; relancer la même commande pour reprendre.'
    except Failure as error:message=str(error)
    except Exception as error:
        import traceback
        frames=traceback.extract_tb(error.__traceback__)
        frame=next((x.name for x in reversed(frames) if Path(x.filename).name=='manage.py'),'execute')
        code='VP-LOCAL-'+type(error).__name__+'-'+re.sub('[^A-Za-z0-9_]','',frame)
        message='Échec local contrôlé ; fichiers, droits, état ou contrat non conforme. Repère : '+code+'. Valeurs sensibles omises.'
    print('ÉCHEC CONTRÔLÉ — étape : '+(manager.stage if manager else 'préparation')+'\n'+message,file=sys.stderr)
    print('VOICEPROBE_AGENT_RESULT=CONTROLLED_FAILURE',file=sys.stderr)
    return 1 if strict else 0


if __name__=='__main__':sys.exit(main())
