"""Storage guard, stdlib only. No prune, volume deletion, stop or force removal."""
import argparse
import contextlib
import datetime
import fcntl
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
GIB = 1024 ** 3
LAB = 'voiceprobe-beta013-network-lab'
PROJECT = 'net.wifx.project'
LABEL = 'net.wifx.storage.'
ENV = 'VP_STORAGE_CAMPAIGN'
DOCKER = ['docker', '--host', 'unix:///var/run/docker.sock']
SENSITIVE = re.compile(r'(^|[-_.])(postgres|secrets?|identity|config|history|backup|signed|qualified|sources?)([-_.]|$)', re.I)
ID = re.compile(r'[a-f0-9]{32}')


class Refused(ValueError):
    pass


def safe_path(root, path):
    """Check components before resolve, so no symlink can disappear in normalization."""
    root = Path(root).absolute()
    if '..' in Path(path).parts:
        raise Refused('Composant parent refuse')
    path = Path(os.path.abspath(path))
    if not path.is_relative_to(root) or path == root:
        raise Refused('Chemin hors perimetre ou racine refusee')
    for p in [root, *reversed(path.parents), path]:
        if p.is_symlink():
            raise Refused('Lien symbolique refuse')
    if path.resolve() != path:
        raise Refused('Chemin non canonique')
    return path


def size(path):
    """Allocated bytes; no symlinks, other filesystems or file contents."""
    try:
        base = path.lstat()
    except FileNotFoundError:
        return 0
    if stat.S_ISLNK(base.st_mode):
        return 0
    total = base.st_blocks * 512
    if stat.S_ISDIR(base.st_mode):
        for folder, dirs, files in os.walk(path, followlinks=False):
            dirs[:] = [d for d in dirs if not (Path(folder)/d).is_symlink()
                       and (Path(folder)/d).stat().st_dev == base.st_dev
                       and not os.path.ismount(Path(folder)/d)]
            for name in [*dirs, *files]:
                try:
                    s = (Path(folder)/name).lstat()
                    if not stat.S_ISLNK(s.st_mode):
                        total += s.st_blocks * 512
                except FileNotFoundError:
                    pass
    return total


def identity(pid):
    try:
        raw = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
        if raw[0] == 'Z':
            return None
        return {'pid': int(pid), 'start': raw[19],
                'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
    except (OSError, IndexError):
        return None


def alive(token):
    return bool(token and identity(token.get('pid')) == token)


def process_uses(path):
    """Never print command lines. Private scratch cannot be opened by other users."""
    for proc in Path('/proc').iterdir():
        if not proc.name.isdigit() or int(proc.name) == os.getpid():
            continue
        try:
            args = (proc/'cmdline').read_bytes().replace(b'\0', b' ').decode(errors='replace')
            if str(path) in args:
                return True
            if proc.stat().st_uid != os.getuid():
                continue
            for link in [proc/'cwd', *(proc/'fd').iterdir()]:
                try:
                    target = Path(os.readlink(link))
                    if target == path or target.is_relative_to(path):
                        return True
                except FileNotFoundError:
                    pass
        except FileNotFoundError:
            continue
        except PermissionError:
            # A WSL interop zombie has already released its file descriptors.
            # Never infer this from a process name or an unreadable stat file.
            try:
                if (proc/'stat').read_text().rsplit(')', 1)[1].split()[0] == 'Z':
                    continue
            except FileNotFoundError:
                continue
            except (OSError, IndexError, UnicodeError):
                return True
            # WSL user-manager/PAM daemons are nondumpable and predate campaigns.
            # They do not execute qualification workloads; all other unknowns block.
            try:
                comm = (proc/'comm').read_text().strip()
            except OSError:
                return True
            if comm not in ('systemd', '(sd-pam)'):
                return True
    return False


class Maintenance:
    def __init__(self, root=ROOT, docker=None):
        self.root = Path(root).absolute()
        self.policy = json.loads((self.root/'infrastructure/storage-policy.json').read_text())
        p = self.policy
        for key in ('wsl_reserve_gib', 'windows_reserve_gib', 'max_workspace_gib', 'max_var_gib',
                    'automatic_cleanup_max_age_hours', 'growth_factor'):
            if not isinstance(p[key], (int, float)) or not math.isfinite(p[key]) or p[key] <= 0:
                raise Refused('Seuil de stockage invalide : '+key)
        if p['growth_factor'] < 1 or len(p['backup_versions']) > p['backup_limit']:
            raise Refused('Politique de retention/marge invalide')
        self.base = self.root/'var/storage-campaigns'
        self.docker = docker or self._docker

    def _docker(self, *args):
        try:
            result = subprocess.run([*DOCKER, *args], capture_output=True, text=True, timeout=45)
        except (OSError, subprocess.TimeoutExpired):
            raise Refused('Docker local indisponible (delai borne)') from None
        if result.returncode:
            raise Refused('Commande Docker refusee : '+args[0])
        return result.stdout.strip()

    def local(self):
        if os.environ.get('DOCKER_HOST') or os.environ.get('DOCKER_CONTEXT'):
            raise Refused('Overrides Docker refuses ; moteur Marc-Home local requis')
        endpoint = self.docker('context', 'inspect', '--format', '{{.Endpoints.docker.Host}}')
        if endpoint != 'unix:///var/run/docker.sock':
            raise Refused('Contexte Docker courant different du socket local autorise')
        info = json.loads(self.docker('info', '--format', '{{json .}}'))
        if info.get('Name') != 'docker-desktop' or info.get('OperatingSystem') != 'Docker Desktop':
            raise Refused('Docker Desktop Marc-Home requis')

    def inspect(self, kind):
        ids = self.docker(*({'container': ['ps', '-aq', '--no-trunc'],
                             'image': ['image', 'ls', '-aq', '--no-trunc']}[kind])).split()
        result = []
        ids = list(dict.fromkeys(ids))
        for offset in range(0, len(ids), 40):
            result.extend(json.loads(self.docker(kind, 'inspect', *ids[offset:offset+40])))
        return result

    def manifest(self, campaign):
        if not ID.fullmatch(campaign):
            raise Refused('Identifiant de campagne invalide')
        path = safe_path(self.root, self.base/campaign/'manifest.json')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as stream:
            if os.fstat(stream.fileno()).st_size > 1024*1024:
                raise Refused('Manifeste excessif')
            data = json.load(stream)
        if (data.get('project') != 'voiceprobe' or data.get('workspace') != str(self.root)
                or data.get('id') != campaign or data.get('schema') != 1):
            raise Refused('Propriete du manifeste non etablie')
        if (path.parent/'.keep').exists() or (self.base/'.keep').exists():
            data['keep'] = True
        return data

    def write_manifest(self, data):
        path = safe_path(self.root, self.base/data['id']/'manifest.json')
        tmp = safe_path(self.root, path.with_suffix('.'+uuid.uuid4().hex+'.new'))
        with tmp.open('x') as stream:
            json.dump(data, stream, indent=2)
            stream.write('\n')
        tmp.replace(path)

    def busy(self, data):
        if alive(data.get('owner')) or alive(data.get('child')):
            return True
        if data.get('pgid'):
            try:
                os.killpg(data['pgid'], 0)
                return True
            except ProcessLookupError:
                pass
            except PermissionError:
                return True
        return False

    @contextlib.contextmanager
    def lock(self):
        safe_path(self.root, self.base).mkdir(parents=True, exist_ok=True, mode=0o700)
        path = safe_path(self.root, self.base/'.lock')
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refused('Campagne ou nettoyage en cours ; aucune suppression') from None
            yield
        finally:
            os.close(fd)

    def snapshot(self):
        self.local()
        def free(path):
            try:
                return shutil.disk_usage(path).free
            except OSError:
                return None
        windows = free('/mnt/c') if os.path.ismount('/mnt/c') else None
        var = self.root/'var'
        dirs = [{'path': str(p.relative_to(self.root)), 'bytes': size(p), 'action': 'conserver'}
                for p in sorted(var.iterdir())] if var.exists() else []
        disks = []
        for folder, names, files in os.walk(var, followlinks=False):
            names[:] = [n for n in names if not (Path(folder)/n).is_symlink()
                        and not os.path.ismount(Path(folder)/n)]
            for name in files:
                p = Path(folder)/name
                if p.suffix.lower() in ('.raw', '.ext4', '.qcow2', '.vhdx'):
                    disks.append({'path': str(p.relative_to(self.root)), 'bytes': size(p), 'action': 'conserver'})
        try:
            builders = self.docker('buildx', 'inspect', 'default')
        except Refused:
            builders = 'Inventaire builders indisponible ; caches conserves'
        return {'wsl_free': free(self.root), 'windows_free': windows,
                'workspace_bytes': size(self.root), 'var_bytes': size(var),
                'docker': self.docker('system', 'df'), 'builders': builders,
                'buildkit': 'Tous caches conserves : propriete exclusive non demontree, aucun prune',
                'directories': dirs, 'vm_disks': disks,
                'volumes': 'Tous volumes conserves, y compris PostgreSQL et LAB beta013'}

    def capacity(self, before, required):
        if not math.isfinite(required) or required < 0:
            raise Refused('Estimation de croissance invalide')
        p = self.policy
        reasons = []
        for key, reserve in [('wsl_free', 'wsl_reserve_gib'), ('windows_free', 'windows_reserve_gib')]:
            if before[key] is None:
                reasons.append(key+' inconnu')
            elif before[key] < (required*p['growth_factor'] + p[reserve])*GIB:
                reasons.append(key+' insuffisant (croissance, marge et reserve)')
        for key, limit in [('workspace_bytes', 'max_workspace_gib'), ('var_bytes', 'max_var_gib')]:
            if before[key] + required*p['growth_factor']*GIB > p[limit]*GIB:
                reasons.append(key+' depasse le budget avec la croissance estimee')
        return reasons

    def growth_alerts(self, before, current, required):
        if required <= 0:
            return []
        budget = required*self.policy['growth_factor']*GIB
        return [key+' : croissance observee superieure au budget de campagne'
                for key in ('wsl_free', 'windows_free')
                if before.get(key) is not None and current.get(key) is not None
                and before[key]-current[key] > budget]

    def protection(self, info, kind):
        labels = info.get('Config', {}).get('Labels') or {}
        name = info.get('Name', '').lstrip('/')
        text = ' '.join([name, *labels.values(), *(info.get('RepoTags') or [])]).lower()
        if 'airclub' in text or 'voicecore' in text:
            return 'Autre projet protege'
        if name in {LAB, *self.policy['protected_containers']}:
            return 'LAB/environnement explicitement conserve'
        if any(labels.get(LABEL+k) == 'true' for k in ('keep', 'signed', 'qualified', 'delivery')):
            return 'Conservation explicite/livrable'
        if labels.get(PROJECT) != 'voiceprobe' or labels.get(LABEL+'workspace') != str(self.root):
            return 'Propriete exclusive Voice Probe non etablie'
        if labels.get(LABEL+'disposable') != 'true':
            return 'Caractere jetable non etabli'
        if SENSITIVE.search(name) or SENSITIVE.search(info.get('Config', {}).get('Image', '')):
            return 'Donnees/service sensible'
        version = labels.get('org.opencontainers.image.version')
        if version and version in [self.policy['qualified_version'], *self.policy['backup_versions'],
                                   *self.policy['protected_versions']]:
            return 'Version retenue par la politique'
        if kind == 'container':
            if info.get('State', {}).get('Status') not in ('created', 'exited', 'dead'):
                return 'Conteneur actif/en cours'
            if info.get('Mounts'):
                return 'Montage persistant ou partage : conservation'
        else:
            if info.get('RepoDigests') or info.get('RepoTags'):
                return 'Image taguee/publiee, retention manuelle requise'
            if info['Id'] in self.policy['protected_image_refs']:
                return 'Image explicitement protegee'
        return None

    def file_reason(self, data, containers):
        scratch = self.base/data['id']/'scratch'
        safe_path(self.root, scratch)
        if not scratch.exists():
            return 'Deja absent'
        if os.path.ismount(scratch):
            return 'Montage racine du scratch refuse'
        if data.get('scratch') != str(scratch) or (scratch.stat().st_ino != data.get('scratch_inode') or scratch.stat().st_dev != data.get('scratch_device')):
            return 'Identite du repertoire differente'
        for value in ['var/controller-beta013-lab', 'var/distribution', 'releases', *self.policy['protected_paths']]:
            protected = self.root/value
            if scratch == protected or scratch.is_relative_to(protected) or protected.is_relative_to(scratch):
                return 'Chemin protege'
        for c in containers:
            for mount in c.get('Mounts', []):
                source = Path(mount.get('Source', '/'))
                if source == scratch or source.is_relative_to(scratch) or scratch.is_relative_to(source):
                    return 'Reference par un montage Docker'
        if any((p/'.keep').exists() for p in [scratch, *scratch.parents] if p.is_relative_to(self.root)):
            return 'Marqueur de conservation'
        dev = scratch.stat().st_dev
        for folder, dirs, files in os.walk(scratch, followlinks=False):
            for name in [*dirs, *files]:
                path = Path(folder)/name
                s = path.lstat()
                if path.is_symlink() or s.st_dev != dev or os.path.ismount(path):
                    return 'Lien ou montage refuse'
                if name == '.keep' or SENSITIVE.search(name) or path.suffix.lower() in (
                        '.sig', '.key', '.pem', '.p12', '.pfx', '.sql', '.dump', '.sqlite', '.db', '.env'):
                    return 'Marqueur de conservation ou fichier sensible'
                if stat.S_ISREG(s.st_mode) and s.st_nlink != 1:
                    return 'Fichier partage par lien physique'
                if not stat.S_ISREG(s.st_mode) and not stat.S_ISDIR(s.st_mode):
                    return 'Fichier special refuse'
        if process_uses(scratch):
            return 'Processus actif ou acces processus indetermine'
        return None

    def plan(self, campaign=None):
        containers, images = self.inspect('container'), self.inspect('image')
        references = {c['Image'] for c in containers} | {i.get('Parent') for i in images}
        container_references = set()
        for c in containers:
            host = c.get('HostConfig', {})
            for value in [host.get('NetworkMode', ''), host.get('PidMode', ''), host.get('IpcMode', ''),
                          *(host.get('VolumesFrom') or []), *(host.get('Links') or [])]:
                container_references.add(value.removeprefix('container:').split(':')[0].lstrip('/'))
        records = []
        for kind, values in [('container', containers), ('image', images)]:
            for info in values:
                labels = info.get('Config', {}).get('Labels') or {}
                cid = labels.get(LABEL+'campaign', '')
                reason = self.protection(info, kind)
                if kind == 'container' and any(ref and (info['Id'].startswith(ref) or info.get('Name', '').lstrip('/') == ref) for ref in container_references):
                    reason = 'Conteneur reference par un autre conteneur'
                if kind == 'image' and info['Id'] in references:
                    reason = 'Image referencee par un conteneur (meme arrete) ou image enfant'
                if campaign and cid != campaign:
                    reason = reason or 'Hors campagne selectionnee'
                if not reason:
                    try:
                        data = self.manifest(cid)
                        if self.busy(data):
                            reason = 'Campagne/build/test encore actif'
                        elif {'kind': kind, 'id': info['Id']} not in data['resources']:
                            reason = 'Absent du manifeste de creation'
                        elif data.get('keep'):
                            reason = 'Campagne explicitement conservee'
                        elif time.time()-data['created'] > self.policy['automatic_cleanup_max_age_hours']*3600:
                            reason = 'Campagne ancienne : validation manuelle requise'
                    except (OSError, ValueError, KeyError):
                        reason = 'Manifeste absent ou ambigu'
                records.append({'kind': kind, 'id': info['Id'],
                                'name': info.get('Name', '').lstrip('/') or info['Id'],
                                'bytes': info.get('SizeRw', info.get('Size', 0)),
                                'action': 'conserver' if reason else 'supprimer',
                                'reason': reason or 'Jetable enregistre, inactif, propriete verifiee'})
        for folder in sorted(self.base.iterdir()) if self.base.exists() else []:
            if folder.name.startswith('.'):
                continue
            try:
                data = self.manifest(folder.name)
                reason = ('Hors campagne selectionnee' if campaign and campaign != folder.name else
                          'Campagne/build/test encore actif' if self.busy(data) else
                          'Campagne explicitement conservee' if data.get('keep') else
                          'Campagne ancienne : validation manuelle requise'
                          if time.time()-data['created'] > self.policy['automatic_cleanup_max_age_hours']*3600 else
                          self.file_reason(data, containers))
                path = self.base/folder.name/'scratch'
                records.append({'kind': 'files', 'id': folder.name, 'name': str(path), 'bytes': size(path),
                                'action': 'conserver' if reason else 'supprimer', 'reason': reason or 'Scratch jetable enregistre'})
            except (OSError, ValueError, KeyError):
                records.append({'kind': 'files', 'id': folder.name, 'name': str(folder), 'bytes': 0,
                                'action': 'conserver', 'reason': 'Manifeste/chemin ambigu'})
        return records

    def remove_scratch(self, campaign):
        """Anchor deletion with no-follow directory fds; rmtree is fd-safe on Linux."""
        if not shutil.rmtree.avoids_symlink_attacks:
            raise Refused('Suppression fd-safe indisponible')
        path = safe_path(self.root, self.base/campaign/'scratch')
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in path.parent.relative_to(self.root).parts:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = next_fd
            target = os.stat('scratch', dir_fd=fd, follow_symlinks=False)
            data = self.manifest(campaign)
            if (target.st_ino != data['scratch_inode'] or target.st_dev != data.get('scratch_device')
                    or os.path.ismount(path) or not stat.S_ISDIR(target.st_mode)):
                raise Refused('Identite de scratch modifiee')
            shutil.rmtree('scratch', dir_fd=fd)
        finally:
            os.close(fd)

    def clean(self, campaign, apply=False):
        if apply and not campaign:
            raise Refused('--apply exige --campaign ; aucune suppression globale')
        if campaign:
            self.manifest(campaign)
        records = self.plan(campaign)
        removed = []
        self.last_removed = removed
        if apply:
            for record in records:
                if record['action'] != 'supprimer':
                    continue
                fresh = next((r for r in self.plan(campaign)
                              if r['id'] == record['id'] and r['kind'] == record['kind']), None)
                if not fresh or fresh['action'] != 'supprimer':
                    continue
                if record['kind'] == 'files':
                    self.remove_scratch(record['id'])
                elif record['kind'] == 'container':
                    self.docker('container', 'rm', record['id'])
                else:
                    self.docker('image', 'rm', record['id'])
                removed.append(record)
                data = self.manifest(campaign)
                data.setdefault('deleted', []).append(record)
                self.write_manifest(data)
        return records, removed

    def register(self, kind, resource):
        cid = os.environ.get(ENV, '')
        data = self.manifest(cid)
        if not self.busy(data) or not ancestor(data['owner']['pid']):
            raise Refused('Enregistrement reserve a la campagne courante active')
        info = json.loads(self.docker(kind, 'inspect', resource))[0]
        labels = info.get('Config', {}).get('Labels') or {}
        expected = {PROJECT: 'voiceprobe', LABEL+'workspace': str(self.root),
                    LABEL+'campaign': cid, LABEL+'disposable': 'true'}
        if any(labels.get(k) != v for k, v in expected.items()):
            raise Refused('Labels de creation incomplets')
        created = datetime.datetime.fromisoformat(info['Created'].replace('Z', '+00:00')).timestamp()
        if created < data['created']:
            raise Refused('Ressource anterieure a la campagne : adoption refusee')
        resource = {'kind': kind, 'id': info['Id']}
        if resource not in data['resources']:
            data['resources'].append(resource)
            self.write_manifest(data)


def ancestor(pid):
    current = os.getpid()
    while current > 1:
        if current == pid:
            return True
        try:
            current = int(Path(f'/proc/{current}/stat').read_text().rsplit(')', 1)[1].split()[1])
        except (OSError, ValueError):
            break
    return False


def report(before, after, records=(), removed=(), alerts=(), campaign=None):
    return {'campaign': campaign, 'before': before, 'after': after, 'inventory': list(records),
            'removed': list(removed), 'alerts': list(alerts),
            'estimated_removed_bytes': sum(r['bytes'] for r in removed),
            'wsl_free_delta': after['wsl_free']-before['wsl_free'] if after['wsl_free'] is not None and before['wsl_free'] is not None else None,
            'windows_free_delta': after['windows_free']-before['windows_free'] if after['windows_free'] is not None and before['windows_free'] is not None else None,
            'physical_windows_reclaimed': 'Non attribuable automatiquement : delta Windows observe, aucune compaction VHDX',
            'protected': [LAB+' et volume/images dependantes', 'AirClub', 'VoiceCore', 'Tous volumes',
                          'Candidats signes, configurations, identites, historiques, sauvegardes',
                          'BuildKit partage/inconnu', 'Ressources actives ou non enregistrees']}


def gib(value):
    return 'INCONNU' if value is None else f'{value/GIB:.3f} Gio'


def emit(data, destination=None):
    for title, key in [('STOCKAGE AVANT', 'before'), ('STOCKAGE APRES', 'after')]:
        s = data[key]
        print(f"{title} : Windows libre {gib(s['windows_free'])} ; WSL libre {gib(s['wsl_free'])}")
        print(f"Workspace {gib(s['workspace_bytes'])} ; Voice Probe var {gib(s['var_bytes'])}")
        print('Docker :\n'+s['docker'])
    print('BuildKit : '+data['before']['buildkit'])
    print('Builders : '+data['before']['builders'])
    for row in data['before']['directories'] + data['before']['vm_disks']:
        print(f"CONSERVER {row['path']} : {gib(row['bytes'])}")
    for row in data['inventory']:
        print(f"{row['action'].upper()} {row['kind']} {row['name']} ({row['id']}) {gib(row['bytes'])} : {row['reason']}")
    print('NETTOYAGE : '+str(len(data['removed']))+' ressources supprimees ; estimation '+gib(data['estimated_removed_bytes']))
    print('ESPACE RECUPERE : delta libre WSL '+gib(data['wsl_free_delta'])+' ; Windows '+gib(data['windows_free_delta']))
    print(data['physical_windows_reclaimed'])
    print('RESSOURCES PROTEGEES : '+', '.join(data['protected']))
    for alert in data['alerts']:
        print('ALERTE : '+alert)
    if destination:
        destination = safe_path(ROOT, destination)
        if not destination.is_relative_to(ROOT/'var/storage-reports'):
            raise Refused('Rapport autorise uniquement dans var/storage-reports')
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with destination.open('x') as stream:
            json.dump(data, stream, indent=2)
            stream.write('\n')


def run_campaign(manager, command, required):
    if not command:
        raise Refused('Commande de campagne absente')
    with manager.lock():
        before = manager.snapshot()
        alerts = manager.capacity(before, required)
        if alerts:
            emit(report(before, before, alerts=alerts))
            return 2
        observed_before = {(r['kind'], r['id']) for r in manager.plan()}
        cid = uuid.uuid4().hex
        directory = safe_path(manager.root, manager.base/cid)
        directory.mkdir(mode=0o700)
        scratch = directory/'scratch'
        scratch.mkdir(mode=0o700)
        data = {'schema': 1, 'id': cid, 'project': 'voiceprobe', 'workspace': str(manager.root),
                'created': time.time(), 'owner': identity(os.getpid()), 'child': None,
                'status': 'running', 'resources': [], 'scratch': str(scratch),
                'scratch_inode': scratch.stat().st_ino, 'scratch_device': scratch.stat().st_dev}
        manager.write_manifest(data)
        env = {**os.environ, ENV: cid, 'VP_STORAGE_SCRATCH': str(scratch), 'TMPDIR': str(scratch)}
        proc = None
        code = 1
        old_handler = signal.getsignal(signal.SIGTERM)
        def interrupt(signum, frame):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, interrupt)
        try:
            proc = subprocess.Popen(command, env=env, start_new_session=True)
            data['child'] = identity(proc.pid)
            data['pgid'] = proc.pid
            manager.write_manifest(data)
            while True:
                try:
                    code = proc.wait(timeout=30)
                    break
                except subprocess.TimeoutExpired:
                    current = manager.snapshot()
                    warnings = manager.capacity(current, 0) + manager.growth_alerts(before, current, required)
                    if warnings:
                        alerts.extend(warnings)
                        raise KeyboardInterrupt
                    print('Controle stockage en cours : WSL '+gib(current['wsl_free'])+' ; Windows '+gib(current['windows_free']), flush=True)
        except (KeyboardInterrupt, Refused, OSError, ValueError, KeyError):
            code = 130
            if proc and proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
        finally:
            signal.signal(signal.SIGTERM, old_handler)
            data = manager.manifest(cid)
            data.update(status='finished' if code == 0 else 'failed', owner=None, exit_code=code)
            manager.write_manifest(data)
            records, removed = [], []
            try:
                records, removed = manager.clean(cid, apply=True)
            except (Refused, OSError):
                removed = getattr(manager, 'last_removed', [])
                alerts.append('Nettoyage incomplet ; ressources conservees, relancer inventory/--campaign '+cid)
                if code == 0:
                    code = 3
            try:
                after = manager.snapshot()
                alerts.extend(manager.capacity(after, 0))
                growth = manager.growth_alerts(before, after, required)
                alerts.extend(growth)
                if growth and code == 0:
                    code = 2
            except (Refused, OSError, ValueError, KeyError):
                after = {**before, 'wsl_free': None, 'windows_free': None, 'docker': 'INCONNU apres campagne'}
                alerts.append('Mesure finale indisponible ; nettoyage a reexaminer')
            if scratch.exists():
                alerts.append('Scratch conserve : verifier les protections/processus avant nouvelle campagne : '+cid)
            remaining = [r for r in records if r['action'] == 'conserver' and any(x['id'] == r['id'] for x in data['resources'])]
            if remaining:
                alerts.append(str(len(remaining))+' ressources de campagne conservees : revue requise')
            report_path = manager.root/'var/storage-reports'/(cid+'.json')
            result = report(before, after, records, removed, alerts, cid)
            result['created'] = data['resources'] + [{'kind': 'files', 'path': str(scratch)}]
            try:
                result['observed_new_docker_resources'] = [r for r in manager.plan()
                    if r['kind'] in ('container', 'image') and (r['kind'], r['id']) not in observed_before]
                if result['observed_new_docker_resources']:
                    alerts.append(str(len(result['observed_new_docker_resources']))+' nouvelles ressources Docker observees ; propriete a verifier avant nettoyage')
                    result['alerts'] = alerts
            except (Refused, OSError, ValueError, KeyError):
                result['alerts'].append('Inventaire final des nouvelles ressources Docker indisponible')
            result['exit_code'] = code
            emit(result, report_path)
        return code if code >= 0 else 128-code


def guard(required_gib=10):
    """Official Python entrypoints re-execute through the guard, including failures."""
    if '--help' in sys.argv or '-h' in sys.argv:
        return
    manager = Maintenance()
    campaign = os.environ.get(ENV)
    if campaign:
        data = manager.manifest(campaign)
        if not alive(data.get('owner')) or not ancestor(data['owner']['pid']):
            raise Refused('Campagne heritee invalide')
        return
    raise SystemExit(run_campaign(manager, [sys.executable, *sys.argv], required_gib))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', default='inventory', choices=['inventory', 'preflight', 'run', 'register'])
    parser.add_argument('--required-gib', type=float, default=10)
    parser.add_argument('--campaign')
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--report', type=Path)
    argv = list(sys.argv[1:] if argv is None else argv)
    command = []
    if '--' in argv:
        split = argv.index('--')
        command, argv = argv[split+1:], argv[:split]
    args = parser.parse_args(argv)
    try:
        if args.report:
            target = safe_path(ROOT, args.report)
            if not target.is_relative_to(ROOT/'var/storage-reports') or target.exists():
                raise Refused('Destination de rapport refusee avant toute operation')
        manager = Maintenance()
        manager.local()
        if args.action == 'run':
            if args.apply or args.campaign:
                raise Refused('Options de nettoyage incompatibles avec run')
            return run_campaign(manager, command, args.required_gib)
        if args.action == 'register':
            if len(command) != 2 or command[0] not in ('container', 'image'):
                raise Refused('register -- {container|image} IDENTIFIANT')
            manager.register(*command)
            return 0
        if args.action == 'preflight' and args.apply:
            raise Refused('preflight ne supprime rien')
        before = manager.snapshot()
        alerts = manager.capacity(before, args.required_gib) if args.action == 'preflight' else []
        failed = False
        if args.apply:
            with manager.lock():
                try:
                    records, removed = manager.clean(args.campaign, True)
                except (Refused, OSError):
                    records, removed = [], getattr(manager, 'last_removed', [])
                    alerts.append('Nettoyage partiel ; journal du manifeste conserve')
                    failed = True
        else:
            records, removed = manager.clean(args.campaign)
        try:
            after = manager.snapshot() if args.apply else before
        except (Refused, OSError, ValueError, KeyError):
            after = {**before, 'wsl_free': None, 'windows_free': None, 'docker': 'INCONNU'}
            alerts.append('Mesure finale indisponible')
            failed = True
        emit(report(before, after, records, removed, alerts, args.campaign), args.report)
        return 3 if failed else 2 if alerts else 0
    except Refused as error:
        print('Maintenance refusee : '+str(error), file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError):
        print('Maintenance refusee : capacite, propriete, chemin ou etat indetermine. Aucune suppression globale.', file=sys.stderr)
        return 2
