"""Reproduce Alpine inputs from the actual Agent image, without executing APKBUILD."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import urllib.parse


def installed(raw):
    """Read source coordinates from APK's installed database, never from image tags."""
    result = []
    packages = set()
    for entry in raw.strip().split('\n\n'):
        values = {}
        for line in entry.splitlines():
            if line[:2] not in ('P:', 'V:', 'o:', 'c:', 'L:'):
                continue
            if line[0] in values:
                raise ValueError('Métadonnée APK ambiguë.')
            values[line[0]] = line[2:]
        if (not all(re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._+-]{0,100}', values.get(k, '')) for k in ('P', 'o'))
                or not re.fullmatch('[a-f0-9]{40}', values.get('c', ''))
                or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._+~-]{0,98}-r\d+', values.get('V', ''))
                or values['P'] in packages):
            raise ValueError('Inventaire APK absent, dupliqué ou incomplet.')
        packages.add(values['P'])
        result.append(dict(binary=values['P'], version=values['V'], source=values['o'],
                           source_version=values['V'], commit=values['c'], license=values.get('L')))
    if not {'alpine-release', 'python3', 'musl'} <= packages:
        raise ValueError('Agent Alpine non identifié.')
    return sorted(result, key=lambda row: row['binary'])


def parse_recipe(text, package, version):
    """Only simple declared versions and literal SHA512 inventories are supported."""
    def read(key):
        items = re.findall('^' + key + r'=(\S+)$', text, re.M)
        if key == 'pkgname' and items == ['gcc', '"$pkgname$_target"']:
            # Native GCC has no cross-compilation target suffix.
            return 'gcc'
        if len(items) != 1:
            raise ValueError('Version Alpine indéterminée pour ' + package)
        return items[0].strip('"')
    if read('pkgname') != package or read('pkgver') + '-r' + read('pkgrel') != version:
        raise ValueError('Version de la recette Alpine différente de l’image pour ' + package)
    blocks = re.findall(r'^sha512sums="([^"]*)"\s*$', text, re.M)
    if not blocks and package == 'alpine-base' and not re.search(r'^source[+]?=', text, re.M):
        return {}  # /etc/alpine-release and os-release are generated in the recipe.
    if len(blocks) != 1 or not blocks[0].strip():
        raise ValueError('Liste SHA512 Alpine absente ou ambiguë pour ' + package)
    hashes = {}
    for line in blocks[0].strip().splitlines():
        m = re.fullmatch(r'([a-f0-9]{128})\s+([a-zA-Z0-9_][a-zA-Z0-9_.+@~-]{0,219})', line)
        if not m or m[2] in hashes or m[2] in ('APKBUILD', 'receipt.json'):
            raise ValueError('Entrée SHA512 Alpine non vérifiable pour ' + package)
        hashes[m[2]] = m[1]
    return hashes


def coordinates(rows):
    packages = {}
    for row in rows:
        name = row['source']
        pin = row['source_version'], row['commit']
        if packages.setdefault(name, pin) != pin:
            raise ValueError('Versions Alpine multiples pour ' + name)
    release = next(row['version'] for row in rows if row['binary'] == 'alpine-release')
    branch = re.fullmatch(r'(\d+\.\d+)\.\d+-r\d+', release)
    if not branch:
        raise ValueError('Distribution Alpine indéterminée.')
    return branch[1], packages


def collect(rows, base, download):
    branch, packages = coordinates(rows)
    base.mkdir(parents=True, exist_ok=True)

    def package_sources(package):
        version, revision = packages[package]
        target = base / package
        target.mkdir(exist_ok=True)
        recipe = target / 'APKBUILD'
        for repository in ('main', 'community'):
            prefix = f'https://raw.githubusercontent.com/alpinelinux/aports/{revision}/{repository}/{package}/'
            data = download(prefix + 'APKBUILD', recipe, optional=True)
            if data is not None:
                break
        else:
            raise ValueError('Recette aports introuvable pour ' + package)
        hashes = parse_recipe(recipe.read_text(), package, version)
        files = []
        for filename, checksum in sorted(hashes.items()):
            escaped = urllib.parse.quote(filename, safe='@+')
            # Archives and upstream files use the versioned mirror. Local patches
            # are taken from the exact aports revision recorded in the image.
            mirror = f'https://distfiles.alpinelinux.org/distfiles/v{branch}/' + escaped
            locations = [prefix + escaped, mirror]
            if filename.endswith(('.tgz', '.tar.gz', '.xz', '.bz2', '.zip', '.zst')) or filename.startswith(('protocols-', 'services-', 'readline83-')):
                locations.reverse()
            for url in locations:
                result = download(url, target / filename, checksum, 'sha512', optional=True)
                if result is not None:
                    files.append({**result, 'sha512': checksum})
                    break
            else:
                raise ValueError('Source Alpine introuvable pour ' + package + '/' + filename)
        receipt = dict(source=package, version=version, commit=revision, recipe=data,
                       branch=branch, files=files, verified_sha512_entries=len(hashes))
        (target / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
        return receipt

    with ThreadPoolExecutor(max_workers=4) as pool:
        inventory = list(pool.map(package_sources, sorted(packages)))
    (base / 'installed.json').write_text(json.dumps(rows, indent=2) + '\n')
    return inventory


def verify_tree(rows, folder):
    """Offline cross-check of every installed source pin and its corresponding files."""
    branch, packages = coordinates(rows)
    count = 0
    for package, (version, revision) in packages.items():
        target = folder / package
        recipe = target / 'APKBUILD'
        receipt = json.loads((target / 'receipt.json').read_bytes())
        if (receipt.get('commit') != revision or receipt.get('version') != version
                or receipt.get('branch') != branch or receipt.get('source') != package
                or hashlib.sha256(recipe.read_bytes()).hexdigest() != receipt['recipe']['sha256']):
            raise ValueError('Révision ou recette Alpine incorrecte pour ' + package)
        hashes = parse_recipe(recipe.read_text(), package, version)
        entries = receipt['files']
        if (len(entries) != len(hashes)
                or {item['name']: item['sha512'] for item in entries} != hashes
                or {p.name for p in target.iterdir()} != set(hashes) | {'APKBUILD', 'receipt.json'}):
            raise ValueError('Inventaire des sources Alpine incomplet pour ' + package)
        for item in entries:
            path = target / item['name']
            with path.open('rb') as fp:
                if hashlib.file_digest(fp, 'sha512').hexdigest() != hashes[item['name']]:
                    raise ValueError('Source Alpine différente pour ' + package)
            count += 1
    if rows != json.loads((folder / 'installed.json').read_bytes()):
        raise ValueError('Inventaire Alpine différent de l’image finale.')
    return count
