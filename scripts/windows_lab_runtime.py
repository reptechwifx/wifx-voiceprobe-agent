"""Prepare a disposable CPython 3.14.11 AMD64 LAB runtime without changing an installed SDK."""
import argparse
import hashlib
import os
from pathlib import Path, PureWindowsPath
import shutil
import tempfile


# sqlite3.dll is built with build-sqlite-windows.sh from the official amalgamation.
SQLITE_PSF_SHA256 = 'c39b0d6e555064a36fe84a1584c770fd06aca67b754bf37747a20b2df26f602e'
PYTHON_EXE = 'fc50e7da042c5afdf66de615ddeb8aeea12bbfe098edd81b82340dbd9d8d0da6'
REQUIRED = {
    'python314.dll': 'b197419fe856549a3615d2040de386aca089b8c4a76905079dd2fed2bad528b4',
    'sqlite3.dll': 'a4b2a411ee4365431310dd31dc3ec01b3c4d0c1a9f8e4ba6c844b1babf1345fa',
    'libssl-3.dll': 'bb341d208efc9bd568ee39200c7fe590057a4ffc08f1553978e11cd740e0caa9',
    'libcrypto-3.dll': '2e9c9fc7863e9eeb8bc5a75b6e149425fe89e55bd6215928daeedba495baa01a',
    'libffi-8.dll': 'eff52743773eb550fcc6ce3efc37c85724502233b6b002a35496d828bd7b280a',
}


def check_members(members):
    """Verify the actual embedded DLLs and refuse ambiguous or nested copies."""
    if not isinstance(members, list) or any(not isinstance(m, dict) for m in members):
        raise ValueError('Inventaire des bibliothèques Windows obligatoire.')
    seen = set()
    for row in members:
        name = str(row.get('name', '')).casefold()
        base = PureWindowsPath(name).name
        if base in REQUIRED:
            if name != base or base in seen or row.get('sha256') != REQUIRED[base]:
                raise ValueError('Bibliothèque Windows ambiguë ou empreinte non conforme.')
            seen.add(base)
    if seen != REQUIRED.keys():
        raise ValueError('Bibliothèque Windows absente du modèle.')


def check_file(path, expected):
    if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError('Entrée Windows différente du SDK qualifié.')


def prepare(tools, sqlite_dll, output):
    if (not tools.is_dir() or tools.is_symlink() or any(p.is_symlink() for p in tools.rglob('*'))
            or output.exists() or output.is_symlink() or not output.parent.is_dir()
            or output.resolve().is_relative_to(tools.resolve())):
        raise ValueError('SDK régulier et nouvelle destination distincte requis.')
    check_file(sqlite_dll, REQUIRED['sqlite3.dll'])
    check_file(tools/'python.exe', PYTHON_EXE)
    check_file(tools/'DLLs/sqlite3.dll', SQLITE_PSF_SHA256)
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        copy = Path(folder)/'tools'
        shutil.copytree(tools, copy)
        shutil.copyfile(sqlite_dll, copy/'DLLs/sqlite3.dll')
        check_file(copy/'python.exe', PYTHON_EXE)
        for name, expected in REQUIRED.items():
            check_file(copy/name if name == 'python314.dll' else copy/'DLLs'/name, expected)
        # Use an exclusive directory before transferring the verified copy.
        output.mkdir(mode=0o700)
        for path in copy.iterdir():
            os.rename(path, output/path.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tools', type=Path, required=True)
    parser.add_argument('--sqlite-dll', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    prepare(args.tools, args.sqlite_dll, args.output)
