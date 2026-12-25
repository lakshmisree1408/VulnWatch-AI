"""Build/validate a secret-excluding source archive; never package private runtime state."""
import argparse
import hashlib
import json
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath
ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {'.git', '.venv', 'node_modules', '.cache', '.work', '.models', '.data', '.backups', 'output', 'dist', '__pycache__', '.pytest_cache', '.ruff_cache', 'releases', '.agents', '.codex', '.vscode'}
SKIP_SUFFIXES = {'.pyc', '.pyo', '.zip', '.dump', '.backup', '.sqlite', '.sqlite3', '.db', '.log', '.tsbuildinfo', '.safetensors', '.onnx', '.bin', '.pt'}
PREFIX = 'vulnwatch-ai/'

def private_path(path):
    parts = PurePosixPath(path).parts
    if any((part in SKIP_DIRS for part in parts)):
        return True
    name = parts[-1] if parts else ''
    return name.startswith('.env') and (not name.endswith('.example')) or Path(name).suffix in SKIP_SUFFIXES or name.endswith(('.dump.json', '.dump.partial')) or (name == '.DS_Store')

def secret_text(data):
    text = data.decode('utf-8', errors='ignore')
    return bool(re.search('\\bsk-(?:proj-)?[A-Za-z0-9_-]{30,}\\b|\\bAKIA[A-Z0-9]{16}\\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\\s*\\n', text))

def source_files(root):
    paths = []

    def walk(directory):
        for item in sorted(directory.iterdir()):
            relative = item.relative_to(root)
            if item.is_symlink() or private_path(relative.as_posix()):
                continue
            if item.is_dir():
                walk(item)
            elif item.is_file():
                if item.name.endswith('.txt') and (not (item.name.endswith(('-tests.txt', '-lint.txt', '-build.txt')) or item.name == 'migration-heads.txt')):
                    continue
                paths.append(item)
    for name in ('backend', 'frontend', 'docs', 'scripts'):
        if (root / name).is_dir():
            walk(root / name)
    paths.extend((root / name for name in ('README.md', '.gitignore', '.env.example') if (root / name).is_file()))
    return sorted(paths, key=lambda item: item.relative_to(root).as_posix())

def validate(path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError('Duplicate archive paths')
        for item in archive.infolist():
            name = item.filename
            parts = PurePosixPath(name).parts
            if not name.startswith(PREFIX) or PurePosixPath(name).is_absolute() or '..' in parts or ('\\' in name) or (':' in name):
                raise ValueError('Unsafe archive path')
            if private_path(name[len(PREFIX):]) or stat.S_ISLNK(item.external_attr >> 16):
                raise ValueError('Private/runtime artifact or symlink found')
            data = archive.read(name)
            if secret_text(data):
                raise ValueError('Potential credential material found; values withheld')
        manifest = json.loads(archive.read(PREFIX + 'SOURCE-MANIFEST.json'))
        if set(names) != {PREFIX + name for name in manifest['files']} | {PREFIX + 'SOURCE-MANIFEST.json'}:
            raise ValueError('Manifest membership mismatch')
        for (name, expected) in manifest['files'].items():
            if hashlib.sha256(archive.read(PREFIX + name)).hexdigest() != expected:
                raise ValueError('Manifest checksum mismatch')
        if archive.testzip() is not None:
            raise ValueError('ZIP CRC failure')
        required = ['backend/app/main.py', 'backend/migrations/versions/0003_authentication.py', 'backend/uv.lock', 'frontend/package-lock.json', 'frontend/src/App.tsx', '.env.example', 'backend/tests/test_auth.py', 'backend/app/ops/backup.py']
        if any((PREFIX + name not in names for name in required)):
            raise ValueError('Required source/configuration file absent')
    return {'files': len(names), 'bytes': Path(path).stat().st_size, 'sha256': hashlib.sha256(Path(path).read_bytes()).hexdigest(), 'manifest_hashes': 'passed', 'crc': 'passed', 'private_artifacts': 0, 'credential_pattern_findings': 0, 'limitations': 'Pattern checks do not prove absence of every possible secret.'}

def build(destination, root=ROOT):
    destination = Path(destination).resolve()
    root = Path(root).resolve()
    if ROOT not in destination.parents:
        raise ValueError('Release output must be inside the project')
    destination.parent.mkdir(parents=True, exist_ok=True)
    manifest = {'format': 'source-sha256-v1', 'files': {}}
    with zipfile.ZipFile(destination, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in source_files(root):
            data = path.read_bytes()
            if secret_text(data):
                raise ValueError('Potential source credential found; values withheld')
            name = path.relative_to(root).as_posix()
            manifest['files'][name] = hashlib.sha256(data).hexdigest()
            entry = zipfile.ZipInfo(PREFIX + name, date_time=(2026, 11, 7, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 33188 << 16
            archive.writestr(entry, data)
        entry = zipfile.ZipInfo(PREFIX + 'SOURCE-MANIFEST.json', date_time=(2026, 11, 7, 0, 0, 0))
        entry.compress_type = zipfile.ZIP_DEFLATED
        entry.external_attr = 33188 << 16
        archive.writestr(entry, json.dumps(manifest, indent=2, sort_keys=True))
    return validate(destination)

def extract_validated(path, destination):
    validate(path)
    destination = Path(destination).resolve()
    if ROOT not in destination.parents:
        raise ValueError('Extraction must remain in the project')
    destination.mkdir(parents=True, exist_ok=False)
    with zipfile.ZipFile(path) as archive:
        archive.extractall(destination)
    return destination / 'vulnwatch-ai'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['build', 'validate', 'extract'])
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--destination', type=Path)
    args = parser.parse_args()
    if args.action == 'build':
        result = build(args.archive)
    elif args.action == 'validate':
        result = validate(args.archive)
    elif not args.destination:
        parser.error('--destination is required for extract')
    else:
        result = {'extracted': str(extract_validated(args.archive, args.destination))}
    print(json.dumps(result, indent=2))
if __name__ == '__main__':
    main()
