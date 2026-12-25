"""Packaging guards need no registry or database connection."""
import importlib.util
from pathlib import Path
import pytest
spec = importlib.util.spec_from_file_location('source_release', Path(__file__).resolve().parents[2] / 'scripts/source_release.py')
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

def test_private_artifact_denylist_and_examples():
    for path in ('.env', 'backend/.env', 'frontend/.env.production', 'backend/.backups/private.dump', 'backend/.models/model.safetensors', 'backend/.data/chroma/chroma.sqlite3', 'frontend/node_modules/a.js', 'releases/source.zip'):
        assert release.private_path(path)
    for path in ('.env.example', 'backend/app/ops/backup.py', 'backend/tests/test_backup.py', 'frontend/package-lock.json'):
        assert not release.private_path(path)

def test_secret_patterns_are_not_printed_or_accepted():
    assert release.secret_text(('sk-' + 'x' * 40).encode())
    assert not release.secret_text(b'OPENAI_API_KEY=YOUR_API_KEY')

def test_existing_release_is_not_overwritten(tmp_path):
    path = tmp_path / 'existing.zip'
    path.write_bytes(b'preserve')
    with pytest.raises((FileExistsError, ValueError)):
        release.build(path)
    assert path.read_bytes() == b'preserve'
