"""Demo safeguards and source-derived examples, without a live server or model download."""
import pytest
from sqlalchemy.orm import Session
from app.demo import build_demo, example_inventory
from app.services.normalize import normalize_nvd
from app.services.repository import store_nvd

def test_demo_refuses_to_overwrite_an_existing_directory(tmp_path):
    with pytest.raises((FileExistsError, ValueError)):
        build_demo(tmp_path)

def test_demo_inventory_uses_available_source_identity_only(db_engine, nvd_record):
    assert example_inventory(db_engine) is None
    with Session(db_engine) as session:
        store_nvd(session, [normalize_nvd(nvd_record)])
        session.commit()
    example = example_inventory(db_engine)
    assert example['source_cve'] == nvd_record['id']
    assert example['payload']['vendor'] == 'example' and example['payload']['product'] == 'test'
    assert example['payload']['installed_version'] is None
    assert 'hypothetical' in example['payload']['name'] and 'not evidence' in example['note']
