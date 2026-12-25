"""Release hardening regressions: real auth and conservative evidence handling."""
from datetime import datetime, timezone
from uuid import uuid4
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from app.agents.intelligence import remediation_intelligence
from app.db.models import MonitoringRun, User
from app.schemas.agents import EvidenceRecord
from tests.test_auth import auth_app as auth_app, register

def test_regular_users_do_not_receive_global_run_details(auth_app, db_engine):
    with Session(db_engine) as session:
        session.add(MonitoringRun(id=str(uuid4()), status='success', details={'software_checked': 7, 'private_fixture': 'not for ordinary users'}))
        session.commit()
    with TestClient(auth_app) as client:
        result = register(client, 'history_reader')
        response = client.get('/api/monitoring/history')
        assert response.status_code == 200
        assert response.json()['monitoring'][0]['details'] == {}
        assert 'private_fixture' not in response.text
        with Session(db_engine) as session:
            session.get(User, result.json()['user']['id']).is_admin = True
            session.commit()
        assert client.get('/api/monitoring/history').json()['monitoring'][0]['details']['software_checked'] == 7

def test_negated_or_conflicting_fix_statements_do_not_verify_versions():
    for action in ('Not currently fixed in 1.2.3.', 'Never fully patched in 1.2.3.', 'Fixed in 1.2.3, but still vulnerable.'):
        record = EvidenceRecord(cve_id='CVE-2099-10000', description='Clearly labeled adversarial fixture', is_kev=True, published_at=datetime(2099, 1, 1, tzinfo=timezone.utc), affected_software=[], references=[], required_action=action)
        assert remediation_intelligence(record).fixed_versions == []
