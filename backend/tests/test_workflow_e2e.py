"""Real auth/owner/API workflow in an isolated database; no provider or network calls."""
from datetime import timedelta
from unittest.mock import Mock
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from app.agents.components import ResearchAgent, RiskAnalysisAgent, RemediationAgent
from app.agents.orchestrator import AgentOrchestrator
from app.auth.service import digest, now
from app.core.config import Settings
from app.db.models import AuthSession
from app.main import create_app, with_cors
from app.services.normalize import normalize_nvd, parse_kev
from app.services.repository import store_nvd, store_kev
from tests.test_auth import register

def test_authenticated_workflow_across_services(db_engine, nvd_record, kev_payload):
    nvd_record['configurations'][0]['nodes'][0]['cpeMatch'][0]['versionEndExcluding'] = '2.0'
    with Session(db_engine) as session:
        store_nvd(session, [normalize_nvd(nvd_record)])
        store_kev(session, parse_kev(kev_payload))
        session.commit()
    settings = Settings(_env_file=None, llm_provider='disabled', embedding_local_files_only=True)
    app = create_app(settings)
    app.state.db_engine = db_engine
    runtime = Mock()
    runtime.store.count.return_value = 0
    app.state.retrieval = runtime
    app.state.agents = AgentOrchestrator(ResearchAgent(db_engine, runtime, settings), RiskAnalysisAgent(), RemediationAgent())
    app.state.llm_provider.generate = Mock(side_effect=AssertionError('Generation forbidden'))
    with TestClient(with_cors(app)) as alice, TestClient(with_cors(app)) as bob:
        register(alice, 'workflow_alice')
        register(bob, 'workflow_bob')
        assert alice.get('/api/vulnerabilities/stats').json()['total'] == 1
        assert alice.get('/api/vulnerabilities?search=CVE-2025-10001&severity=CRITICAL&kev=true').json()['total'] == 1
        assert alice.get('/api/search/semantic?q=execution').json()['items'] == []
        analysis = alice.post('/api/agents/analyze', json={'query': nvd_record['id']}).json()
        assert analysis['status'] == 'completed' and analysis['llm_used'] is False
        assert analysis['risk']['findings'][0]['priority'] == 'P1'
        assert analysis['references'][0]['cve_id'] == nvd_record['id']
        created = alice.post('/api/software', json={'name': 'Clearly labeled E2E fixture', 'vendor': 'example', 'product': 'test', 'installed_version': '1.0'})
        assert created.status_code == 201, created.text
        key = created.json()['id']
        assert alice.get(f'/api/software/{key}/matches').json()['items'][0]['status'] == 'confirmed'
        assert alice.post('/api/monitoring/refresh').status_code == 200
        alerts = alice.get('/api/alerts').json()
        assert alerts['total'] == 1
        assert alice.post('/api/monitoring/refresh').status_code == 200
        assert alice.get('/api/alerts').json()['total'] == 1
        assert bob.get('/api/software').json() == []
        assert bob.get(f'/api/software/{key}/matches').status_code == 404
        assert bob.get('/api/reports/summary').json()['software'] == []
        assert b'Clearly labeled E2E fixture' not in bob.get('/api/reports/export.csv').content
        assert alice.get('/api/reports/export.pdf').content.startswith(b'%PDF-')
        assert b'Clearly labeled E2E fixture' in alice.get('/api/reports/export.csv').content
        assert alice.get('/api/settings/status').status_code == 200
        assert alice.patch('/api/monitoring/preferences', json={'enabled': True}).status_code == 403
        assert alice.put(f'/api/software/{key}', json={'name': 'Changed E2E fixture'}).status_code == 200
        assert alice.delete(f'/api/software/{key}').status_code == 204
        assert alice.get('/api/alerts').json()['total'] >= 1
        token = bob.cookies.get('vulnwatch_session')
        with Session(db_engine) as session:
            session.get(AuthSession, digest(token)).expires_at = now() - timedelta(seconds=1)
            session.commit()
        assert bob.get('/api/software').status_code == 401
        assert alice.post('/api/auth/logout').status_code == 204
        assert alice.get('/api/reports/export.pdf').status_code == 401
    app.state.llm_provider.generate.assert_not_called()
