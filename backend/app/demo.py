"""Isolated, retained SQLite/Chroma university demo. No source sync or LLM calls.
Never accepts a production database URL and never deletes existing demo directories.
"""
import argparse
import json
import secrets
from pathlib import Path
from uuid import uuid4
from types import SimpleNamespace
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session
from fastapi.testclient import TestClient
from app.core.config import Settings
from app.db.models import Base, Vulnerability, MonitoringConfig
from app.evaluation.release import ROOT, seed_snapshot
from app.agents.components import ResearchAgent, RiskAnalysisAgent, RemediationAgent
from app.agents.orchestrator import AgentOrchestrator
from app.monitoring.matching import candidates, parse_cpe, match_software
from app.retrieval.runtime import RetrievalRuntime
from app.retrieval.index import index_records
from app.main import create_app, with_cors

def example_inventory(engine):
    with Session(engine) as session:
        for row in session.scalars(select(Vulnerability).order_by(Vulnerability.cve_id)):
            for (candidate, _, _) in candidates(row.affected_software):
                try:
                    parts = parse_cpe(candidate.get('criteria'))
                except ValueError:
                    continue
                if parts[3] in ('*', '-') or parts[4] in ('*', '-'):
                    continue
                payload = {'name': 'DEMO hypothetical declared installation', 'vendor': parts[3], 'product': parts[4], 'cpe23': candidate['criteria'], 'installed_version': parts[5] if parts[5] not in ('*', '-') else None}
                if match_software(SimpleNamespace(**payload), row):
                    return {'payload': payload, 'source_cve': row.cve_id, 'note': 'Hypothetical inventory only; derived source identity, not evidence of a real installation or environmental exposure.'}
    return None

def build_demo(directory):
    directory = Path(directory).resolve()
    if ROOT not in directory.parents:
        raise ValueError('Demo directory must be inside the project')
    directory.mkdir(mode=448, parents=True, exist_ok=False)
    settings = Settings(_env_file=None, llm_provider='disabled', database_url=None, embedding_local_files_only=True, chroma_persist_dir=directory / 'chroma', chroma_collection='isolated_demo_v1', cors_origins=['http://127.0.0.1:5174'], auth_requests_per_minute=30, app_name='VulnWatch AI - ISOLATED DEMONSTRATION')
    engine = create_engine('sqlite:///' + str(directory / 'demo.sqlite3'), connect_args={'check_same_thread': False})

    @event.listens_for(engine, 'connect')
    def foreign_keys(connection, _record):
        connection.execute('PRAGMA foreign_keys=ON')
    Base.metadata.create_all(engine)
    (corpus, signature) = seed_snapshot(engine)
    (directory / 'demo.sqlite3').chmod(384)
    with Session(engine) as session:
        session.add(MonitoringConfig(id=1, enabled=False))
        session.commit()
    runtime = RetrievalRuntime(settings)
    index = index_records(engine, runtime, settings)
    api = create_app(settings)
    api.state.db_engine = engine
    api.state.retrieval = runtime
    api.state.agents = AgentOrchestrator(ResearchAgent(engine, runtime, settings), RiskAnalysisAgent(), RemediationAgent(), settings.agent_timeout_seconds)
    info = {'mode': 'isolated_demo', 'corpus_size': len(corpus['records']), 'corpus_sha256': signature, 'llm_provider': 'disabled', 'scheduler_enabled': False, 'example_inventory': example_inventory(engine), 'index_count': index['vector_count'], 'limitations': ['Historical source snapshot, not current/full NVD.', 'No positive real KEV records in this snapshot.', 'Inventory is hypothetical; alerts do not prove organizational exposure.']}

    @api.get('/api/demo/info')
    def demo_info():
        return info
    (directory / 'demo-info.json').write_text(json.dumps(info, indent=2))
    return (api, engine, info)

def verify_demo(api, info):
    with TestClient(with_cors(api)) as client:
        initial = client.get('/api/auth/session').json()
        client.headers.update({'X-CSRF-Token': initial['csrf_token'], 'Origin': 'http://127.0.0.1:5174'})
        password = secrets.token_urlsafe(24)
        registered = client.post('/api/auth/register', json={'username': 'demo_verification_' + uuid4().hex[:10], 'password': password})
        assert registered.status_code == 201
        client.headers['X-CSRF-Token'] = registered.json()['csrf_token']
        assert client.post('/api/auth/logout').status_code == 204
        bootstrap = client.get('/api/auth/session').json()
        client.headers['X-CSRF-Token'] = bootstrap['csrf_token']
        login = client.post('/api/auth/login', json={'username': registered.json()['user']['username'], 'password': password})
        assert login.status_code == 200
        client.headers['X-CSRF-Token'] = login.json()['csrf_token']
        assert client.get('/api/vulnerabilities/stats').json()['total'] == info['corpus_size']
        search = client.get('/api/search/semantic', params={'q': 'SQL injection', 'limit': 3})
        assert search.status_code == 200
        analysis = client.post('/api/agents/analyze', json={'query': 'SQL injection vulnerabilities'})
        assert analysis.status_code == 200 and analysis.json()['status'] == 'completed'
        alert_count = 0
        if info['example_inventory']:
            response = client.post('/api/software', json=info['example_inventory']['payload'])
            assert response.status_code == 201, response.text
            alert_count = client.get('/api/alerts').json()['total']
            assert alert_count > 0
        pdf = client.get('/api/reports/export.pdf')
        csv = client.get('/api/reports/export.csv')
        assert pdf.status_code == 200 and pdf.content.startswith(b'%PDF-') and (csv.status_code == 200)
        assert client.post('/api/auth/logout').status_code == 204
    return {'registration_login_logout': 'passed', 'semantic_results': len(search.json()['items']), 'agents': analysis.json()['status'], 'retrieval': analysis.json()['research']['retrieval'], 'alerts_for_hypothetical_inventory': alert_count, 'pdf_csv': 'passed', 'llm_calls': 0, 'generation': 'not invoked', 'database': 'retained isolated SQLite; no PostgreSQL change'}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--serve', action='store_true')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    (api, engine, info) = build_demo(args.directory)
    try:
        if args.verify:
            result = verify_demo(api, info)
            (args.directory / 'verification.json').write_text(json.dumps(result, indent=2))
            print(json.dumps(result, indent=2))
        else:
            print('Prepared isolated demo. Register your own demo account; no credentials are preconfigured.')
        if args.serve:
            import uvicorn
            uvicorn.run(with_cors(api), host='127.0.0.1', port=8001, proxy_headers=False)
    finally:
        engine.dispose()
if __name__ == '__main__':
    main()
