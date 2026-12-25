import math
import pytest
from app.evaluation.metrics import metrics
from app.agents.intelligence import classify_risk
from app.schemas.agents import EvidenceRecord
from datetime import datetime, timezone

def test_metric_known_ranking_and_undefined_denominators():
    value = metrics(['x', 'a', 'b'], ['a', 'b'], 3)
    assert value['precision'] == pytest.approx(2 / 3) and value['recall'] == 1 and (value['mrr'] == 0.5)
    assert value['ndcg'] == pytest.approx((1 / math.log2(3) + 1 / math.log2(4)) / (1 + 1 / math.log2(3)))
    assert metrics([], [], 5) == {'precision': 0, 'recall': None, 'mrr': None, 'ndcg': None}
    assert metrics([], ['a'], 5)['mrr'] == 0
    with pytest.raises(ValueError):
        metrics(['a', 'a'], ['a'], 3)

def test_conflicting_metrics_warn_without_rewriting_published_data():
    row = EvidenceRecord(cve_id='CVE-2099-10000', description='Labeled conflicting-metadata fixture', cvss_score=0.1, severity='CRITICAL', is_kev=False, published_at=datetime(2099, 1, 1, tzinfo=timezone.utc), affected_software=[], references=[])
    risk = classify_risk(row)
    assert risk.cvss_score == 0.1 and risk.published_severity == 'CRITICAL'
    assert any(('conflict' in value for value in risk.limitations))
