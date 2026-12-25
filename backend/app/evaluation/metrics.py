"""Binary judged retrieval metrics; no-positive queries have undefined recall/MRR/nDCG."""
import math

def metrics(ranked, relevant, k):
    if k < 1:
        raise ValueError('K must be positive')
    if len(ranked) != len(set(ranked)):
        raise ValueError('Duplicate retrieval identifiers are invalid')
    truth = set(relevant)
    top = ranked[:k]
    gains = [int(value in truth) for value in top]
    hits = sum(gains)
    first = next((index for (index, gain) in enumerate(gains, 1) if gain), None)
    dcg = sum((gain / math.log2(index + 1) for (index, gain) in enumerate(gains, 1)))
    ideal = sum((1 / math.log2(index + 1) for index in range(1, min(k, len(truth)) + 1)))
    return {'precision': hits / k, 'recall': hits / len(truth) if truth else None, 'mrr': 1 / first if first else 0.0 if truth else None, 'ndcg': dcg / ideal if ideal else None}
