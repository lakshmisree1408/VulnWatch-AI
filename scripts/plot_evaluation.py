"""Render measured retrieval results using Matplotlib; never invent metric values."""
import json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
root = Path(__file__).resolve().parents[1]
data = json.loads((root / 'docs/phase8/8c-evaluation.json').read_text())
strategies = ['keyword', 'semantic', 'hybrid']
colors = ['#64748b', '#168b9a', '#218755']
(fig, axes) = plt.subplots(1, 4, figsize=(12, 3.4), sharey=True)
for (ax, metric) in zip(axes, ['precision', 'recall', 'mrr', 'ndcg']):
    values = [data['summary'][strategy]['5'][metric] for strategy in strategies]
    bars = ax.bar(strategies, values, color=colors)
    ax.set_title(metric.upper() + ' @5')
    ax.set_ylim(0, 1)
    ax.tick_params(axis='x', rotation=25)
    ax.spines[['top', 'right']].set_visible(False)
    for (bar, value) in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, value + 0.025, f'{value:.3f}', ha='center', fontsize=9)
fig.suptitle(f"Measured retrieval: {data['corpus_size']} cached CVEs, {len(data['cases'])} judged queries\nExploratory snapshot labels; no generated answers", fontsize=11)
fig.tight_layout()
fig.savefig(root / 'docs/phase8/8c-retrieval-metrics.svg')
fig.savefig(root / 'docs/phase8/8c-retrieval-metrics.png', dpi=160)
plt.close(fig)
(fig, ax) = plt.subplots(figsize=(6, 3.5))
values = [data['summary'][strategy]['latency']['median_ms'] for strategy in strategies]
bars = ax.bar(strategies, values, color=colors)
ax.set_ylabel('Median warmed retrieval milliseconds')
ax.set_title('Measured local CPU retrieval latency (setup excluded)')
for (bar, value) in zip(bars, values):
    ax.text(bar.get_x() + bar.get_width() / 2, value + 0.3, f'{value:.2f}', ha='center')
ax.spines[['top', 'right']].set_visible(False)
fig.tight_layout()
fig.savefig(root / 'docs/phase8/8c-retrieval-latency.svg')
plt.close(fig)
print(json.dumps({s: data['summary'][s]['5'] for s in strategies}, indent=2))
