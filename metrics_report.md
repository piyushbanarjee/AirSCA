# AirSCA accuracy report

Generated 2026-10-29T14:38:51+00:00 by `scripts/benchmark.py` (seed 20261029). Every number below is read from `metrics_results.json`; nothing is typed by hand.

## What was measured

AirSCA's matcher is compared with an independent reference implementation of the OSV affected-version algorithm (`reference_affected` in `scripts/benchmark.py`: standard library and `packaging` only, reading the raw OSV archive directly). The question answered is: *for a pinned package version, does AirSCA report exactly the advisories that the OSV data says affect it?*

## Dataset

- Source archive: `PyPI-all.zip` (25606 live OSV records, 616 withdrawn records excluded)
- Sampled pins: 364 (240 distinct packages, 40 from a fixed popular list, the rest random)
- Reference-labelled (pin, advisory) positives: 2169; pins with at least one advisory: 360 of 364
- Versions are drawn from advisory `versions` lists and from `fixed` / `last_affected` boundaries. Because the pool comes from advisories, the sample is skewed towards vulnerable pins: only 4 pins have no advisory, so the pin-level accuracy and the true-negative side are weakly tested. Read the pair-level precision and recall, and the range-decided row, with that in mind.

## Matching accuracy (default configuration: PyPI only)

| Level | TP | FP | FN | TN | Precision | Recall | F1 | Accuracy |
|---|---|---|---|---|---|---|---|---|
| (pin, advisory) pairs | 2169 | 0 | 0 | - | 100.00% | 100.00% | 100.00% | - |
| pins (vulnerable or not) | 360 | 0 | 0 | 4 | 100.00% | 100.00% | 100.00% | 100.00% |

### Caveat on circularity

Most positives are decided by OSV's explicit `versions` lists, which the reference and AirSCA both read first. The range-decided row is the independent check of the range logic:

| Decided by | Reference positives | Found by AirSCA | Recall |
|---|---|---|---|
| versions | 2123 | 2123 | 100.00% |
| range | 46 | 46 | 100.00% |

## Effect of the ecosystem scope (`MATCH_ECOSYSTEMS`)

| Configuration | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| PyPI only (default) | 2169 | 0 | 0 | 100.00% | 100.00% |
| all ecosystems (legacy) | 2169 | 236 | 0 | 90.19% | 100.00% |

The extra false positives in the legacy row are NVD products whose CPE name equals a PyPI package name.

## Deduplication

- Distinct advisory ids matched: 1489
- Vulnerability groups after alias union: 883 (reduction 40.70%)
- Groups that merged more than one CVE id: 1 (alias chains can join distinct CVEs; review these if non-zero)

## Hand-derived cases

- Range-evaluation cases: AirSCA 12/12, reference 12/12
- Parser classification cases: 14/14

## Reachability (golden project, n = 5)

TP 2, TN 3, FP 0, FN 0; precision 100.00%, recall 100.00%, accuracy 100.00%; noise reduction 60.0%. The set is tiny and constructed, so these figures show the logic works on the intended cases, not general accuracy.

## Performance

Parse + match + group, PostgreSQL catalog, PyPI only. Medians of repeated runs on one machine; they vary between runs and machines.

| Manifest | Pins | Runs | p50 (ms) | Max (ms) |
|---|---|---|---|---|
| small | 20 | 7 | 164.6 | 248.8 |
| medium | 200 | 7 | 1018.6 | 1168.2 |
| large | 364 | 7 | 1056.5 | 1144.6 |

Machine: Windows-11-10.0.26200-SP0, Python 3.14.7.

## Safety check

Live table counts before and after the run were identical: True.

## Not measured

- Completeness of the OSV data itself: the benchmark checks fidelity to OSV, not whether OSV knows every real vulnerability.
- Comparison with pip-audit or osv-scanner: neither is installed, and neither can be installed offline here.
- Transitive dependencies and lockfile formats: only pinned requirements.txt lines are in scope.
- NVD-derived matching quality: NVD records are keyed by CPE product names, so they are excluded from the default scope; the all-ecosystems row shows their cost.
- Baseline engine before the fixes: the project is not under version control and no snapshot of the old matcher was kept, so no measured before/after exists.
