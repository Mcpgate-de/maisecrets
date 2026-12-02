# Extended baseline

Counts only. Holdout rows are totals. Each section stands alone: the new sets are not in the V3 tables or their denominators.

## Benchmark V3: maisecrets against earlier releases

### Against the last release (2026-11-30-v3-0.9.36)

Baseline: `bench/results/2026-11-30-v3-0.9.36`.

| Result | Recall strict | Precision | FP | Spans worse |
|---|---|---|---|---:|
| aparte-dev-maisecrets-full | 0.8152 → 0.8152 | 0.9591 → 0.9591 | 16 → 16 | 0 |
| aparte-holdout-maisecrets-full | 0.3333 → 0.3333 | 0.9925 → 0.9925 | 2 → 2 | 0 |
| aparte-val-maisecrets-full | 0.8041 → 0.8041 | 0.9675 → 0.9675 | 8 → 8 | 0 |
| bank-dev-maisecrets | 0.9598 → 0.9598 | 1.0 → 1.0 | 0 → 0 | 0 |
| bank-val-maisecrets | 0.7059 → 0.7059 | 1.0 → 1.0 | 0 → 0 | 0 |
| credsweeper-dev-maisecrets-full | 0.7273 → 0.7273 | 0.7901 → 0.7901 | 68 → 68 | 0 |
| credsweeper-holdout-maisecrets-full | 0.6709 → 0.6709 | 0.8462 → 0.8462 | 10 → 10 | 0 |
| credsweeper-val-maisecrets-full | 0.8846 → 0.8846 | 0.8779 → 0.8779 | 16 → 16 | 0 |
| gretel-dev-maisecrets-full | 0.3264 → 0.3264 | 0.9219 → 0.9219 | 2258 → 2258 | 0 |
| gretel-holdout-every25-maisecrets | 0.3251 → 0.3251 | 0.9359 → 0.9359 | 23 → 23 | 0 |
| gretel-holdout-maisecrets-full | 0.3132 → 0.3132 | 0.9221 → 0.9221 | 735 → 735 | 0 |
| gretel-val-every25-maisecrets | 0.3235 → 0.3235 | 0.9151 → 0.9151 | 36 → 36 | 0 |
| gretel-val-maisecrets-full | 0.314 → 0.314 | 0.9136 → 0.9136 | 799 → 799 | 0 |
| llmredactor-dev-maisecrets-full | 0.9156 → 0.9156 | 1.0 → 1.0 | 0 → 0 | 0 |
| llmredactor-holdout-maisecrets-full | 0.9076 → 0.9076 | 1.0 → 1.0 | 0 → 0 | 0 |
| llmredactor-val-maisecrets-full | 0.9222 → 0.9222 | 1.0 → 1.0 | 0 → 0 | 0 |
| mendeley-dev-maisecrets-full | 0.713 → 0.713 | 0.9875 → 0.9875 | 1396 → 1396 | 0 |
| mendeley-holdout-every25-maisecrets | 0.6953 → 0.6953 | 0.988 → 0.988 | 20 → 20 | 0 |
| mendeley-holdout-maisecrets-full | 0.7093 → 0.7093 | 0.9879 → 0.9879 | 457 → 457 | 0 |
| mendeley-val-every25-maisecrets | 0.7174 → 0.7174 | 0.9862 → 0.9862 | 21 → 21 | 0 |
| mendeley-val-maisecrets-full | 0.7133 → 0.7133 | 0.9887 → 0.9887 | 420 → 420 | 0 |
| nemotron-dev-maisecrets-full | 0.634 → 0.634 | 0.9961 → 0.9961 | 492 → 492 | 0 |
| nemotron-holdout-every25-maisecrets | 0.6185 → 0.6185 | 0.9966 → 0.9966 | 6 → 6 | 0 |
| nemotron-holdout-maisecrets-full | 0.6302 → 0.6302 | 0.9954 → 0.9954 | 193 → 193 | 0 |
| nemotron-val-every25-maisecrets | 0.6385 → 0.6385 | 0.9961 → 0.9961 | 7 → 7 | 0 |
| nemotron-val-maisecrets-full | 0.6371 → 0.6371 | 0.9959 → 0.9959 | 172 → 172 | 0 |
| piilo-dev-maisecrets-full | 0.0985 → 0.0985 | 0.6935 → 0.6935 | 38 → 38 | 0 |
| piilo-holdout-every25-maisecrets | – → – | – → – | 0 → 0 | 0 |
| piilo-holdout-maisecrets-full | 0.087 → 0.087 | 0.6512 → 0.6512 | 15 → 15 | 0 |
| piilo-val-every25-maisecrets | – → – | 1.0 → 1.0 | 0 → 0 | 0 |
| piilo-val-maisecrets-full | 0.0897 → 0.0897 | 0.75 → 0.75 | 9 → 9 | 0 |
| privy-all-every10-maisecrets | 0.7264 → 0.7264 | 0.9907 → 0.9907 | 8 → 8 | 0 |
| privy-all-maisecrets-full | 0.7307 → 0.7307 | 0.9801 → 0.9801 | 178 → 178 | 0 |

### Against the published 0.7.3 baseline (2026-10-21-v3)

Baseline: `bench/results/2026-10-21-v3/run`.

| Result | Recall strict | Precision | FP | Spans worse |
|---|---|---|---|---:|
| bank-dev-maisecrets | 0.9355 → 0.9598 | 1.0 → 1.0 | 0 → 0 | not comparable |
| bank-val-maisecrets | 0.7059 → 0.7059 | 1.0 → 1.0 | 0 → 0 | 0 |
| gretel-dev-maisecrets-full | 0.2884 → 0.3264 | 0.9098 → 0.9219 | 2307 → 2258 | 134 |
| gretel-holdout-every25-maisecrets | 0.2937 → 0.3251 | 0.9159 → 0.9359 | 28 → 23 | 1 |
| gretel-holdout-maisecrets-full | 0.2753 → 0.3132 | 0.9103 → 0.9221 | 746 → 735 | 37 |
| gretel-val-every25-maisecrets | 0.2931 → 0.3235 | 0.9115 → 0.9151 | 34 → 36 | 1 |
| gretel-val-maisecrets-full | 0.2781 → 0.314 | 0.9011 → 0.9136 | 809 → 799 | 52 |
| mendeley-dev-maisecrets-full | 0.6857 → 0.713 | 0.9893 → 0.9875 | 1150 → 1396 | 0 |
| mendeley-holdout-every25-maisecrets | 0.6758 → 0.6953 | 0.9889 → 0.988 | 18 → 20 | 0 |
| mendeley-holdout-maisecrets-full | 0.6831 → 0.7093 | 0.9898 → 0.9879 | 371 → 457 | 0 |
| mendeley-val-every25-maisecrets | 0.69 → 0.7174 | 0.9897 → 0.9862 | 15 → 21 | 0 |
| mendeley-val-maisecrets-full | 0.6867 → 0.7133 | 0.9906 → 0.9887 | 338 → 420 | 0 |
| nemotron-dev-maisecrets-full | 0.5878 → 0.634 | 0.9957 → 0.9961 | 504 → 492 | 69 |
| nemotron-holdout-every25-maisecrets | 0.5731 → 0.6185 | 0.9957 → 0.9966 | 7 → 6 | 0 |
| nemotron-holdout-maisecrets-full | 0.5856 → 0.6302 | 0.9948 → 0.9954 | 203 → 193 | 25 |
| nemotron-val-every25-maisecrets | 0.5792 → 0.6385 | 0.9956 → 0.9961 | 7 → 7 | 0 |
| nemotron-val-maisecrets-full | 0.5917 → 0.6371 | 0.9952 → 0.9959 | 187 → 172 | 15 |
| piilo-dev-maisecrets-full | 0.0985 → 0.0985 | 0.9247 → 0.6935 | 7 → 38 | 0 |
| piilo-holdout-every25-maisecrets | – → – | – → – | 0 → 0 | 0 |
| piilo-holdout-maisecrets-full | 0.087 → 0.087 | 0.9655 → 0.6512 | 1 → 15 | 0 |
| piilo-val-every25-maisecrets | – → – | 1.0 → 1.0 | 0 → 0 | 0 |
| piilo-val-maisecrets-full | 0.0897 → 0.0897 | 0.9 → 0.75 | 3 → 9 | 0 |
| privy-all-every10-maisecrets | 0.235 → 0.7264 | 0.9752 → 0.9907 | 7 → 8 | 0 |
| privy-all-maisecrets-full | 0.2485 → 0.7307 | 0.9474 → 0.9801 | 166 → 178 | 0 |

## Benchmark V3: the other scanners (reused only when unchanged)

| Result | Scanner | Status | Level | Cases | Spans | Recall strict | Precision | FP | Snippet level |
|---|---|---|---|---:|---:|---|---|---:|---|
| bank-dev-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| bank-dev-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 120 | 54 | 0.3889 | 1.0 | 0 | – |
| bank-dev-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 120 | 120 | 0.625 | 0.6062 | 63 | – |
| bank-dev-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 120 | 174 | 0.6897 | 0.8089 | 30 | – |
| bank-dev-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 120 | 120 | 0.7333 | 0.8211 | 22 | – |
| bank-dev-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 120 | 54 | 0.7222 | 0.8636 | 9 | – |
| bank-val-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| bank-val-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 33 | 27 | – | 1.0 | 0 | – |
| bank-val-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 33 | 24 | – | 0.625 | 12 | – |
| bank-val-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 33 | 51 | 0.5882 | 0.7692 | 9 | – |
| bank-val-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 33 | 24 | – | 0.617 | 18 | – |
| bank-val-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 33 | 27 | – | 1.0 | 0 | – |
| catalogs-all-every1-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| catalogs-all-every1-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.2354 | 1.0 | 0 | – |
| catalogs-all-every1-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 11902 | – | – | – | 0 | – |
| catalogs-all-every1-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.0571 | 1.0 | 0 | – |
| catalogs-all-every1-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 11902 | – | – | 0.0 | 177 | – |
| catalogs-all-every1-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.0729 | 1.0 | 0 | – |
| gretel-holdout-every25-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| gretel-holdout-every25-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 336 | 9 | – | 1.0 | 0 | – |
| gretel-holdout-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 336 | 1009 | 0.4024 | 0.256 | 2092 | – |
| gretel-holdout-every25-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 336 | 1018 | 0.4253 | 0.2117 | 2547 | – |
| gretel-holdout-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 336 | 1009 | 0.4609 | 0.2705 | 2225 | – |
| gretel-holdout-every25-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 336 | 9 | – | 1.0 | 0 | – |
| gretel-val-every25-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| gretel-val-every25-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 334 | 12 | – | 0.0 | 2 | – |
| gretel-val-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 334 | 1141 | 0.4294 | 0.2768 | 2012 | – |
| gretel-val-every25-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 334 | 1153 | 0.412 | 0.2465 | 2461 | – |
| gretel-val-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 334 | 1141 | 0.4531 | 0.2727 | 2398 | – |
| gretel-val-every25-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 334 | 12 | – | 1.0 | 0 | – |
| mendeley-holdout-every25-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| mendeley-holdout-every25-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 398 | – | – | – | 0 | – |
| mendeley-holdout-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 398 | 2360 | 0.6008 | 0.6421 | 1320 | – |
| mendeley-holdout-every25-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 398 | 2360 | 0.6665 | 0.8213 | 411 | – |
| mendeley-holdout-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 398 | 2360 | 0.6644 | 0.8997 | 430 | – |
| mendeley-holdout-every25-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 398 | – | – | – | 0 | – |
| mendeley-val-every25-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| mendeley-val-every25-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 362 | – | – | – | 0 | – |
| mendeley-val-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 362 | 2084 | 0.6099 | 0.658 | 1089 | – |
| mendeley-val-every25-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 362 | 2084 | 0.666 | 0.8127 | 380 | – |
| mendeley-val-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 362 | 2084 | 0.6766 | 0.8952 | 397 | – |
| mendeley-val-every25-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 362 | – | – | – | 0 | – |
| nemotron-holdout-every25-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| nemotron-holdout-every25-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 816 | 92 | 0.0217 | 1.0 | 0 | – |
| nemotron-holdout-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 816 | 2909 | 0.7439 | 0.3263 | 3905 | – |
| nemotron-holdout-every25-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 816 | 3001 | 0.6475 | 0.8543 | 290 | – |
| nemotron-holdout-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 816 | 2909 | 0.7384 | 0.929 | 172 | – |
| nemotron-holdout-every25-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 816 | 92 | 0.1413 | 0.9286 | 1 | – |
| nemotron-val-every25-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| nemotron-val-every25-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 834 | 118 | 0.0847 | 1.0 | 0 | – |
| nemotron-val-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 834 | 2781 | 0.7659 | 0.2966 | 4440 | – |
| nemotron-val-every25-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 834 | 2899 | 0.6368 | 0.825 | 358 | – |
| nemotron-val-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 834 | 2781 | 0.7224 | 0.9277 | 173 | – |
| nemotron-val-every25-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 834 | 118 | 0.1186 | 1.0 | 0 | – |
| piilo-holdout-every25-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| piilo-holdout-every25-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 46 | – | – | – | 0 | – |
| piilo-holdout-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 46 | 8 | – | 0.024 | 203 | – |
| piilo-holdout-every25-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 46 | 8 | – | 0.2188 | 25 | – |
| piilo-holdout-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 46 | 8 | – | 0.1739 | 38 | – |
| piilo-holdout-every25-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 46 | – | – | – | 0 | – |
| piilo-val-every25-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| piilo-val-every25-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 55 | – | – | – | 0 | – |
| piilo-val-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 55 | 8 | – | 0.0285 | 239 | – |
| piilo-val-every25-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 55 | 8 | – | 0.2 | 24 | – |
| piilo-val-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 55 | 8 | – | 0.14 | 43 | – |
| piilo-val-every25-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 55 | – | – | – | 0 | – |
| privy-all-every10-ai_gateway.json | ai_gateway – | not run: BENCH_GATEWAY_PYTHON is not set | span | – | – | – | – | – | – |
| privy-all-every10-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 2816 | 90 | 0.2778 | 0.3788 | 41 | – |
| privy-all-every10-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 2816 | 1076 | 0.2862 | 0.9359 | 22 | – |
| privy-all-every10-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 2816 | 1166 | 0.1921 | 0.4176 | 350 | – |
| privy-all-every10-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 2816 | 1076 | 0.473 | 0.5266 | 1060 | – |
| privy-all-every10-secret_scan.json | secret-scan 0.4.2 | measured (kept from an earlier pass of this OUT) | span | 2816 | 90 | 0.0 | – | 0 | – |

## New PII sets: nym and DialogPII

| Result | Scanner | Status | Level | Cases | Spans | Recall strict | Precision | FP | Snippet level |
|---|---|---|---|---:|---:|---|---|---:|---|
| nym-dev-every5-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 99727 | 301008 | 0.1975 | 0.9936 | 384 | – |
| nym-dev-every25-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 20001 | 60064 | 0.1974 | 0.9941 | 70 | – |
| nym-dev-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 20001 | 58575 | 0.5324 | 0.5971 | 30447 | – |
| nym-dev-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 20001 | 58575 | 0.424 | 0.8936 | 2733 | – |
| dialogpii-dev-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 1980 | 24733 | 0.0623 | 0.9969 | 5 | – |
| dialogpii-dev-full-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 1980 | 24733 | 0.5811 | 0.1227 | 116891 | – |
| dialogpii-dev-full-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 1980 | 24733 | 0.3457 | 0.6503 | 5087 | – |
| nym-val-every5-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 30288 | 101550 | 0.1975 | 0.9944 | 111 | – |
| nym-val-every25-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 6192 | 20784 | 0.1954 | 0.9965 | 14 | – |
| nym-val-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 6192 | 20300 | 0.5366 | 0.5876 | 10770 | – |
| nym-val-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 6192 | 20300 | 0.4183 | 0.887 | 999 | – |
| dialogpii-val-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 616 | 7180 | 0.065 | 0.9769 | 12 | – |
| dialogpii-val-full-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 616 | 7180 | 0.5811 | 0.1258 | 33242 | – |
| dialogpii-val-full-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 616 | 7180 | 0.3677 | 0.6399 | 1618 | – |
| nym-holdout-every5-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 31294 | 114963 | 0.1955 | 0.995 | 111 | – |
| nym-holdout-every25-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 6211 | 22850 | 0.1946 | 0.9959 | 18 | – |
| nym-holdout-every25-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 6211 | 22383 | 0.521 | 0.59 | 11649 | – |
| nym-holdout-every25-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 6211 | 22383 | 0.4158 | 0.8569 | 1439 | – |
| dialogpii-holdout-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 638 | 7993 | 0.0867 | 0.9986 | 1 | – |
| dialogpii-holdout-full-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 638 | 7993 | 0.5995 | 0.1304 | 36994 | – |
| dialogpii-holdout-full-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 638 | 7993 | 0.4235 | 0.6466 | 2010 | – |
| nym-dev-every125-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 3894 | 11677 | 0.1983 | 0.9953 | 11 | – |
| nym-dev-every125-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 3894 | 11677 | 0.4678 | 0.5094 | 5750 | – |
| nym-val-every125-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 1225 | 4162 | 0.1994 | 0.9963 | 3 | – |
| nym-val-every125-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 1225 | 4162 | 0.4563 | 0.5307 | 1865 | – |
| nym-holdout-every125-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 1239 | 4583 | 0.1949 | 0.9977 | 2 | – |
| nym-holdout-every125-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 1239 | 4583 | 0.4615 | 0.4904 | 2329 | – |
| dialogpii-dev-every5-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 366 | 4638 | 0.0701 | 0.9942 | 2 | – |
| dialogpii-dev-every5-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 366 | 4638 | 0.5017 | 0.1046 | 22454 | – |
| dialogpii-val-every5-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 106 | 1288 | 0.0458 | 1.0 | 0 | – |
| dialogpii-val-every5-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 106 | 1288 | 0.5256 | 0.1111 | 6154 | – |
| dialogpii-holdout-every5-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 124 | 1460 | 0.1027 | 1.0 | 0 | – |
| dialogpii-holdout-every5-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 124 | 1460 | 0.5658 | 0.1072 | 7759 | – |

## Structured corpus (targeted regression benchmark: written for the known gaps of maisecrets, not independent evidence of competitive superiority (docs/BENCHMARK-STRUCTURED.md))

| Result | Scanner | Status | Level | Cases | Spans | Recall strict | Precision | FP | Snippet level |
|---|---|---|---|---:|---:|---|---|---:|---|
| structured-dev-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 2201 | 11490 | 0.6376 | 0.9529 | 370 | – |
| structured-dev-full-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 2201 | 10071 | 0.5235 | 0.6217 | 5192 | – |
| structured-dev-full-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 2201 | 11490 | 0.445 | 0.6589 | 3073 | – |
| structured-dev-full-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 2201 | 10071 | 0.4485 | 0.6351 | 2957 | – |
| structured-val-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 1543 | 8758 | 0.6218 | 0.9621 | 219 | – |
| structured-val-full-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 1543 | 7753 | 0.5217 | 0.6598 | 3451 | – |
| structured-val-full-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 1543 | 8758 | 0.4404 | 0.6731 | 2189 | – |
| structured-val-full-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 1543 | 7753 | 0.4474 | 0.663 | 2020 | – |
| structured-b-holdout-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 2000 | 8034 | 0.5336 | 0.9797 | 93 | – |
| structured-b-holdout-full-presidio.json | presidio 2.2.364 | measured (kept from an earlier pass of this OUT) | span | 2000 | 6139 | 0.555 | 0.6991 | 2796 | – |
| structured-b-holdout-full-preserve.json | preserve 0.6.1 | measured (kept from an earlier pass of this OUT) | span | 2000 | 8034 | 0.5307 | 0.7414 | 1783 | – |
| structured-b-holdout-full-pii_anon.json | pii-anon 1.7.0rc1 | measured (kept from an earlier pass of this OUT) | span | 2000 | 6139 | 0.4787 | 0.5336 | 3003 | – |

Label: targeted regression benchmark: written for the known gaps of maisecrets, not independent evidence of competitive superiority (docs/BENCHMARK-STRUCTURED.md).

## New secret sets: GitHub issues and the catalog examples

| Result | Scanner | Status | Level | Cases | Spans | Recall strict | Precision | FP | Snippet level |
|---|---|---|---|---:|---:|---|---|---:|---|
| ghissues-dev-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | snippet + span | 25387 | 3944 | 0.714 | 0.0752 | 35220 | precision 0.6711, precision_secret_findings 0.7307 |
| ghissues-dev-full-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | snippet + span | 25387 | 3944 | 0.2936 | 0.123 | 10348 | precision 0.4956, precision_secret_findings 0.4956 |
| ghissues-dev-full-gitleaks.json | gitleaks 8.30.1 | measured (kept from an earlier pass of this OUT) | snippet + span | 25387 | 3944 | 0.5274 | 0.4414 | 2613 | precision 0.9065, precision_secret_findings 0.9065 |
| ghissues-dev-full-betterleaks.json | betterleaks 1.9.0 | measured (kept from an earlier pass of this OUT) | snippet + span | 25387 | 3944 | 0.5454 | 0.2456 | 6650 | precision 0.6547, precision_secret_findings 0.6547 |
| ghissues-dev-full-trufflehog.json | trufflehog 3.99.2 | measured (kept from an earlier pass of this OUT) | snippet + span | 25387 | 3944 | 0.1164 | 0.2811 | 1207 | precision 0.6851, precision_secret_findings 0.6851 |
| ghissues-dev-full-kingfisher.json | kingfisher 2.11.1 | measured (kept from an earlier pass of this OUT) | snippet + span | 25387 | 3944 | 0.2028 | 0.2875 | 1965 | precision 0.81, precision_secret_findings 0.81 |
| ghissues-dev-full-kingfisher1.json | kingfisher 1.113.0 | measured (kept from an earlier pass of this OUT) | snippet + span | 25387 | 3944 | 0.2896 | 0.2992 | 3033 | precision 0.8176, precision_secret_findings 0.8176 |
| ghissues-dev-full-noseyparker.json | noseyparker 0.24.0 | measured (kept from an earlier pass of this OUT) | snippet + span | 25387 | 3944 | 0.2944 | 0.2041 | 4760 | precision 0.6075, precision_secret_findings 0.6075 |
| ghissues-holdout-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | snippet + span | 25401 | 3761 | 0.72 | 0.0745 | 34082 | precision 0.6557, precision_secret_findings 0.7122 |
| ghissues-holdout-full-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | snippet + span | 25401 | 3761 | 0.2943 | 0.1201 | 10480 | precision 0.4834, precision_secret_findings 0.4834 |
| ghissues-holdout-full-gitleaks.json | gitleaks 8.30.1 | measured (kept from an earlier pass of this OUT) | snippet + span | 25401 | 3761 | 0.5323 | 0.4061 | 2886 | precision 0.8895, precision_secret_findings 0.8895 |
| ghissues-holdout-full-betterleaks.json | betterleaks 1.9.0 | measured (kept from an earlier pass of this OUT) | snippet + span | 25401 | 3761 | 0.5456 | 0.2293 | 6890 | precision 0.6321, precision_secret_findings 0.6321 |
| ghissues-holdout-full-trufflehog.json | trufflehog 3.99.2 | measured (kept from an earlier pass of this OUT) | snippet + span | 25401 | 3761 | 0.1231 | 0.2263 | 1586 | precision 0.66, precision_secret_findings 0.66 |
| ghissues-holdout-full-kingfisher.json | kingfisher 2.11.1 | measured (kept from an earlier pass of this OUT) | snippet + span | 25401 | 3761 | 0.2175 | 0.3481 | 1485 | precision 0.7891, precision_secret_findings 0.7891 |
| ghissues-holdout-full-kingfisher1.json | kingfisher 1.113.0 | measured (kept from an earlier pass of this OUT) | snippet + span | 25401 | 3761 | 0.2965 | 0.3231 | 2719 | precision 0.7833, precision_secret_findings 0.7833 |
| ghissues-holdout-full-noseyparker.json | noseyparker 0.24.0 | measured (kept from an earlier pass of this OUT) | snippet + span | 25401 | 3761 | 0.3111 | 0.206 | 4819 | precision 0.5905, precision_secret_findings 0.5905 |
| catalogs-all-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.619 | 1.0 | 0 | – |
| catalogs-all-full-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.2354 | 1.0 | 0 | – |
| catalogs-all-full-gitleaks.json | gitleaks 8.30.1 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.451 | 1.0 | 0 | – |
| catalogs-all-full-betterleaks.json | betterleaks 1.9.0 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.4613 | 1.0 | 0 | – |
| catalogs-all-full-trufflehog.json | trufflehog 3.99.2 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.1233 | 1.0 | 0 | – |
| catalogs-all-full-kingfisher.json | kingfisher 2.11.1 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.219 | 1.0 | 0 | – |
| catalogs-all-full-kingfisher1.json | kingfisher 1.113.0 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.2776 | 1.0 | 0 | – |
| catalogs-all-full-noseyparker.json | noseyparker 0.24.0 | measured (kept from an earlier pass of this OUT) | span | 11902 | 11902 | 0.0981 | 1.0 | 0 | – |
| catalogs-example-all-full-maisecrets.json | maisecrets 0.9.36+5efc232e | measured (kept from an earlier pass of this OUT) | span | 5951 | 5951 | 0.6411 | 0.9676 | 135 | – |
| catalogs-example-all-full-detect_secrets.json | detect-secrets 1.5.0 | measured (kept from an earlier pass of this OUT) | span | 5951 | 5951 | 0.2769 | 0.9543 | 120 | – |
| catalogs-example-all-full-gitleaks.json | gitleaks 8.30.1 | measured (kept from an earlier pass of this OUT) | span | 5951 | 5951 | 0.4841 | 0.9763 | 73 | – |
| catalogs-example-all-full-betterleaks.json | betterleaks 1.9.0 | measured (kept from an earlier pass of this OUT) | span | 5951 | 5951 | 0.5108 | 0.9688 | 103 | – |
| catalogs-example-all-full-trufflehog.json | trufflehog 3.99.2 | measured (kept from an earlier pass of this OUT) | span | 5951 | 5951 | 0.1875 | 0.9754 | 31 | – |
| catalogs-example-all-full-kingfisher.json | kingfisher 2.11.1 | measured (kept from an earlier pass of this OUT) | span | 5951 | 5951 | 0.3697 | 0.988 | 28 | – |
| catalogs-example-all-full-kingfisher1.json | kingfisher 1.113.0 | measured (kept from an earlier pass of this OUT) | span | 5951 | 5951 | 0.5034 | 0.9753 | 79 | – |
| catalogs-example-all-full-noseyparker.json | noseyparker 0.24.0 | measured (kept from an earlier pass of this OUT) | span | 5951 | 5951 | 0.2349 | 0.8802 | 221 | – |
