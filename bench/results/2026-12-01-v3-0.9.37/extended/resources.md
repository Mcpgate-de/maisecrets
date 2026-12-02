## Speed and resources

Machine: AMD EPYC 9645 96-Core Processor, 8 CPUs, 15.6 GB RAM, Linux 6.12.118+deb13-amd64. Load average 0.2 at the start, 1.0 at the end. One scanner after the other; peak RSS of the scanner's process tree.

| Scanner | Text | Mode | Cold start ms | Warm median ms | Warm p95 ms | Peak RSS MB |
|---|---|---|---:|---:|---:|---:|
| maisecrets | prompt | warm process | 117.1 | 0.659 | 0.869 | 24.3 |
| maisecrets | tool_10kb | warm process | 261.0 | 94.55 | 98.922 | 26.4 |
| maisecrets | tool_1mb | warm process | 9324.9 | 8790.052 | 8790.052 | 295.6 |
| presidio | prompt | warm process | 2857.4 | 17.68 | 19.369 | 767.4 |
| presidio | tool_10kb | warm process | 2527.7 | 516.34 | 545.824 | 796.3 |
| presidio | tool_1mb | warm process | 154481.7 | 166878.67 | 166878.67 | 4715.6 |
| preserve | prompt | warm process | 12006.2 | 696.002 | 917.402 | 1950.7 |
| preserve | tool_10kb | warm process | 15134.9 | 4118.375 | 5065.8 | 1951.3 |
| preserve | tool_1mb | warm process | 59308.5 | 54725.076 | 54725.076 | 1955.6 |
| pii_anon | prompt | warm process | 534.8 | 1.305 | 1.901 | 56.7 |
| pii_anon | tool_10kb | warm process | 366.8 | 35.423 | 38.783 | 57.3 |
| pii_anon | tool_1mb | warm process | 5088.7 | 4869.752 | 4869.752 | 143.1 |
| gitleaks | prompt | process per run | 531.7 | 419.114 | 473.347 | 64.1 |
| gitleaks | tool_10kb | process per run | 410.7 | 385.069 | 391.42 | 65.4 |
| gitleaks | tool_1mb | process per run | 650.1 | 738.239 | 670.874 | 66.6 |
| betterleaks | prompt | process per run | 391.2 | 309.662 | 329.075 | 48.2 |
| betterleaks | tool_10kb | process per run | 329.4 | 336.016 | 338.564 | 52.2 |
| betterleaks | tool_1mb | process per run | 588.3 | 592.458 | 584.105 | 61.0 |
| trufflehog | prompt | process per run | 1885.4 | 1757.72 | 1844.254 | 202.4 |
| trufflehog | tool_10kb | process per run | 1698.0 | 1707.274 | 1726.026 | 207.2 |
| trufflehog | tool_1mb | process per run | 1872.6 | 1816.68 | 1787.176 | 261.0 |
| detect_secrets | prompt | warm process | 166.2 | 2.155 | 3.128 | 33.3 |
| detect_secrets | tool_10kb | warm process | 131.2 | 31.572 | 32.275 | 33.6 |
| detect_secrets | tool_1mb | warm process | 2816.9 | 2795.828 | 2795.828 | 51.4 |
| kingfisher | prompt | process per run | 4984.4 | 5022.548 | 5184.112 | 102.9 |
| kingfisher | tool_10kb | process per run | 5072.4 | 4747.757 | 4805.356 | 103.1 |
| kingfisher | tool_1mb | process per run | 4869.7 | 4790.266 | 4749.826 | 144.8 |
| noseyparker | prompt | process per run | 698.1 | 498.858 | 579.703 | 267.6 |
| noseyparker | tool_10kb | process per run | 498.1 | 489.139 | 504.548 | 267.5 |
| noseyparker | tool_1mb | process per run | 528.7 | 481.141 | 476.539 | 282.4 |
| maisecrets_ner | – | not installed here (its environment variable is not set) | | | | |

| Scanner | Install footprint | Disk MB | Model files MB | torch | Network at run time | GPU |
|---|---|---:|---:|---|---|---|
| maisecrets | maisecrets/ of the candidate (Python standard library only) | 4.8 | 0 | no | no (standard library, no network code in the detector) | not used (CPU only) |
| presidio | its virtual environment | 878.4 | 424.5 | no | not blocked, not observed | not used (CPU only) |
| preserve | its virtual environment | 302.0 | 0.0 | no | not blocked, not observed | not used (CPU only) |
| pii_anon | its virtual environment | 91.9 | 0.0 | no | not blocked, not observed | not used (CPU only) |
| gitleaks | the release binary | 20.9 | 0 | no | not blocked on Linux (validation off by flag) | not used (CPU only) |
| betterleaks | the release binary | 23.1 | 0 | no | not blocked on Linux (validation off by flag) | not used (CPU only) |
| trufflehog | the release binary | 34.8 | 0 | no | not blocked on Linux (validation off by flag) | not used (CPU only) |
| detect_secrets | its virtual environment | 15.4 | 0.0 | no | not blocked, not observed | not used (CPU only) |
| kingfisher | the release binary | 34.9 | 0 | no | not blocked on Linux (validation off by flag) | not used (CPU only) |
| noseyparker | the release binary | 40.7 | 0 | no | not blocked on Linux (validation off by flag) | not used (CPU only) |

Each scanner ran alone under the host lock, after three quiet minutes; the load average above is the highest of the single runs (per_scanner_load_average in resources.json).
