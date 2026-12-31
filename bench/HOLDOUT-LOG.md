# Holdout log

Each run on the private frozen holdout adds one row here (`bench/run.py --source holdout`). The holdout is not used to
write rules (docs/BENCHMARK-V1.md, "Splits"). A row names the scanner, its version and commit, and the totals; it
holds no case and no value. Many rows between two releases are a warning sign: each run tells a little about the
holdout.

On 2026-10-19 the generator of German tax ids was fixed (its values failed the IdNr rules): the four tax ids of the
holdout changed, and so did `bench/holdout.manifest`. Rows from before that commit measured the old values.

From now on the holdout runs only on a release candidate (docs/BENCHMARK-V1.md, "Splits"); the rows below were taken
while V1 was set up. A holdout V2 will be written and sealed after the current round of rule changes.

| Date | Scanner | Source | Cases | Recall, strict | Precision | FP |
|---|---|---|---|---|---|---|
| 2026-10-19 | maisecrets 0.6.39 a6846dc35417147451e75bb8920ba3b2d9927b48 | holdout | 80 | 0.8333 | 1.0 | 0 |
| 2026-10-19 | maisecrets 0.6.30 3b29d0593d69906a305d00d92dde50a81a9c2ceb | holdout | 80 | 0.8333 | 1.0 | 0 |
| 2026-10-19 | maisecrets 0.6.39 a6846dc35417147451e75bb8920ba3b2d9927b48 | holdout | 80 | 0.875 | 1.0 | 0 |
| 2026-10-19 | maisecrets 0.6.30 305a3747ae9a37d12d50fbce255132edbd8ff142 | holdout | 80 | 0.875 | 1.0 | 0 |
| 2026-10-19 | maisecrets 0.6.30 af36b94b6ec834c6f6e3bbefaabd5c4ff4f55765 | holdout | 80 | 0.875 | 1.0 | 0 |
| 2026-10-19 | maisecrets 0.6.30 69d99234af19ab7cbc458ddbf9fd4d721b15bdd9 | holdout | 80 | 0.875 | 1.0 | 0 |
| 2026-10-21 | maisecrets 0.7.4 4be44e6063cc2fc1174310473d849ce71d51105b | holdout-v2 | 872 | 0.6256 | 0.9955 | 3 |
| 2026-10-22 | maisecrets 0.7.6 bef132cf917b93069175ee8474e54cfcffe64e89 | holdout-v2 | 872 | 0.6256 | 0.9955 | 3 |
| 2026-10-22 | maisecrets 0.7.7 8888a849a2764d18f6ff5c444fb7bc357034d04f | holdout-v2 | 872 | 0.6256 | 0.9955 | 3 |
| 2026-10-22 | maisecrets 0.7.8 b4693b7fd2f4e164f70e80762a3a47e2a765a728 | holdout-v2 | 872 | 0.6256 | 0.9955 | 3 |
| 2026-10-22 | maisecrets 0.7.9 5c2ba8af1b3b65d6d8c74ccf33dbb8f0ce5bf6c9 | holdout-v2 | 872 | 0.6256 | 0.9955 | 3 |
| 2026-10-23 | maisecrets 0.7.10 d09a84fb1583b9ebd0a861971bf55185d3ec313a | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-23 | maisecrets 0.7.11 cd2ed400baa3e1500ae69a849f4253e88dfc8080 | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-23 | maisecrets 0.7.12 fca8f5f2b1961eb0c9843f86dc88a80cf0f89c09 | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-23 | maisecrets 0.7.13 49d1dde63f085e7e2a3ce0d1db09d0a6e342e0a3 | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-23 | maisecrets 0.7.14 b71d43df355d97488ae19f9eea61c1eba1512c28 | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-23 | maisecrets 0.7.16 61caedd9ddf8b25637ef0431cf2a0df8d2389b9c | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-23 | maisecrets 0.7.17 8592ed0eacac46491570164c80bd66bf59839cd1 | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-23 | maisecrets 0.7.18 8c134595d7cc6029d6b38178da83bde2fe1f3eae | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-23 | maisecrets 0.7.19 2912042e78f9eb9c7c31e27b9c8a3b79f3d08faf | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-24 | maisecrets 0.7.20 ddc430568dfb332cce7bde02f99a9319656f8cc1 | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-24 | maisecrets 0.8.0 73c695a04d25ac3acb22f350cc49de915a176d1e | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |
| 2026-10-25 | maisecrets 0.8.1 4f726f59fb85fb7916698e3ef30ed150500072e8 | holdout-v2 | 872 | 0.6329 | 0.9956 | 3 |

## GitHub-issues holdout (sealed 2026-10-25)

The holdout half of the GitHub-issues secret set ("Secret Leak Detection in Software Issue Reports using LLMs", MSR 2026, Zenodo records 17430335 and
19622962, CC BY 4.0, credited as listed in the record;
`bench/ghissues.py`). The data stays outside the repository; nobody reads a holdout case, and a run gives totals only.

- Source: `Secret-Leak-Detection-Issue-Report.zip`, sha256 `0512d4aebc0612c161e9036d26746573acc00fb8a29d7fe3d8156486de559cbf`
  (md5 `af40bd3329508fb47ed1b37143fd43df`, as Zenodo lists it), member `Data/main_data.csv`, 54,203 rows.
- Split rule: the issue id is `<owner>/<repo>#<number>` from the issue url, owner and repository in lower case. The
  issue is `holdout` when `int(HMAC-SHA256(key=SALT, msg=issue id).hexdigest()[:8], 16)` is odd, else `dev`.
  SALT = `maisecrets/ghissues/2026-10-25`. One issue never lies in both halves.
- Sealed on 2026-10-25, before any case was read (only the column inventory and counts of the whole file were taken):
  - `dev/cases.jsonl` sha256 `3af20af9a17e748d63a4c7899056c24652127ecd4117fb11e752711ac66ab02d`: 25,340 issues,
    27,080 rows, 2,961 true;
  - `holdout/cases.jsonl` sha256 `ff6689f2dd5fe5a6050e95f7bee090eadbef7c40ae0723ef47d9ad268fc28aed`: 25,340 issues,
    27,123 rows, 2,912 true.
- 24 of 5,815 distinct true values occur in both halves (the same secret in two issues).
- The core rule and the class map of the loader were fixed on aggregate counts of the dev half only.

Recall strict and precision of a run are counted as `bench/ghissues.py` counts them (snippet level: a finding
on a labelled candidate); FP = findings on a false candidate.

## nym and DialogPII holdouts (sealed 2026-10-25)

Two external PII sets for gap discovery (`bench/nym.py`, `bench/dialogpii.py`, `bench/sealed.py`). The data stays
outside the repository. Each set has three sealed splits: `dev` (read by aggregates and shapes), `val` (aggregate
counts only) and `holdout` (never read, totals only). Rule: the first 8 hex digits of HMAC-SHA256(key=SALT, msg=group)
modulo 10; 0-5 `dev`, 6-7 `val`, 8-9 `holdout`. Both were sealed before any example was read (only the file
inventory, the record keys and aggregate counts of the whole files were taken).

**nym** (`Wismut/nym-pii-multilingual-data`, revision `abe23bf08c305f5824b1643dc4f079f06ccb2ad1`, MIT): the files
`train.jsonl` `ca04c6c5…`, `validation.jsonl` `2970f8ea…`, `test.jsonl` `7b07818e…` (sha256 = the LFS ids), 805,000
rows. SALT = `maisecrets/nym/2026-10-25`. The group is the sequence of a row's labels in text order (5,444 sequences
for the card's 5,959 template shapes), so the fills of one template stay in one split; a row without a span is grouped
by its letters. A first seal with a finer key (143,535 groups) was discarded unread.

- `dev/cases.jsonl` sha256 `234eeac791def8fbc5b4980531d6e0bddbcc39617b9f99298f96f1e48b87d3cc`: 498,485 rows, 10,110 groups;
- `val/cases.jsonl` sha256 `84c5989f805bbba4b3b885e4403e6bcc6e97a4b8071501facd31d76aeb403ec9`: 150,883 rows, 3,427 groups;
- `holdout/cases.jsonl` sha256 `5d4a711b9d732a4111a808f8a03af42dc4120a1bcb0de091ea43d6e4d8ea0fee`: 155,632 rows, 3,469 groups.

**DialogPII** (Zenodo record 20863452, version 1.0, doi:10.5281/zenodo.20863452, CC BY 4.0): `DialogPII.zip` sha256
`70e7d3a419e40034352af550c4d5658fc5f8b663b6731fec689c28b236c9221c` (md5 `6b034ea96364a3f638133eefee3ee481`, as Zenodo
lists it), 3,234 dialogues (147 per language and form, 11 languages, the original and the transcript).
SALT = `maisecrets/dialogpii/2026-10-25`. The group is `<scenario>/<chat_number>`, so a dialogue lies in one split in
every language and in both forms.

- `dev/cases.jsonl` sha256 `f38e81019e73a68913668325deb10505e981d4cdbec37c49e1a8c3cb60b73447`: 1,980 dialogues, 90 groups;
- `val/cases.jsonl` sha256 `0521ea3f6b60a2cd96a0a5cdb81d8ed728590c2bfbb90d0c42283f6aca5b1605`: 616 dialogues, 28 groups;
- `holdout/cases.jsonl` sha256 `bb5ea2d32d6a838fb8de0e149f3ceb6f47c857a2873b744016196ab50f4a7421`: 638 dialogues, 29 groups.

The label maps of both loaders were fixed on aggregate counts of `dev` only. nym's holdout runs on the sample
`--every 5 --sample-salt v3/`, DialogPII's in full.

## Structured corpus, set B (sealed 2026-10-25)

The independent holdout of the structured corpus (docs/BENCHMARK-STRUCTURED.md, "The holdout SPEC"). A second author
wrote its templates, field-name vocabulary and value generators from the SPEC alone. The attestation in the private
directory says: role "independent set-B author agent" (no name), date 2026-10-25, `seen_set_a: false`,
`seen_miss_lists: false`. The templates, the generators and the cases stay private; nobody reads a case or a list of
its misses, and a run gives totals only (`bench/structured_b.py`, `bench/run.py --source structured-b`).

- `cases.jsonl` sha256 `bdcb963988f169d65089305783b1507d1b8e31c16e1ce055466f996de57c03b9`; `bench/structured_b.py` refuses any other file.
- Seed 20261025. The sha256 of the private build files: `build.py` `c9d7d84174a9f522…`,
  `templates.py` `2ba8153bcd708626…`, `vocab.py` `4ff7cf3ec18eb8a2…`,
  `values.py` `526d4246a71e1612…`, `sources.csv` `e143005086f0c041…`.
- 2000 cases: 1500 positive, 500 negative; channel prompt 378, tool 1622.
- Scored spans per class: pii.address 630, pii.bank_account 255, pii.birth_date 556, pii.card 505, pii.iban 550, pii.ip 505, pii.name 1166, pii.national_id 479, pii.phone 762, pii.tax_id 241, pii.username 490, secret.connection_string 528, secret.password 526, secret.private_key 324, secret.token 517. Neutral spans: pii.address 327, pii.email 366.
- Cases per format: code 133, csv 133, env 134, html 133, http 133, ini 134, json 134, log 133, markdown 133, query 133, sql 133, toml 134, tsv 133, xml 133, yaml 134.
- Cases per field-name language: de 223, en 223, es 222, fr 222, it 222, nl 222, pl 222, pt 222, sv 222.
- Spans per field-name style: abbrev 923, camel 739, dotted 918, doubled 934, human 811, kebab 783, pascal 910, prefixed 956, snake 716, upper 1037.
- Negative cases per kind: company_contact 59, config_default 60, enum_role 59, event_date 59, fixture 60, hash 59, masked 60, placeholder 60, private_ip 60, schema_doc 60, uuid 60, version_build 60.

## Runs on the sealed holdouts of the external and structured sets

Each run on one of the holdouts above adds one row here (`bench/run.py --split holdout` for ghissues, nym and
DialogPII; `--source structured-b` for set B). The rows of 2026-10-25 marked "not published" were taken while the
sets were built, on development commits; they are listed so that every look at a holdout is counted. Their totals
are not published: the numbers of record come from the release baseline (`scripts/extended_baseline.py`).

| Date | Scanner | Source | Cases | Recall, strict | Precision | FP |
|---|---|---|---|---|---|---|
| 2026-10-25 | maisecrets 0.7.2 4f726f59fb85fb7916698e3ef30ed150500072e8 | ghissues | 25401 | not published | not published | – |
| 2026-10-25 | detect-secrets 1.5.0 | ghissues | 25401 | not published | not published | – |
| 2026-10-25 | gitleaks 8.30.1 | ghissues | 25401 | not published | not published | – |
| 2026-10-25 | betterleaks 1.9.0 | ghissues | 25401 | not published | not published | – |
| 2026-10-25 | trufflehog 3.99.2 | ghissues | 25401 | not published | not published | – |
| 2026-10-25 | kingfisher 2.11.1 | ghissues | 25401 | not published | not published | – |
| 2026-10-25 | kingfisher 1.113.0 | ghissues | 25401 | not published | not published | – |
| 2026-10-25 | noseyparker 0.24.0 | ghissues | 25401 | not published | not published | – |
| 2026-10-25 | maisecrets 0.7.2 2da66c0c3886ba853b860c2f877501830c03eacc | dialogpii | 638 | not published | not published | – |
| 2026-10-25 | maisecrets 0.7.2 2da66c0c3886ba853b860c2f877501830c03eacc | nym | 31294 | not published | not published | – |
| 2026-10-25 | presidio 2.2.364  | nym | 6211 | 0.521 | 0.59 | 11649 |
| 2026-10-25 | pii-anon 1.7.0rc1 2171ace5847a0d2add555419c02b41c47155cabe | nym | 6211 | 0.4158 | 0.8569 | 1439 |
| 2026-10-25 | presidio 2.2.364  | dialogpii | 638 | 0.5995 | 0.1304 | 36994 |
| 2026-10-25 | pii-anon 1.7.0rc1 2171ace5847a0d2add555419c02b41c47155cabe | dialogpii | 638 | 0.4235 | 0.6466 | 2010 |
| 2026-10-25 | presidio 2.2.364  | structured-b | 2000 | 0.555 | 0.6991 | 2796 |
| 2026-10-25 | preserve 0.6.1 01dbd7710de79e21bef851aaa8b6cbfb4b1188ad | structured-b | 2000 | 0.5307 | 0.7414 | 1783 |
| 2026-10-25 | pii-anon 1.7.0rc1 2171ace5847a0d2add555419c02b41c47155cabe | structured-b | 2000 | 0.4787 | 0.5336 | 3003 |
| 2026-10-25 | detect-secrets 1.5.0  | ghissues | 25401 | 0.2943 | 0.4834 | 1528 |
| 2026-10-25 | gitleaks 8.30.1  | ghissues | 25401 | 0.5323 | 0.8895 | 245 |
| 2026-10-25 | betterleaks 1.9.0  | ghissues | 25401 | 0.5456 | 0.6321 | 1193 |
| 2026-10-25 | trufflehog 3.99.2  | ghissues | 25401 | 0.1231 | 0.66 | 239 |
| 2026-10-25 | kingfisher 2.11.1  | ghissues | 25401 | 0.2175 | 0.7891 | 212 |
| 2026-10-25 | kingfisher 1.113.0  | ghissues | 25401 | 0.2965 | 0.7833 | 359 |
| 2026-10-25 | noseyparker 0.24.0  | ghissues | 25401 | 0.3111 | 0.5905 | 867 |
| 2026-10-25 | preserve 0.6.1 01dbd7710de79e21bef851aaa8b6cbfb4b1188ad | nym | 1239 | 0.4615 | 0.4904 | 2329 |
| 2026-10-25 | preserve 0.6.1 01dbd7710de79e21bef851aaa8b6cbfb4b1188ad | dialogpii | 124 | 0.5658 | 0.1072 | 7759 |
| 2026-10-26 | maisecrets 0.8.2 a52ea5a814dcd140498d0e5c1cacda33d8615935 (gate stopped: CPU time, two spans worse) | holdout-v2 | 872 | 0.6473 | 0.9957 | 3 |
| 2026-10-26 | maisecrets 0.8.2 357bbe2429be50fefd8033b1dac4b9432527de40 (gate stopped: two spans worse) | holdout-v2 | 872 | 0.6473 | 0.9957 | 3 |
| 2026-10-26 | maisecrets 0.8.2 097e68dd8960b4ca37c3d3c605920dd691c51ed4 | holdout-v2 | 872 | 0.6473 | 0.9957 | 3 |
| 2026-10-26 | maisecrets 0.8.2 097e68dd8960b4ca37c3d3c605920dd691c51ed4 | nym | 31294 | 0.1863 | 0.9954 | 97 |
| 2026-10-26 | maisecrets 0.8.2 097e68dd8960b4ca37c3d3c605920dd691c51ed4 | nym | 6211 | 0.1859 | 0.996 | 17 |
| 2026-10-26 | maisecrets 0.8.2 097e68dd8960b4ca37c3d3c605920dd691c51ed4 | dialogpii | 638 | 0.04 | 1.0 | 0 |
| 2026-10-26 | maisecrets 0.8.2 097e68dd8960b4ca37c3d3c605920dd691c51ed4 | structured-b | 2000 | 0.5286 | 0.9797 | 92 |
| 2026-10-26 | maisecrets 0.8.2 097e68dd8960b4ca37c3d3c605920dd691c51ed4 | ghissues | 25401 | 0.7198 | 0.6514 | 1468 |
| 2026-10-26 | maisecrets 0.8.2 097e68dd8960b4ca37c3d3c605920dd691c51ed4 | nym | 1239 | 0.1859 | 0.9976 | 2 |
| 2026-10-26 | maisecrets 0.8.2 097e68dd8960b4ca37c3d3c605920dd691c51ed4 | dialogpii | 124 | 0.0507 | 1.0 | 0 |
| 2026-10-29 | maisecrets 0.7.2 1f9724adb2cbe3f54dba1719cd5eef0c82be2e00 (gate stopped: no PyYAML for the catalog coverage) | holdout-v2 | 872 | 0.6473 | 0.9957 | 3 |
| 2026-10-29 | maisecrets 0.7.2 1f9724adb2cbe3f54dba1719cd5eef0c82be2e00 | holdout-v2 | 872 | 0.6473 | 0.9957 | 3 |
| 2026-10-30 | maisecrets 0.7.2 4496bb984a86239c3059d332589550b8a8acd40f (gate stopped: a damaged catalog clone) | holdout-v2 | 872 | 0.6473 | 0.9957 | 3 |
| 2026-10-30 | maisecrets 0.7.2 4496bb984a86239c3059d332589550b8a8acd40f | holdout-v2 | 872 | 0.6473 | 0.9957 | 3 |
| 2026-10-30 | maisecrets 0.7.2 460b3fb8740a360a753504d57123f0adc610eb94 (gate stopped: us-claim-number false alarms on Mendeley and Nemotron) | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-10-30 | maisecrets 0.7.2 c35e409985217157c4f14a96ab6333a6cad75999 (gate stopped: two IP addresses lost on Nemotron) | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-10-30 | maisecrets 0.7.2 0cbbde0f03da21106501abb388264640427abae1 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-10-31 | maisecrets 0.7.2 74f3ba0815eedb65056f99cfda8a6cb5c459498d (gate stopped after the holdout: the catalog step had no PyYAML) | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-10-31 | maisecrets 0.7.2 74f3ba0815eedb65056f99cfda8a6cb5c459498d | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-01 | maisecrets 0.7.2 3c96e609a832f88efe63e7c376d966b7491b48eb | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-01 | maisecrets 0.7.2 05f9d2e28cba04a736fabb4986bb70f28711717d | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-01 | maisecrets 0.7.2 be9e96bd0f072f916955c69b3b0f5665328888e7 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-02 | maisecrets 0.7.2 e4871abed495b460d41ec791538320cb7ecf9825 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-02 | maisecrets 0.7.2 60e03307c50025bc81dcc088cd846042c8b68cd9 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-02 | maisecrets 0.7.2 ee5482520bc1a7a6cbf6017a2eb274d0fa3e3423 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-03 | maisecrets 0.8.12+db679e02 db679e025a427952b8c5bd686447b40ee2bd528e | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-03 | maisecrets 0.8.14+e3c4fa2e e3c4fa2e1e1616c23e5c529ebb7bd4e69124da12 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-03 | maisecrets 0.8.15+821267ca 821267cab991bf4d1033e97927045b4e8827353c | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-04 | maisecrets 0.8.16+038b2510 038b251035372cc47406f0539c42ada1ed260710 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-04 | maisecrets 0.8.17+d5c39aa5 d5c39aa5ca9444bebc7bcc7ddba1b6e8e5a45502 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-04 | maisecrets 0.8.18+5e1b19b8 5e1b19b8ef67ce8ae6ca87fb0403b584849319d7 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-04 | maisecrets 0.8.19+5a236e37 5a236e371ac9aa8a697fbacaab6ef19b16b1c9af | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-04 | maisecrets 0.8.20+a472d6cf a472d6cf5f0156a6043df9225620bffdf2bff503 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-05 | maisecrets 0.8.21+b162ac4d b162ac4d1136ebaa7631d978b4513c8f604c7969 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-05 | maisecrets 0.8.22+46936b71 46936b717c94c822b7ed93e95c9f6e6d2abd2bca | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-05 | maisecrets 0.8.23+832d41e5 832d41e533c75453e71be841f9b989082f455265 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-06 | maisecrets 0.8.24+261281de 261281de6521961c016dc8a2360bf05d65119ff9 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-07 | maisecrets 0.8.25+501a2ea7 501a2ea787382a8ccd5cfed634d9d3d92b01f97f | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-07 | maisecrets 0.8.26+c7aebd8b c7aebd8ba951826f533b25bc5dd1ec58bbc8e4cb | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-07 | maisecrets 0.8.27+054cd0eb 054cd0eba30c2fe729ac30fcf4d6d2e19b2bed10 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-07 | maisecrets 0.8.28+70b76e23 70b76e23eebbf71f812a4dbb175fadd7a742afda | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-08 | maisecrets 0.8.29+0728d5c0 0728d5c0e789f306183e8bff7cabd3640d427719 | holdout-v2 | 872 | 0.6473 | 0.9971 | 2 |
| 2026-11-08 | maisecrets 0.8.30+81b08a5d 81b08a5d1fc2b738f09116260f644baabce41cab | holdout-v2 | 872 | 0.6522 | 0.9971 | 2 |
| 2026-11-09 | maisecrets 0.9.2+85dd629d 85dd629de2452219e9e0482e99088c4bf9664069 | holdout-v2 | 872 | 0.6522 | 0.9971 | 2 |
| 2026-11-09 | maisecrets 0.9.3+882efa26 882efa267f3b497bf5e6f0db87d8bf371f8be57d | holdout-v2 | 872 | 0.6522 | 0.9971 | 2 |
| 2026-11-11 | maisecrets 0.9.5+db6ba66a db6ba66a66b0db2fd2d45b85d23651d2f579aac3 | holdout-v2 | 872 | 0.6522 | 0.9971 | 2 |
| 2026-11-12 | maisecrets 0.9.6+8392c7f4 8392c7f45cb64754678a381fa409c16e614be950 | holdout-v2 | 872 | 0.6522 | 0.9971 | 2 |
| 2026-11-13 | maisecrets 0.9.7+85b2eb11 85b2eb119045e8fb1ca4452d40f174059085d26c | holdout-v2 | 872 | 0.6522 | 0.9972 | 2 |
| 2026-11-13 | maisecrets 0.9.8+dac07453 dac07453c4cc65846fe4ceae133e0d31d46114f3 | holdout-v2 | 872 | 0.6522 | 0.9972 | 2 |
| 2026-11-14 | maisecrets 0.9.9+cc52a362 cc52a3620fb65728eb0870de7b70a6b2dd294456 | holdout-v2 | 872 | 0.6522 | 0.9972 | 2 |
| 2026-11-15 | maisecrets 0.9.10+bb696013 bb696013fa82f723074041e6e9d1a62636642b4d (gate stopped: 49 user names worse) | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-15 | maisecrets 0.9.10+bec30797 bec30797d539c078d9dd79024aa7b5c2f4e0632e | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-15 | maisecrets 0.9.11+916fda2f 916fda2f513c7a83c9d50644fb5a2c0566f14bf3 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-15 | maisecrets 0.9.12+81559640 81559640a96d83159ab1302a0eee71e8ef6d36dd | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-16 | maisecrets 0.9.13+77d6cdcf 77d6cdcf9c6cc330fd7308e33709cd56e706a99a | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-17 | maisecrets 0.9.14+303efdd8 303efdd8e09af881e924a0cb21d81fca60dd667a | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-18 | maisecrets 0.9.15+a1d6b814 a1d6b8142ed66ec4e4ffdd386b3974729cdf9b79 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-18 | maisecrets 0.9.16+812f3eb1 812f3eb165a3a011ffec17ac75e6ada2ec8cebae | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-19 | maisecrets 0.9.17+e90cdbc4 e90cdbc4f1aa983a1526fcbea812478bfb30f8e1 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-20 | maisecrets 0.9.20+7e12c222 7e12c222d0d4c0f0a74a82de6fb575e2bfe95cc5 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-22 | maisecrets 0.9.21+7c4ca008 7c4ca008629b8b8e9a3799a2ae5a084f953ed87d | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-11-30 | maisecrets 0.9.35+5649da32 5649da323da495084aec226d239c98caafde8b0c | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-01 | maisecrets 0.9.36+22a66580 22a665803b9723f196a4cdcf824af69bce924c03 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-01 | maisecrets 0.9.37+a0c42f1e a0c42f1e24442b36f37a7b248621fee4ce691f5d | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-01 | maisecrets 0.9.38+728a9ac3 728a9ac3351d35e62fce09220435b1a1bba467c0 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-01 | maisecrets 0.9.36+5efc232e 5efc232ecbba06a8133a151c4ae9c0615c338d6c | nym | 31294 | 0.1955 | 0.995 | 111 |
| 2026-12-01 | maisecrets 0.9.36+5efc232e 5efc232ecbba06a8133a151c4ae9c0615c338d6c | nym | 6211 | 0.1946 | 0.9959 | 18 |
| 2026-12-01 | presidio 2.2.364  | nym | 6211 | 0.521 | 0.59 | 11649 |
| 2026-12-01 | pii-anon 1.7.0rc1 2171ace5847a0d2add555419c02b41c47155cabe | nym | 6211 | 0.4158 | 0.8569 | 1439 |
| 2026-12-01 | maisecrets 0.9.36+5efc232e 5efc232ecbba06a8133a151c4ae9c0615c338d6c | dialogpii | 638 | 0.0867 | 0.9986 | 1 |
| 2026-12-01 | presidio 2.2.364  | dialogpii | 638 | 0.5995 | 0.1304 | 36994 |
| 2026-12-01 | pii-anon 1.7.0rc1 2171ace5847a0d2add555419c02b41c47155cabe | dialogpii | 638 | 0.4235 | 0.6466 | 2010 |
| 2026-12-01 | presidio 2.2.364  | structured-b | 2000 | 0.555 | 0.6991 | 2796 |
| 2026-12-01 | preserve 0.6.1 01dbd7710de79e21bef851aaa8b6cbfb4b1188ad | structured-b | 2000 | 0.5307 | 0.7414 | 1783 |
| 2026-12-01 | pii-anon 1.7.0rc1 2171ace5847a0d2add555419c02b41c47155cabe | structured-b | 2000 | 0.4787 | 0.5336 | 3003 |
| 2026-12-01 | maisecrets 0.9.36+5efc232e 5efc232ecbba06a8133a151c4ae9c0615c338d6c | structured-b | 2000 | 0.5336 | 0.9797 | 93 |
| 2026-12-01 | maisecrets 0.9.36+5efc232e 5efc232ecbba06a8133a151c4ae9c0615c338d6c | ghissues | 25401 | 0.72 | 0.6557 | 1441 |
| 2026-12-01 | maisecrets 0.9.36+5efc232e 5efc232ecbba06a8133a151c4ae9c0615c338d6c | nym | 1239 | 0.1949 | 0.9977 | 2 |
| 2026-12-01 | maisecrets 0.9.36+5efc232e 5efc232ecbba06a8133a151c4ae9c0615c338d6c | dialogpii | 124 | 0.1027 | 1.0 | 0 |
| 2026-12-01 | preserve 0.6.1 01dbd7710de79e21bef851aaa8b6cbfb4b1188ad | nym | 1239 | 0.4615 | 0.4904 | 2329 |
| 2026-12-01 | preserve 0.6.1 01dbd7710de79e21bef851aaa8b6cbfb4b1188ad | dialogpii | 124 | 0.5658 | 0.1072 | 7759 |
| 2026-12-01 | detect-secrets 1.5.0  | ghissues | 25401 | 0.2943 | 0.4834 | 1528 |
| 2026-12-01 | gitleaks 8.30.1  | ghissues | 25401 | 0.5323 | 0.8895 | 245 |
| 2026-12-01 | betterleaks 1.9.0  | ghissues | 25401 | 0.5456 | 0.6321 | 1193 |
| 2026-12-01 | trufflehog 3.99.2  | ghissues | 25401 | 0.1231 | 0.66 | 239 |
| 2026-12-01 | kingfisher 2.11.1  | ghissues | 25401 | 0.2175 | 0.7891 | 212 |
| 2026-12-01 | kingfisher 1.113.0  | ghissues | 25401 | 0.2965 | 0.7833 | 359 |
| 2026-12-01 | noseyparker 0.24.0  | ghissues | 25401 | 0.3111 | 0.5905 | 867 |
| 2026-12-02 | maisecrets 0.9.39+bd0d5fdc bd0d5fdca95907add02236c0134a7d43db84e151 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-02 | maisecrets 0.9.40+feea6871 feea687142a6bdf1bb3b5c56ce2cd63ae8888207 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-03 | maisecrets 0.9.41+c0df981b c0df981bacf44298cdc5c164392990547ab4b4d9 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-04 | maisecrets 0.9.47+28af37d3 28af37d32976f094f3b4526aa27aaedd71cee00f | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-05 | maisecrets 0.9.48+681c85c2 681c85c2075f3dcdc35fcff4cae8ab9bd9640a17 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-05 | maisecrets 0.9.49+10ca4ff0 10ca4ff04b146ed59316ec1ed73a7bb388659aae | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-05 | maisecrets 0.9.50+cadf1eee cadf1eeed9232793430e5454d04f875500b750a3 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-06 | maisecrets 0.9.51+89d7e704 89d7e70449e83458d94874303e0124278a40d971 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-07 | maisecrets 0.9.52+37e7c36c 37e7c36c4ca066853a4968c4e2d51105c6ddbd5f | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-08 | maisecrets 0.9.53+dcdec753 dcdec753341f22b4d5792aceb4485a3d93b1a142 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-09 | maisecrets 0.9.54+0b5a0e7a 0b5a0e7a2cdc7878b7e3c91558b70130179a126e | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-16 | maisecrets 0.9.61+fe5cd842 fe5cd842d14e553e5c8b01be01762c9491ff956d | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-16 | maisecrets 0.9.62+26b8e4db 26b8e4db3617496e5626c0b5b6655b72fd6d078c | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-17 | maisecrets 0.9.63+b15b14f9 b15b14f978f77b25f9b8c69dd336235ae093fc6e | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-18 | maisecrets 0.9.64+71902fd7 71902fd7cef258a23c24e3b86a626851dce8e50d | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-20 | maisecrets 0.9.65+f7c0962c f7c0962cda58c6e810f7debcf055ba2dd7a89a2a | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-26 | maisecrets 0.9.66+5076e694 5076e69476d96b7e5d627beb1f6bc40c7ff6494c (gate stopped: CPU time 1.34x on the 1 MB tool text) | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-26 | maisecrets 0.9.66+376ba981 376ba98115938b0cf823b5c65777a1b9321adceb | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-26 | maisecrets 0.9.67+6b5f2c4d 6b5f2c4d884b29196396db9b467041b3a7e263ad | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-29 | maisecrets 0.9.68+3d696395 3d696395227d4c684071994219758309e6a91b23 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-30 | maisecrets 0.9.69+decaf67d decaf67d8d020f0599a94637182a99a48b6c10cc | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
| 2026-12-31 | maisecrets 0.9.70+d337b843 d337b843a7f3e9349c75b7e2372643d87d358888 | holdout-v2 | 872 | 0.6594 | 0.9972 | 2 |
