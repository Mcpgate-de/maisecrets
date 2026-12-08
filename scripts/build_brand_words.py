#!/usr/bin/env python3
"""Build maisecrets/detection/rules/words/name-service/brand-words.txt: brand names that the name service takes for a
person when one stands alone (#166). remote.is_no_person_in drops such a span only where the text shows no person
(no title before it, no first name right before it, no home folder login).

The list is the one-word titles of Simple Icons (CC0 1.0), letters only and at least 4 of them, plus EXTRA (connector
names of a gateway that Simple Icons lacks), less every word that a source names as a person's name:

- `--exclude FILE` (repeatable): a word list, one word per line (`#` lines left out), or a CSV with a `name` column
  (with `count`: only rows of at least --min-count). Used for the gold person names of the benchmark data (counted
  on the bench host, holdout splits left out), US given names (hadley/data-baby-names), common forenames by country
  (sigpwned/popular-names-by-country-dataset, `Romanized Name` and `Localized Name`) and the US census 2010
  surnames (fivethirtyeight/data most-common-name/surnames.csv).
- `--wikidata`: every word whose capitalized form is the label of a given name or a family name item in Wikidata
  (16 languages). This catches the names of the languages the other lists do not hold (Gate A of #166: Czech,
  Polish, Turkish, Chinese and Japanese names).
- the words of product-words.txt (they have their own rule).

Run: python3 scripts/build_brand_words.py --simple-icons simple-icons.json --exclude gold.txt --exclude baby.csv \
         --exclude forenames.csv --exclude surnames.csv --wikidata
     (writes the file; the inputs are not part of the repository)
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORDS = ROOT / "maisecrets" / "detection" / "rules" / "words" / "name-service"
OUT = WORDS / "brand-words.txt"
SIMPLE_ICONS = "16.40.0"
EXTRA = ("appfollow", "awin", "heroku", "mistral", "pipedrive", "sistrix")
# brand words that are names of persons but no Wikidata label finds: pinyin given names (Wikidata labels them in
# Han characters), a given name and a founder's family name (Gate B of #166)
NOT_BRANDS = ("avira", "huawei", "koenigsegg", "renren", "xiaomi")
NAME_COLUMNS = ("name", "Romanized Name", "Localized Name")
WD_LANGS = ("en", "mul", "de", "fr", "es", "it", "pl", "cs", "tr", "nl", "pt", "sv", "ro", "hu", "lt", "ru")
# family name, given name, male, female and unisex given name, and a name (Wikidata classes)
WD_CLASSES = "wd:Q101352 wd:Q202444 wd:Q12308941 wd:Q11879590 wd:Q3409032 wd:Q1243157"
HEAD = f"""# Effect: a word here makes maisecrets mask LESS. Add one when a value is masked wrongly.
# Format: one entry per line, lower case; a comment line opens a block; each block sorted.
# brand names that the name service takes for a person when one stands alone (#166). Only the word alone and where
# the text shows no person (remote.is_no_person_in): one after a title, after a first name or as the login of a home
# folder stays a name. Built by scripts/build_brand_words.py: the one-word titles of Simple Icons {SIMPLE_ICONS}
# (CC0 1.0), letters only, at least 4 of them, less every word that is a given name or a family name in Wikidata, a
# word of a labelled person name in the benchmark data, a US given name, a common forename of a country or a US census
# surname of at least 1,000 people, and less the words of product-words.txt.
"""


def read_words(path: Path, min_count: int) -> set:
    text = path.read_text(encoding="utf-8-sig")
    first = text.splitlines()[0] if text else ""
    if "," not in first:
        return {w.strip().lower() for w in text.splitlines() if w.strip() and not w.startswith("#")}
    out = set()
    for row in csv.DictReader(text.splitlines()):
        if "count" in row and row["count"].isdigit() and int(row["count"]) < min_count:
            continue
        out |= {row[c].strip().lower() for c in NAME_COLUMNS if row.get(c)}
    return out


def wikidata_names(words: list, batch: int = 60) -> set:
    hits = set()
    for i in range(0, len(words), batch):
        vals = " ".join(f'"{w[:1].upper() + w[1:]}"@{lang}' for w in words[i:i + batch] for lang in WD_LANGS)
        query = (f"SELECT DISTINCT ?l WHERE {{ VALUES ?l {{ {vals} }} ?item rdfs:label ?l . "
                 f"?item wdt:P31 ?c . VALUES ?c {{ {WD_CLASSES} }} }}")
        req = urllib.request.Request("https://query.wikidata.org/sparql",
                                     data=urllib.parse.urlencode({"query": query, "format": "json"}).encode(),
                                     headers={"User-Agent": "maisecrets-build-brand-words/1.0",
                                              "Accept": "application/sparql-results+json"})
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    res = json.load(r)
                break
            except OSError:
                time.sleep(10 * (attempt + 1))
        else:
            sys.exit(f"Wikidata did not answer for the words from {i}")
        hits |= {b["l"]["value"].lower() for b in res["results"]["bindings"]}
        time.sleep(1)
    return hits


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--simple-icons", type=Path, required=True, help="simple-icons.json of the pinned version")
    ap.add_argument("--exclude", type=Path, action="append", default=[])
    ap.add_argument("--min-count", type=int, default=1000)
    ap.add_argument("--wikidata", action="store_true")
    ap.add_argument("--out", type=Path, default=OUT)
    a = ap.parse_args(argv)
    data = json.loads(a.simple_icons.read_text(encoding="utf-8"))
    titles = [x["title"] for x in (data if isinstance(data, list) else data["icons"])]
    have = {w.strip() for w in (WORDS / "product-words.txt").read_text(encoding="utf-8").splitlines()
            if w.strip() and not w.startswith("#")}
    drop = set(have) | set(NOT_BRANDS)
    for path in a.exclude:
        drop |= read_words(path, a.min_count)
    brands = sorted({t.lower() for t in titles if re.fullmatch(r"[A-Za-z]{4,}", t)} - drop)
    extra = sorted(set(EXTRA) - drop - set(brands))
    if a.wikidata:
        names = wikidata_names(brands + extra)
        brands = [w for w in brands if w not in names]
        extra = [w for w in extra if w not in names]
    a.out.write_text(HEAD + "\n".join(brands) + "\n"
                     + "# connector names of a gateway that Simple Icons does not hold, with the same checks.\n"
                     + "".join(w + "\n" for w in extra), encoding="utf-8")
    print(f"{len(titles)} titles, {len(brands)} brand words and {len(extra)} connector names written to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
