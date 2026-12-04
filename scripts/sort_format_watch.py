#!/usr/bin/env python3
"""The daily format watch sorts its new and changed entries by itself and asks a person only where it must (#161).

    python3 scripts/sort_format_watch.py [--catalogs DIR] [--out DIR] [--apply]
    python3 scripts/sort_format_watch.py --publish [--out DIR]

scripts/watch_formats.py names the entries of the public format lists that are new or whose rule text changed. This
script probes each one where it can, with the code of scripts/measure_catalog_coverage.py: the catalog's own examples
(betterleaks Match tests, gitleaks generators, trufflehog test values, noseyparker examples), or, for a rule with a
regex and no example, tokens built from the regex (`new_secret`). Only the rules of these entries are probed, on
fresh shallow clones of the catalogs. Then it sorts each entry:

- found: maisecrets finds an example without a label; or only after a label, where the regex has no literal start
  of four characters for a prefix rule. It goes into the snapshot.
- renovate: a betterleaks rule that is only on betterleaks main, not in the vendored release
  (maisecrets/detection/rules/betterleaks.toml). It comes with the next stable release through Renovate, whose MR
  runs the tests. It goes into the snapshot.
- ask: everything else, for a person: a gap (no example is found); an example found only after a label where a
  prefix rule would find it alone (the GitBook token of 2026-12-04), with the draft line for prefixes.txt
  (scripts/draft_format_rules.py); a GitHub secret type (names only, GitHub keeps the pattern); a source with no
  probe here (nuclei); and a rule with no example and no regex that compiles.

It writes DIR/sorted.json and DIR/sorted.md (ids, regexes, links and draft lines; never an example), and exits 3
(ASK) when an entry is to ask; 1 is a failure. --apply writes the snapshot (docs/format-watch.txt,
docs/format-watch-fp.txt, and a copy in DIR) for the entries found and renovate, and leaves every ask entry out, so
the next run names it again. --publish, the second scheduled job, reads only DIR: it opens one merge request into next
with that snapshot (none while an earlier one is open) and sets it to merge when its pipeline is green, and opens one
issue per ask entry (once; an open issue with the same title is kept), with the token in FORMAT_WATCH_TOKEN. It exits
3 when it opened an issue, so the schedule is red on the day a new entry needs a person, and the open issue is the
reminder after that. Whether a format is a secret at all stays the decision of a person, and no rule is added by
itself.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import watch_formats as wf  # noqa: E402

VENDORED = ROOT / "maisecrets" / "detection" / "rules" / "betterleaks.toml"
# the watch sources that a catalog of measure_catalog_coverage.py probes, from a shallow clone
CLONED = {"betterleaks": "betterleaks", "gitleaks": "gitleaks", "noseyparker": "noseyparker",
          "trufflehog": "trufflehog"}
# the watch sources whose regexes are Go code: a rule of these with no example gets tokens built from its
# regexp.MustCompile literals (trufflehog from the clone, veles and trivy from single files)
GO_CODE = ("trufflehog", "veles", "trivy")
PROBED = set(CLONED) | set(GO_CODE)
VELES = "google/osv-scalibr"
TRIVY = "aquasecurity/trivy/main/pkg/fanal/secret/builtin-rules.go"
LINKS = {
    "github": "https://github.com/github/docs/blob/main/src/secret-scanning/data/pattern-docs/fpt/public-docs.yml",
    "trufflehog": "https://github.com/trufflesecurity/trufflehog/tree/main/pkg/detectors/{id}",
    "betterleaks": "https://github.com/betterleaks/betterleaks/blob/main/config/betterleaks.toml",
    "veles": "https://github.com/google/osv-scalibr/tree/main/veles/secrets/{id}",
    "gitleaks": "https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml",
    "trivy": "https://github.com/aquasecurity/trivy/blob/main/pkg/fanal/secret/builtin-rules.go",
    "noseyparker": "https://github.com/praetorian-inc/noseyparker/tree/main/crates/noseyparker/data/default/builtin/rules",
    "nuclei": "https://github.com/projectdiscovery/nuclei-templates/tree/main/file/keys/{id}",
}
GENERATED = 3   # tokens built from a regex for a rule with no example
ASK = 3         # the exit code when an entry needs a person; an uncaught failure exits 1


def vendored_ids(text: str) -> set:
    """The rule ids of the vendored betterleaks release (no tomllib: Python 3.9 reads it too)."""
    return set(re.findall(r'(?m)^\s*id\s*=\s*"([^"]+)"', text))


def entries(news: dict, changed: dict) -> list:
    """[(source, id, "new" | "changed")], each entry once."""
    out = [(s, i, "new") for s, ids in news.items() for i in ids]
    seen = {(s, i) for s, i, _ in out}
    return out + [(s, i, "changed") for s, ids in changed.items() for i in ids if (s, i) not in seen]


def matches(source: str, entry: str, rule_id: str) -> bool:
    """Whether a catalog rule belongs to a watch entry: trufflehog names a detector folder, its tests may sit in a
    version folder below it (github/v2)."""
    return rule_id == entry or (source == "trufflehog" and rule_id.split("/")[0] == entry)


def sort_entries(items: list, vendored: set, probed: dict) -> list:
    """One row per entry: {source, id, change, kind, why, rules}. `probed` maps (source, id) to its catalog rules,
    each {rule, examples, found, rx, draft}: examples is how many were probed, found is bare or after a label."""
    rows = []
    for source, entry, change in items:
        row = {"source": source, "id": entry, "change": change, "rules": []}
        if source == "github":
            row.update(kind="ask", why="a GitHub secret type: GitHub publishes the name, not the pattern")
        elif source not in PROBED:
            row.update(kind="ask", why=f"no probe for {source} here")
        elif source == "betterleaks" and entry not in vendored:
            row.update(kind="renovate", why="only on betterleaks main; Renovate takes it with the next release")
        else:
            rules = probed.get((source, entry), [])
            row["rules"] = rules
            tried = [r for r in rules if r["examples"]]
            given = [r for r in tried if not r.get("built")]
            built = [r for r in tried if r.get("built")]

            def settled(key):
                # a catalog example is the secret itself; a token built from a detector's regexes may be its key id
                # or host, so each of those must be found
                return any(r[key] for r in given) or bool(built and not given and all(r[key] for r in built))
            drafts = [r for r in tried if r.get("draft")]
            if settled("bare"):
                row.update(kind="found", why="maisecrets finds an example without a label" if given else
                           "maisecrets finds a token built from each regex of the rule without a label")
            elif settled("found") and drafts:
                row.update(kind="ask", why="maisecrets finds it only after a label; a prefix rule (draft below) "
                           "would find it alone")
            elif settled("found"):
                row.update(kind="found", why="maisecrets finds it after a label; its regex has no literal start "
                           "of four characters for a prefix rule")
            elif tried:
                row.update(kind="ask", why="a gap: maisecrets finds no example, bare or after a label")
            else:
                row.update(kind="ask", why="no example and no regex that builds one" if rules
                           else "the rule is not in the catalog clone")
        rows.append(row)
    return rows


def snapshot_after(snapshot: str, fingerprints: str, current: dict, rows: list) -> tuple:
    """(snapshot text, fingerprint text) with the entries of `rows` that need no person: found and renovate. An ask
    entry keeps its old state, so the next run names it again (new: absent; changed: the old fingerprint)."""
    snap, fps = wf.load(snapshot), wf.load_fp(fingerprints)
    take = {(r["source"], r["id"]) for r in rows if r["kind"] in ("found", "renovate")}
    for source, entry in sorted(take):
        cur = wf.as_fingerprints(current.get(source, {}))
        if entry not in cur:
            continue
        ids = snap.setdefault(source, [])
        if entry not in ids:
            ids.append(entry)
        if cur[entry]:
            fps.setdefault(source, {})[entry] = cur[entry]
    return wf.dump(snap), wf.dump_fp(fps)


# ------------------------------------------------------------------ probe
def fetch(root: Path, names: set) -> None:
    import coverage_drift as cd
    for name in sorted(names):
        url, pin = cd.CATALOGS[name]
        d = root / name
        subprocess.run(["git", "init", "-q", str(d)], check=True)
        subprocess.run(["git", "-C", str(d), "remote", "add", "origin", url], check=True)
        subprocess.run(["git", "-C", str(d), "fetch", "-q", "--depth", "1", "origin", pin or "HEAD"], check=True)
        subprocess.run(["git", "-C", str(d), "checkout", "-q", "--detach", "FETCH_HEAD"], check=True)


def go_regexes(src: str) -> list:
    """The regexes of a Go file: per regexp.MustCompile call its last string literal (trufflehog writes
    `regexp.MustCompile(detectors.PrefixRegex(...) + `\\b(key_[a-z0-9]{32})\\b`)`; the keyword part is left out)."""
    import measure_catalog_coverage as mcc
    toks, out = mcc.go_tokens(src), []
    for i, (kind, val) in enumerate(toks[:-1]):
        name = val.split(".")[-1]
        if kind != "id" or not name.startswith("MustCompile") or toks[i + 1] != ("p", "("):
            continue
        depth, lits = 0, []
        for k, v in toks[i + 1:]:
            if k == "p" and v == "(":
                depth += 1
            elif k == "p" and v == ")":
                depth -= 1
                if depth == 0:
                    break
            elif k == "s":
                lits.append(v)
        # trivy's MustCompileWithoutWordPrefix and MustCompileWithBoundaries put the literal into a group
        rx = lits[-1] if not lits or name == "MustCompile" else f"({lits[-1]})"
        if lits and rx not in out:
            out.append(rx)
    return out


def go_sources(source: str, entry: str, catalogs: Path) -> list:
    """The Go source texts that hold the regexes of one entry (no test file)."""
    if source == "trufflehog":
        base = catalogs / "trufflehog" / "pkg" / "detectors" / entry
        return [p.read_text(encoding="utf-8") for p in sorted(base.rglob("*.go")) if not p.name.endswith("_test.go")]
    if source == "veles":
        names = wf._names(VELES, f"veles/secrets/{urllib.parse.quote(entry)}")
        return [wf._get(f"{wf.RAW}{VELES}/main/veles/secrets/{entry}/{n}").decode("utf-8") for n in sorted(names)
                if n.endswith(".go") and not n.endswith("_test.go")]
    text = wf._get(wf.RAW + TRIVY).decode("utf-8")   # trivy: one block per rule, cut as watch_formats cuts it
    starts = [m.start() for m in re.finditer(r'^\s*ID:\s*"', text, re.M)] + [len(text)]
    return [text[a:b] for a, b in zip(starts, starts[1:]) if re.match(r'\s*ID:\s*"' + re.escape(entry) + '"',
                                                                        text[a:b])]


def built_examples(rx: str, seed: str) -> list:
    """Up to GENERATED tokens that the catalog regex matches, each with the span the regex reports."""
    import measure_catalog_coverage as mcc
    crx, rng, out = mcc.compile_rx(rx), random.Random(seed), []
    if crx is None:
        return out
    for _ in range(GENERATED):
        text = mcc.new_secret(rx, rng)
        if text:
            secret = mcc.secret_of(crx, text)
            if secret and secret in text and {"text": text, "secret": secret} not in out:
                out.append({"text": text, "secret": secret})
    return out


def probe(catalogs: Path, items: list, workers: int) -> dict:
    """{(source, id): [rule row]} for the entries of `items` whose source is probed here."""
    import draft_format_rules as dfr
    import measure_catalog_coverage as mcc
    want: dict = {}
    for source, entry, _ in items:
        if source in PROBED:
            want.setdefault(source, set()).add(entry)
    original = mcc.rule

    def rule(catalog, rule_id, texts, crx=None, group=None, secrets=None):   # keep the regex for the draft
        out = original(catalog, rule_id, texts, crx, group, secrets)
        out["rx"], out["group"] = getattr(crx, "pattern", None), group
        return out
    mcc.rule = rule
    rules = []   # each with "entry": (source, id)
    try:
        for source, ids in want.items():
            if source in CLONED:
                for r in mcc.load_catalog(CLONED[source], catalogs / CLONED[source]):
                    for e in ids:
                        if matches(source, e, r["rule"]):
                            rules.append(dict(r, entry=(source, e)))
    finally:
        mcc.rule = original
    for r in rules:   # a catalog rule with a regex and no example: tokens built from its regex
        if not r["pos"] and r.get("rx"):
            r["pos"], r["built"] = built_examples(r["rx"], r["rule"]), True
    for source, ids in want.items():   # a Go detector with no example: tokens built from its MustCompile literals
        if source not in GO_CODE:
            continue
        for e in sorted(ids):
            if any(r["entry"] == (source, e) and r["pos"] for r in rules):
                continue
            rules = [r for r in rules if r["entry"] != (source, e)]
            for n, src in enumerate(go_sources(source, e, catalogs)):
                for k, rx in enumerate(go_regexes(src)):
                    crx = mcc.compile_rx(rx)
                    rules.append({"catalog": source, "rule": f"{e}#{n}.{k}", "pos": built_examples(rx, f"{e}{n}{k}"),
                                  "rx": getattr(crx, "pattern", None), "group": None, "built": True,
                                  "entry": (source, e)})
    got = mcc.probe(str(ROOT), rules, 6, workers) if any(r["pos"] for r in rules) else {}
    found = {(r["catalog"], r["rule"]): got.get(i, (False, False)) for i, r in enumerate(rules)}
    drafts = {k["id"]: k["line"] for k in dfr.draft(rules, found)[0]}
    out: dict = {}
    for i, r in enumerate(rules):
        rid = re.sub(r"[^a-z0-9]+", "-", f"{r['catalog']} {r['rule']}".lower()).strip("-")[:60]
        bare, label = got.get(i, (False, False))
        out.setdefault(r["entry"], []).append({
            "rule": r["rule"], "examples": len(r["pos"][:6]), "bare": bool(bare), "found": bool(bare or label),
            "rx": r.get("rx"),
            "built": bool(r.get("built")), "draft": drafts.get(rid)})
    return out


# ------------------------------------------------------------------ report
def link(source: str, entry: str) -> str:
    return LINKS.get(source, "").replace("{id}", urllib.parse.quote(entry))


def issue_title(row: dict) -> str:
    return f"format watch: {row['source']} {row['id']} needs a look"


def issue_body(row: dict) -> str:
    lines = [f"The format watch ({row['change']} entry) could not settle `{row['source']}` `{row['id']}`: "
             f"{row['why']}.",
             "", f"Source: {link(row['source'], row['id'])}", ""]
    for r in row["rules"]:
        seen = "without a label" if r.get("bare") else "only after a label" if r["found"] else "no"
        lines.append(f"- rule `{r['rule']}`: {r['examples']} examples probed, found: {seen}")
        if r.get("rx"):
            lines.append(f"  - regex: `{r['rx']}`")
        if r.get("draft"):
            lines.append(f"  - draft for prefixes.txt (review it, add a test, run the FP bank): `{r['draft']}`")
    lines += ["", "Decide: a prefix rule with a test (maisecrets/detection/rules/prefixes.txt), or no secret (a public "
              "id). Then run `python3 scripts/watch_formats.py update` or let the next watch run take it.",
              "", "Written by scripts/sort_format_watch.py; it never holds an example value."]
    return "\n".join(lines) + "\n"


def report(rows: list) -> str:
    out = ["# Format watch, sorted", ""]
    for kind, head in (("ask", "For a person"), ("renovate", "With the next betterleaks release"),
                       ("found", "Found by maisecrets")):
        part = [r for r in rows if r["kind"] == kind]
        if part:
            out += [f"## {head} ({len(part)})", ""] + [f"- {r['source']} `{r['id']}` ({r['change']}): {r['why']}"
                                                          for r in part] + [""]
    return "\n".join(out)


# ------------------------------------------------------------------ GitLab
def _api(method: str, path: str, data: dict | None = None):
    base = os.environ.get("CI_API_V4_URL", "https://gitlab.com/api/v4")
    project = urllib.parse.quote(os.environ.get("CI_PROJECT_PATH", "Sprinterli/maisecrets"), safe="")
    req = urllib.request.Request(f"{base}/projects/{project}{path}", method=method,
                                 data=json.dumps(data).encode() if data is not None else None,
                                 headers={"PRIVATE-TOKEN": os.environ["FORMAT_WATCH_TOKEN"],
                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"null")


def open_issues(rows: list) -> int:
    """Open an issue per ask entry that has no open one; the number opened."""
    opened = 0
    for row in rows:
        if row["kind"] != "ask":
            continue
        title = issue_title(row)
        found = _api("GET", "/issues?state=opened&in=title&per_page=100&search=" + urllib.parse.quote(title))
        if any(i["title"] == title for i in found or []):
            print(f"issue kept: {title}")
            continue
        made = _api("POST", "/issues", {"title": title, "description": issue_body(row), "labels": "format-watch"})
        print(f"issue opened: #{made['iid']} {title}")
        opened += 1
    return opened


def open_mr(rows: list) -> None:
    git = ["git", "-C", str(ROOT)]
    if not subprocess.run(git + ["status", "--porcelain", "--", "docs/format-watch.txt", "docs/format-watch-fp.txt"],
                          capture_output=True, text=True, check=True).stdout.strip():
        print("the snapshot did not change: no merge request")
        return
    mine = [m for m in _api("GET", "/merge_requests?state=opened&target_branch=next&per_page=100") or []
            if m["source_branch"].startswith("chore/format-watch-")]
    if mine:   # one at a time: a second one would change the same lines
        print(f"merge request !{mine[0]['iid']} of an earlier run is still open: no new one")
        return
    branch = f"chore/format-watch-{datetime.date.today().isoformat()}"
    took = [r for r in rows if r["kind"] in ("found", "renovate")]
    subject = "chore(watch): the format watch takes the entries that maisecrets finds or Renovate brings"
    body = "\n".join(f"- {r['source']} {r['id']}: {r['why']}" for r in took)
    subprocess.run(git + ["checkout", "-q", "-b", branch], check=True)
    subprocess.run(git + ["add", "docs/format-watch.txt", "docs/format-watch-fp.txt"], check=True)
    subprocess.run(git + ["-c", "user.name=maisecrets format watch", "-c", "user.email=format-watch@maisecrets.local",
                          "commit", "-q", "-F", "-"], input=f"{subject}\n\n{body}\n", text=True, check=True)
    url = (f"https://oauth2:{os.environ['FORMAT_WATCH_TOKEN']}@{os.environ.get('CI_SERVER_HOST', 'gitlab.com')}/"
           f"{os.environ.get('CI_PROJECT_PATH', 'Sprinterli/maisecrets')}.git")
    subprocess.run(git + ["push", "-q", url, f"HEAD:refs/heads/{branch}"], check=True)
    mr = _api("POST", "/merge_requests", {"source_branch": branch, "target_branch": "next", "title": subject,
                                          "description": body + "\n\nOpened by scripts/sort_format_watch.py.",
                                          "remove_source_branch": True})
    print(f"merge request opened: !{mr['iid']}")
    for _ in range(18):   # merge it when its pipeline is green; the pipeline may not exist yet
        try:
            _api("PUT", f"/merge_requests/{mr['iid']}/merge?merge_when_pipeline_succeeds=true")
            print(f"!{mr['iid']} merges when its pipeline is green")
            return
        except urllib.error.HTTPError:
            time.sleep(10)
    print(f"!{mr['iid']} could not be set to merge by itself; merge it by hand")


def publish(out: Path) -> int:
    """The second job: take the snapshot and the rows that the first job wrote, open the merge request and the
    issues. It reads no catalog, so the token never runs next to parsed upstream data."""
    rows = json.loads((out / "sorted.json").read_text(encoding="utf-8")) if (out / "sorted.json").is_file() else []
    for name in ("format-watch.txt", "format-watch-fp.txt"):
        if (out / name).is_file():
            shutil.copyfile(out / name, ROOT / "docs" / name)
    if not rows:
        print("no sorted entry: nothing to publish")
        return 0
    open_mr(rows)
    return ASK if open_issues(rows) else 0


def main(argv: list) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--catalogs", type=Path, help="catalog clones to use; default: fresh shallow clones")
    ap.add_argument("--out", type=Path, default=Path("format-watch"))
    ap.add_argument("--apply", action="store_true", help="write the snapshot for the entries found and renovate, "
                    "into docs/ and into --out")
    ap.add_argument("--publish", action="store_true", help="from --out: open the merge request and the issues")
    ap.add_argument("--workers", type=int, default=max(1, min(4, (os.cpu_count() or 2) - 1)))
    a = ap.parse_args(argv)
    if a.publish:
        return publish(a.out)
    current = wf.fetch_all()
    news, changed = wf.diff_against_snapshot(current)
    items = entries(news, changed)
    if not items:
        print("no new or changed entry: " + ", ".join(f"{k} {len(v)}" for k, v in current.items()))
        return 0
    need = {CLONED[s] for s, _, _ in items if s in CLONED}
    probed = {}
    if any(s in PROBED for s, _, _ in items):
        with tempfile.TemporaryDirectory(prefix="format-watch-") as tmp:
            catalogs = a.catalogs or Path(tmp)
            if not a.catalogs:
                fetch(catalogs, need)
            probed = probe(catalogs, items, a.workers)
    rows = sort_entries(items, vendored_ids(VENDORED.read_text(encoding="utf-8")), probed)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "sorted.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    (a.out / "sorted.md").write_text(report(rows), encoding="utf-8")
    print(report(rows))
    if a.apply:
        snap, fps = snapshot_after(wf.SNAPSHOT.read_text(encoding="utf-8"), wf.FINGERPRINTS.read_text(encoding="utf-8")
                                   if wf.FINGERPRINTS.exists() else "", current, rows)
        for path, text in ((wf.SNAPSHOT, snap), (wf.FINGERPRINTS, fps)):
            path.write_text(text, encoding="utf-8")
            (a.out / path.name).write_text(text, encoding="utf-8")
    return ASK if any(r["kind"] == "ask" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
