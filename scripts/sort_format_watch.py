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
- known: a changed GitHub secret type (the name was looked at before; GitHub publishes no pattern), and in the
  second job an entry whose issue a person closed. It goes into the snapshot.
- ask: everything else, for a person: a gap (no example is found); an example found only after a label where a
  prefix rule would find it alone (the GitBook token of 2026-12-04), with the draft line for prefixes.txt
  (scripts/draft_format_rules.py); a new GitHub secret type (names only, GitHub keeps the pattern); a source with no
  probe here (nuclei); a rule with no example and no regex that compiles; and an entry whose probe failed.

It writes DIR/sorted.json and DIR/sorted.md (ids, regexes, links and draft lines; never an example), and exits 3
(ASK) when an entry is to ask; 1 is a failure. --apply writes the snapshot (docs/format-watch.txt,
docs/format-watch-fp.txt, and a copy in DIR) for the entries found and renovate, and leaves every ask entry out, so
the next run names it again. --publish, the second scheduled job, reads only DIR: it opens one merge request into next
with that snapshot (none while an earlier one is open) and sets it to merge when its pipeline is green, and opens one
issue per ask entry (once; an open issue with the same title is kept; above MAX_ISSUES one issue lists them), with
the token in FORMAT_WATCH_TOKEN. An entry whose issue a person closed goes into the snapshot. It exits 3 when it
opened an issue, so the schedule is red on the day a new entry needs a person, and the open issue is the reminder
after that; it exits 1 when the merge request of an earlier run is still open or cannot merge by itself.
Whether a format is a secret at all stays the decision of a person, and no rule is added by
itself.
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import http.client
import json
import os
import random
import re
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
import _fetch_retry  # noqa: E402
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
ASK = 3   # the exit code when an entry needs a person; an uncaught failure exits 1
TAKEN = ("found", "renovate", "known")   # the kinds whose entries go into the snapshot
MAX_ISSUES = 5   # above it one issue lists the entries (a regenerated upstream list changes hundreds at once)
SAFE_ID = re.compile(r"[\w./@:#+-]{1,120}")   # an upstream id that may go into an issue as it is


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
        if source == "github" and change == "changed":
            row.update(kind="known", why="a changed GitHub entry: the name was looked at before; GitHub publishes "
                       "no pattern to probe")
        elif source == "github":
            row.update(kind="ask", why="a GitHub secret type: GitHub publishes the name, not the pattern")
        elif source not in PROBED:
            row.update(kind="ask", why=f"no probe for {source} here")
        elif source == "betterleaks" and entry not in vendored:
            row.update(kind="renovate", why="only on betterleaks main; Renovate takes it with the next release")
        elif any(r.get("error") for r in probed.get((source, entry), [])):
            err = next(r["error"] for r in probed[(source, entry)] if r.get("error"))
            row.update(kind="ask", why=f"the probe failed ({err})")
        else:
            rules = probed.get((source, entry), [])
            row["rules"] = rules
            tried = [r for r in rules if r["examples"]]
            given = [r for r in tried if not r.get("built")]
            built = [r for r in rules if r.get("built")]   # also a regex that built no token: it is not found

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
            elif settled("found") and all(r.get("rx") for r in tried):
                row.update(kind="found", why="maisecrets finds it after a label; its regex has no literal start "
                           "of four characters for a prefix rule")
            elif settled("found"):
                row.update(kind="ask", why="maisecrets finds it only after a label, and no regex of the rule was "
                           "found to judge whether a prefix rule could find it alone")
            elif tried:
                row.update(kind="ask", why="a gap: maisecrets finds no example, bare or after a label")
            else:
                row.update(kind="ask", why="no example and no regex that builds one" if rules
                           else "the rule is not in the catalog clone")
        rows.append(row)
    return rows


def holdable(entry: str) -> bool:
    """Whether the snapshot's line format can hold the id."""
    return bool(entry) and not any(c in entry for c in "\n\r[]")


def snapshot_after(snapshot: str, fingerprints: str, current: dict, rows: list, fingerprints_of=None) -> tuple:
    """(snapshot text, fingerprint text) with the entries of `rows` that need no person: found and renovate. An ask
    entry keeps its old state, so the next run names it again (new: absent; changed: the old fingerprint)."""
    snap, fps = wf.load(snapshot), wf.load_fp(fingerprints)
    take = {(r["source"], r["id"]) for r in rows if r["kind"] in TAKEN}
    for source, entry in sorted(take):
        if not holdable(entry):   # it would break the line format of the snapshot
            continue
        cur = wf.as_fingerprints(current.get(source, {}))
        if fingerprints_of is not None:   # the publish job: the fingerprint that the first job read
            cur = {entry: fingerprints_of.get((source, entry), "")}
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
        _fetch_retry.git(["git", "-C", str(d), "fetch", "-q", "--depth", "1", "origin", pin or "HEAD"],
                         f"fetch {name}")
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
        depth, lits, last = 0, [], None
        for k, v in toks[i + 1:]:
            if k == "p" and v == "(":
                depth += 1
            elif k == "p" and v == ")":
                depth -= 1
                if depth == 0:
                    break
            elif k == "s":
                lits.append(v)
            if not (k == "p" and v in "()"):
                last = k
        # no literal (MustCompile(common.EmailPattern)), or a last argument that is no literal (a keyword literal
        # followed by a shared pattern): the regex is not in this file
        if not lits or last != "s":
            continue
        # trivy's MustCompileWithoutWordPrefix and MustCompileWithBoundaries put the literal into a group
        rx = lits[-1] if name == "MustCompile" else f"({lits[-1]})"
        if rx not in out:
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


def _whole(crx, secret: str) -> bool:
    """The regex reports the secret itself (the whole match or a group), not a part of it."""
    m = crx.search(secret)
    return bool(m) and secret in (m.group(0), *(g for g in m.groups() if g))


def attach_go_regex(rules: list, regexes: list) -> None:
    """A rule with catalog examples and no regex (trufflehog's test values) gets the first Go regex that matches each
    of its examples: the draft needs the regex for its literal start."""
    import measure_catalog_coverage as mcc
    for r in rules:
        if r.get("rx"):
            continue
        for rx in regexes:
            crx = mcc.compile_rx(rx)
            if crx is not None and all(_whole(crx, p["secret"]) for p in r["pos"]):
                r["rx"] = crx.pattern
                break


def built_examples(rx: str, seed: str) -> list:
    """Up to GENERATED tokens that the catalog regex matches, each with the span the regex reports."""
    import measure_catalog_coverage as mcc
    crx, rng, out = mcc.compile_rx(rx), random.Random(seed), []
    if crx is None:
        return out
    for _ in range(GENERATED):
        text = mcc.new_secret(rx, rng)
        m = crx.search(text) if text else None
        if m:
            # the group named secret, else the whole match: a first group may be a prefix (CLOJARS_) or a part
            secret = m.group("secret") if "secret" in crx.groupindex else m.group(0)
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
    failed: dict = {}   # (source, id) -> the error of its probe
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
            try:
                srcs = go_sources(source, e, catalogs)
                regexes = [rx for src in srcs for rx in go_regexes(src)]
            except Exception as exc:  # noqa: BLE001 - one entry that cannot be read is asked, the others go on
                failed[(source, e)] = type(exc).__name__
                rules = [r for r in rules if r["entry"] != (source, e)]
                continue
            with_examples = [r for r in rules if r["entry"] == (source, e) and r["pos"]]
            if with_examples:
                attach_go_regex(with_examples, regexes)
                continue
            rules = [r for r in rules if r["entry"] != (source, e)]
            for k, rx in enumerate(regexes):
                crx = mcc.compile_rx(rx)
                rules.append({"catalog": source, "rule": f"{e}#{k}", "pos": built_examples(rx, f"{e}{k}"),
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
    for key, err in failed.items():
        out[key] = [{"rule": "probe", "examples": 0, "bare": False, "found": False, "rx": None, "built": False,
                     "draft": None, "error": err}]
    return out


# ------------------------------------------------------------------ report
def link(source: str, entry: str) -> str:
    return LINKS.get(source, "").replace("{id}", urllib.parse.quote(entry))


def safe(value: str) -> str:
    """An upstream id as text for an issue, a commit or a merge request: only the characters of an id; another id
    is named by a hash, so two of them never share a title."""
    if SAFE_ID.fullmatch(value or ""):
        return value
    return "(id sha256 " + hashlib.sha256((value or "").encode()).hexdigest()[:12] + ", see the source)"


def fenced(value: str) -> list:
    """A regex as a fenced block: a multi-line pattern cannot leave it or start a quick action."""
    fence = "`" * max(3, max((len(r) for r in re.findall(r"`+", value)), default=0) + 1)
    return [f"  {fence}", *(f"  {line}" for line in value.splitlines()), f"  {fence}"]


def issue_title(row: dict) -> str:
    # the fingerprint of the rule text: a closed issue decides this version of the entry, not a later change
    return f"format watch: {row['source']} {safe(row['id'])} needs a look ({row.get('fp') or 'no fingerprint'})"


def issue_body(row: dict) -> str:
    lines = [f"The format watch ({row['change']} entry) could not settle `{row['source']}` `{safe(row['id'])}`: "
             f"{row['why']}.",
             "", f"Source: {link(row['source'], row['id'])}", ""]
    for r in row["rules"]:
        seen = "without a label" if r.get("bare") else "only after a label" if r["found"] else "no"
        lines.append(f"- rule `{safe(r['rule'])}`: {r['examples']} examples probed, found: {seen}")
        if r.get("rx"):
            lines += ["  - regex:", *fenced(r["rx"])]
        if r.get("draft"):
            lines += ["  - draft for prefixes.txt (review it, add a test, run the FP bank):", *fenced(r["draft"])]
    close = ("Close this issue when it is decided: the next watch run takes this version of the entry into the "
             "snapshot." if decidable(row) else "A closed issue does not take this entry: run "
             "`python3 scripts/watch_formats.py update` when it is decided, or wait for a probe that works.")
    lines += ["", "Decide: a prefix rule with a test (maisecrets/detection/rules/prefixes.txt), or no secret (a public "
              "id). " + close,
              "", "Written by scripts/sort_format_watch.py; it never holds an example value."]
    return "\n".join(lines) + "\n"


def report(rows: list) -> str:
    out = ["# Format watch, sorted", ""]
    for kind, head in (("ask", "For a person"), ("renovate", "With the next betterleaks release"),
                       ("found", "Found by maisecrets"), ("known", "Looked at before")):
        part = [r for r in rows if r["kind"] == kind]
        if part:
            out += [f"## {head} ({len(part)})", ""] + [f"- {r['source']} `{r['id']}` ({r['change']}): {r['why']}"
                                                          for r in part] + [""]
    return "\n".join(out)


# ------------------------------------------------------------------ GitLab
LABEL = "format-watch"   # the label of each issue the watch opens; the issues are found by title, not by it (#280)
RETRY = (429, 500, 502, 503, 504)   # a rate limit or a busy server: wait and ask again (#280, #307)
TRIES = 4
WAIT_TOTAL = 120   # seconds of all waits of one request
PAGES = 100   # pages of 100 issues: past them the list is no list (a server that repeats a page)
MERGE_WINDOW = 180   # seconds to set the merge request to merge when its pipeline is green
NOT_READY = (405, 422, 500, 502, 503, 504)   # no pipeline yet, or a busy server: the PUT is the same each time
PUBLISH_WINDOW = 900   # seconds from the start of publish() after which no request waits to try again; a request
# itself still takes up to its 60 s timeout
_deadline: float | None = None   # time.monotonic() at which publish() stops waiting; None outside it


def _wait(e: Exception, attempt: int) -> float:
    """The seconds before the next try: what Retry-After asks for (whole seconds or an HTTP date,
    _fetch_retry.retry_after), else 5, 10, 20 s (also for a value that is no number, and after a broken connection).
    A wait past WAIT_TOTAL or a deadline is not shortened: _request fails then."""
    asked = _fetch_retry.retry_after(e)
    return asked if asked is not None else 5 * 2 ** attempt


def _request(method: str, path: str, data: dict | None = None, deadline: float | None = None,
             once: bool = False) -> tuple:
    """(the JSON answer, the response headers). After a 429, and after a 5xx of RETRY or a broken connection for a
    read, it waits and asks again: at most TRIES times, WAIT_TOTAL s of waits, and never past `deadline` or the
    deadline of publish(). With `once` it sends the request one time only: a server can make an issue and still
    answer 429 (#308)."""
    base = os.environ.get("CI_API_V4_URL", "https://gitlab.com/api/v4")
    project = urllib.parse.quote(os.environ.get("CI_PROJECT_PATH", "Sprinterli/maisecrets"), safe="")
    ends = [d for d in (deadline, _deadline) if d is not None]
    waited = 0
    for attempt in range(TRIES):
        req = urllib.request.Request(f"{base}/projects/{project}{path}", method=method,
                                     data=json.dumps(data).encode() if data is not None else None,
                                     headers={"PRIVATE-TOKEN": os.environ["FORMAT_WATCH_TOKEN"],
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read() or b"null"), r.headers
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            # a write is tried again only after a 429: after a 5xx or a broken connection the server may have made
            # the issue
            code = getattr(e, "code", None) if isinstance(e, urllib.error.HTTPError) else None
            busy = code in RETRY if code is not None else _fetch_retry.transient(e)
            again = not once and (code == 429 or (busy and method == "GET"))
            wait = _wait(e, attempt) if again and attempt + 1 < TRIES else None
            if wait is None or waited + wait > WAIT_TOTAL or any(time.monotonic() + wait > d for d in ends):
                raise
            time.sleep(wait)
            waited += wait
    raise AssertionError("unreachable")


def _api(method: str, path: str, data: dict | None = None, deadline: float | None = None):
    return _request(method, path, data, deadline)[0]


class Issues:
    """The issues of the project, read once: a list request per page of 100, following the server's X-Next-Page,
    however many rows ask (#280: a title search per row ran into GitLab's search rate limit). With 100 or 200 issues
    and no X-Next-Page header it asks for one more, empty page. Every issue counts by its title, with or without the
    watch's label, as the title search did. The run's own writes go into the list, so a later row sees the issue an
    earlier row opened or renamed."""

    def __init__(self) -> None:
        self._all: list | None = None

    def all(self) -> list:
        if self._all is None:
            # pages by offset: an issue deleted between two page reads can shift one past them (a window of seconds)
            got, page, seen = [], 1, set()
            while True:
                if page in seen or len(seen) >= PAGES:
                    raise RuntimeError(f"the issue list repeats or does not end (page {page})")
                seen.add(page)
                part, headers = _request("GET", f"/issues?state=all&per_page=100&page={page}")
                got += part or []
                nxt = (headers or {}).get("X-Next-Page")
                if nxt is None:   # no header: a full page may have a successor
                    if len(part or []) < 100:
                        break
                    page += 1
                elif re.fullmatch(r"[0-9]+", nxt.strip()):
                    page = int(nxt)
                else:   # empty: the last page
                    break
            self._all = got
        return self._all

    def titled(self, title: str, state: str) -> list:
        return [i for i in self.all() if i.get("title") == title and i.get("state") == state]

    def made(self, issue: dict, title: str) -> None:
        self.all().append({"state": "opened", **(issue or {}), "title": title})


def decidable(row: dict) -> bool:
    """A closed issue decides the entry: not for a failed probe (no question to a person), not for an id the
    snapshot cannot hold."""
    return not row["why"].startswith("the probe failed") and holdable(row["id"])


def decided(rows: list, known: Issues | None = None) -> list:
    """The ask rows whose issue for this fingerprint a person closed: the decision is made, so the entry goes into
    the snapshot. Not an entry whose probe failed (that is no question to a person), and not one without a
    fingerprint."""
    known = known or Issues()
    return [r for r in rows if r["kind"] == "ask" and r.get("fp") and decidable(r)
            and not known.titled(issue_title(r), "opened") and known.titled(issue_title(r), "closed")]


def open_issues(rows: list, known: Issues | None = None) -> int:
    """Open an issue per ask entry that has no open one; above MAX_ISSUES one issue lists them. The number opened."""
    known = known or Issues()
    ask = [r for r in rows if r["kind"] == "ask"]
    if len(ask) > MAX_ISSUES:
        title = "format watch: many entries need a look"
        body = ["The format watch could not settle these entries; most likely an upstream list was regenerated. "
                "Look at the list, then take the entries with `python3 scripts/watch_formats.py update` or open "
                "an issue for the ones that need a rule.", ""]
        body += [f"- {r['source']} `{safe(r['id'])}` ({r['change']}): {r['why']}" for r in ask]
        kept = known.titled(title, "opened")
        if kept:   # the list of today replaces the list of an earlier day
            _api("PUT", f"/issues/{kept[0]['iid']}", {"description": "\n".join(body) + "\n"})
            print(f"issue kept and updated: {title} ({len(ask)} entries)")
            return 0
        made = _api("POST", "/issues", {"title": title, "description": "\n".join(body) + "\n", "labels": LABEL})
        known.made(made, title)
        print(f"issue opened: #{made['iid']} {title}")
        return 1
    opened = 0
    for row in ask:
        title = issue_title(row)
        if known.titled(title, "opened"):
            print(f"issue kept: {title}")
            continue
        if not decidable(row) and known.titled(title, "closed"):   # a person closed it: no new issue every day
            print(f"issue closed by a person, not opened again: {title}")
            continue
        stem = title.rsplit(" (", 1)[0]
        older = [i for i in known.all() if i.get("state") == "opened"
                 and i.get("title", "").rsplit(" (", 1)[0] == stem]
        if older:   # the rule text changed while its issue was open: that issue now asks about this version
            _api("PUT", f"/issues/{older[0]['iid']}", {"title": title, "description": issue_body(row)})
            older[0]["title"] = title
            print(f"issue updated to the new version: #{older[0]['iid']} {title}")
            continue
        made = _api("POST", "/issues", {"title": title, "description": issue_body(row), "labels": LABEL})
        known.made(made, title)
        print(f"issue opened: #{made['iid']} {title}")
        opened += 1
    return opened


def open_mr(rows: list) -> bool:
    """The merge request with the snapshot. False when the schedule must turn red: an earlier one is still open, the
    push failed, or the merge request cannot merge by itself."""
    git = ["git", "-C", str(ROOT)]
    if not subprocess.run(git + ["status", "--porcelain", "--", "docs/format-watch.txt", "docs/format-watch-fp.txt"],
                          capture_output=True, text=True, check=True).stdout.strip():
        print("the snapshot did not change: no merge request")
        return True
    mine = [m for m in _api("GET", "/merge_requests?state=opened&target_branch=next&per_page=100") or []
            if m["source_branch"].startswith("chore/format-watch-")]
    if mine:   # one at a time: a second one would change the same lines; an open one did not merge by itself
        print(f"merge request !{mine[0]['iid']} of an earlier run is still open: no new one; merge or close it")
        return False
    run = os.environ.get("CI_PIPELINE_ID") or datetime.datetime.now().strftime("%H%M%S")
    branch = f"chore/format-watch-{datetime.date.today().isoformat()}-{run}"
    took = [r for r in rows if r["kind"] in TAKEN]
    subject = "chore(watch): the format watch takes the entries that maisecrets finds or Renovate brings"
    body = "\n".join(f"- {r['source']} `{safe(r['id'])}`: {r['why']}" for r in took)   # no reference, no mention
    subprocess.run(git + ["checkout", "-q", "-b", branch], check=True)
    subprocess.run(git + ["add", "docs/format-watch.txt", "docs/format-watch-fp.txt"], check=True)
    subprocess.run(git + ["-c", "user.name=maisecrets format watch", "-c", "user.email=format-watch@maisecrets.local",
                          "commit", "-q", "-F", "-"], input=f"{subject}\n\n{body}\n", text=True, check=True)
    url = (f"https://{os.environ.get('CI_SERVER_HOST', 'gitlab.com')}/"
           f"{os.environ.get('CI_PROJECT_PATH', 'Sprinterli/maisecrets')}.git")
    # the token goes in a header from the environment, never on the command line: a failed push prints its command
    auth = base64.b64encode(f"oauth2:{os.environ['FORMAT_WATCH_TOKEN']}".encode()).decode()
    n = int(os.environ.get("GIT_CONFIG_COUNT") or 0)   # the runner's own entries stay
    env = dict(os.environ, GIT_CONFIG_COUNT=str(n + 1), **{f"GIT_CONFIG_KEY_{n}": "http.extraHeader",
                                                           f"GIT_CONFIG_VALUE_{n}": f"Authorization: Basic {auth}"})
    pushed = subprocess.run(git + ["push", "-q", url, f"HEAD:refs/heads/{branch}"], env=env, capture_output=True)
    if pushed.returncode:
        print(f"git push of {branch} failed with exit code {pushed.returncode}")
        return False
    mr = _api("POST", "/merge_requests", {"source_branch": branch, "target_branch": "next", "title": subject,
                                          "description": body + "\n\nOpened by scripts/sort_format_watch.py.",
                                          "remove_source_branch": True})
    print(f"merge request opened: !{mr['iid']}")
    # merge it when its pipeline is green; the pipeline may not exist yet. One deadline for all tries and their waits,
    # never past the one of publish(); a rate limit that outlasts the waits of _request() stops trying (#280)
    end = min([time.monotonic() + MERGE_WINDOW] + ([_deadline] if _deadline is not None else []))
    while True:
        try:
            _api("PUT", f"/merge_requests/{mr['iid']}/merge?merge_when_pipeline_succeeds=true", deadline=end)
            print(f"!{mr['iid']} merges when its pipeline is green")
            return True
        except urllib.error.HTTPError as e:
            # a 429 here outlasted the waits of _request(); no right or a conflict: waiting changes nothing
            if e.code not in NOT_READY or time.monotonic() + 10 > end:
                break
            time.sleep(10)
    print(f"!{mr['iid']} could not be set to merge by itself; merge it by hand")
    return False


def publish(out: Path) -> int:
    """The second job: take the snapshot and the rows that the first job wrote, open the merge request and the
    issues. It reads no catalog, so the token never runs next to parsed upstream data. Its GitLab requests stop waiting
    after PUBLISH_WINDOW s."""
    global _deadline
    _deadline = time.monotonic() + PUBLISH_WINDOW
    try:
        return _publish(out)
    finally:
        _deadline = None


def _publish(out: Path) -> int:
    sorted_json = out / "sorted.json"
    if not sorted_json.is_file() or sorted_json.is_symlink():
        print("no sorted entry: nothing to publish")
        return 0
    rows = json.loads(sorted_json.read_text(encoding="utf-8"))
    if not rows:
        print("no sorted entry: nothing to publish")
        return 0
    for name, load, dump in (("format-watch.txt", wf.load, wf.dump), ("format-watch-fp.txt", wf.load_fp, wf.dump_fp)):
        f = out / name
        if not f.exists():
            continue
        text = f.read_text(encoding="utf-8") if f.is_file() and not f.is_symlink() else None
        if text is None or dump(load(text)) != text:   # only a snapshot as watch_formats writes it
            print(f"{name} in the artifact is no snapshot: nothing published")
            return 1
        (ROOT / "docs" / name).write_text(text, encoding="utf-8")
    took = decided(rows, Issues())   # one read of the issues per step, not one search per row (#280)
    if took:   # a person closed the issue: take the entry, with the fingerprint the first job read
        snap, fps = snapshot_after((ROOT / "docs" / "format-watch.txt").read_text(encoding="utf-8"),
                                   (ROOT / "docs" / "format-watch-fp.txt").read_text(encoding="utf-8"),
                                   {}, [dict(r, kind="found") for r in took], fingerprints_of={
                                       (r["source"], r["id"]): r.get("fp", "") for r in took})
        (ROOT / "docs" / "format-watch.txt").write_text(snap, encoding="utf-8")
        (ROOT / "docs" / "format-watch-fp.txt").write_text(fps, encoding="utf-8")
        rows = [dict(r, kind="known", why="a person closed its issue") if r in took else r for r in rows]
    ok = open_mr(rows)
    opened = open_issues(rows, Issues())   # read again after the merge request: an issue made meanwhile counts
    return 1 if not ok else ASK if opened else 0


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
    a.out.mkdir(parents=True, exist_ok=True)   # also on a quiet day: CI writes base.sha into it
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
    for r in rows:   # the publish job takes an entry whose issue a person closed, with this fingerprint
        if r["kind"] == "ask":
            r["fp"] = wf.as_fingerprints(current.get(r["source"], {})).get(r["id"], "")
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
