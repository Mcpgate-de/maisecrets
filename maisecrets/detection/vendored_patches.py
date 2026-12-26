"""The corrections to the vendored betterleaks rules (rules/betterleaks.json), applied when the rules load.

scripts/sync_betterleaks.py overwrites rules/betterleaks.json, so the corrections live here. Each regex or filter
correction names the upstream text it expects; rules/patched_upstream.txt keeps the digest of each corrected upstream
rule, and tests/test_registry.py goes red after a sync that changes one. Moved out of core.py (its size limit, 0.9.7).
BETTERLEAKS_KEPT holds the rules that upstream removed and that the detector keeps (betterleaks v2, #248).
"""
from __future__ import annotations


# betterleaks v2 adds rules that an own rule already has (own_rules.py, rules/prefixes.txt): the vendored id and the own
# rule's id. The own rule finds the values of the vendored one (a stricter edge, or the vendored rule is one of its
# forms), so the vendored copy is left out, as for nuget-api-key. jina: the own rule wants a digit, so a name of 60
# letters stays text. discord: the own rule masks the whole https:// URL, the vendored one only the token after the
# id; an http:// webhook URL stays clear, as before v2 (no rule of v1.10.1 had it) (#248)
BETTERLEAKS_COVERED_BY_OWN = {
    "cal-api-key": "cal-api-key", "daytona-api-key": "daytona-api-key", "discord-webhook-url": "discord-webhook-url",
    "e2b-api-key": "e2b-api-key", "firecrawl-api-key": "firecrawl-api-key", "jina-ai-api-key": "jina-api-key",
    "labelbox-api-key": "labelbox-api-key", "labelbox-recursion-api-key": "labelbox-recursion-api-key",
    "mapbox-secret-token": "mapbox-secret-token", "tailscale-key": "tailscale-key",
}


# the assignment after a label in the rules of v1.10.1, up to the value
_V1_ASSIGN = r"""[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}"""


# Corrections to vendored betterleaks rules. scripts/sync_betterleaks.py overwrites rules/betterleaks.json, so they
# live here and apply when the rules load. Each names the upstream regex it expects ("expect"); after a re-sync that
# changes that regex, tests/test_rules_from_the_catalogs.py goes red, and the correction is checked against the new
# rule (and dropped if upstream fixed it). Found by a coverage measurement against other catalogs (0.6.20):
# - three keyword lists named only the provider, so a bare token without the provider's name was never searched;
#   the token's own prefix is now a keyword too (the regex is unchanged). The Airtable regex also used the RE2 class
#   [[:alnum:]], which Python read as a set of six characters; _re2_to_python now translates the POSIX classes
# - WakaTime's waka_ key is waka_ and a UUID (Kingfisher's rule and examples); the regex took no hyphen
BETTERLEAKS_PATCHES = {
    "resend-api-key.1": {"add_keywords": ("re_",)},
    "ionic-personal-access-token": {"add_keywords": ("ion_",)},
    "airtable-personnal-access-token": {"add_keywords": ("pat",)},
    "microsoft-teams-webhook": {
        "expect": r"https://[a-z0-9]+\.webhook\.office\.com/"
                  r"webhookb2/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}@"
                  r"[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}/"
                  r"IncomingWebhook/[a-z0-9]{32}/[a-z0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}",
        # the ids also in capital hex (the vendored [a-z0-9] stays, so no old hit is lost), a word boundary on both
        # sides, and a further path part after the last id stays in the hit (codex Gate A of 0.6.39)
        "regex": r"https(?:(?<![A-Za-z0-9]https)|(?<=\\[nrt]https))://[a-z0-9]+\.webhook\.office\.com/"
                 r"webhookb2/[0-9a-zA-F]{8}-(?:[0-9a-zA-F]{4}-){3}[0-9a-zA-F]{12}@"
                 r"[0-9a-zA-F]{8}-(?:[0-9a-zA-F]{4}-){3}[0-9a-zA-F]{12}/"
                 r"IncomingWebhook/[0-9a-zA-F]{32}/[0-9a-zA-F]{8}-(?:[0-9a-zA-F]{4}-){3}[0-9a-zA-F]{12}"
                 r"(?:/[0-9A-Za-z_-]{20,})?(?![0-9A-Za-z_-])",
        "reason": "the ids were capturing groups, so a hit masked 17 of 204 characters; the whole URL is the "
                  "credential (0.6.39, #11)"},
    # "replace": (upstream text, corrected text), applied when the upstream text is in the regex exactly once. The
    # digest in rules/patched_upstream.txt names the whole upstream rule, so a sync that changes it goes red there
    "wakatime-api-key.2": {
        "replace": (r"(waka_[a-z0-9]{36,64})",
                    r"(waka_(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[a-z0-9]{36,64}))"),
        "reason": "the key is waka_ and a UUID; the upstream regex took no hyphen (0.6.20)"},
    # betterleaks v2: the host before maptiler.com was a run of `[a-z0-9-]+\.` repeated, so a text with maptiler.com
    # and a long dotted run ("a." 20,000 times) took 9.5 s, quadratic. The host is outside the value group: the value
    # and its span stay the same (#248)
    "maptiler-api-key-url": {
        "replace": (r"(?i:\b(?:[a-z0-9-]+\.)*maptiler\.com)", r"(?i:\bmaptiler\.com)"),
        "reason": "the host run before maptiler.com was quadratic on a long dotted run (#248)"},
    # betterleaks v2 narrowed the label of these three rules to a list of words: PINECONE_API_KEY_PROD,
    # PLAID_SANDBOX_CLIENT_ID and DROPBOX_CLIENT_ID were no hit any more. The label of v1.10.1 comes first again, the
    # label of v2 stays after it (#248)
    **{rule_id: {"replace": ("(?i)(?:(?i:", "(?i)(?:" + v1_label + _V1_ASSIGN + "|(?i:"),
                 "reason": "betterleaks v2 narrowed the label; the label of v1.10.1 stays next to it (#248)"}
       for rule_id, v1_label in (
           ("pinecone-api-key.1", r"(?:pinecone(?:[_. -]*(?:api))?[_. -]*(?:secret|key|token))(?:[ \t\w.-]{0,20})"),
           ("plaid-client-id", r"(?:plaid)(?:[ \t\w.-]{0,20})"),
           ("dropbox-api-token", r"(?:dropbox)(?:[ \t\w.-]{0,20})"))},
    # its own terminator refused "." and ":", so "the client secret is <value>." was no hit at all (13 catalog
    # examples, 0.7.13); a full stop or colon before a space or the end of the text now ends the value, as for the
    # 336 rules with the gitleaks terminator (_SENTENCE_END)
    "azure-ad-client-secret": {
        "expect": "(?:^|[\\\\'\"\\x60\\s>=:(,)])([a-zA-Z0-9_~.]{3}\\dQ~[a-zA-Z0-9_~.-]{31,34})"
                  "(?:$|[\\\\'\"\\x60\\s<),])",
        "regex": "(?:^|[\\\\'\"\\x60\\s>=:(,)])([a-zA-Z0-9_~.]{3}\\dQ~[a-zA-Z0-9_~.-]{31,34})"
                 "(?:$|[\\\\'\"\\x60\\s<),]|[.:](?=\\s|$))"},
    # v1.10.0 drops a finding whose label contains "client" (a Box client id or secret, not an access token), in a
    # program with let bindings and slices that rule_filter does not read, so the rule was left out. The same test in
    # the subset: the label part of the match ("box_client_id = …"); a word joined before "box" (CLIENT_BOX_ID) is not
    # seen, as before v1.10.0 (0.9.7)
    "box-api-access-token": {
        "expect_filter": ("let prefix = findMatch(finding[\"fragment_raw\"]"
                          "[finding[\"match_line_start_idx\"]:finding[\"match_start_idx\"]], "
                          "\"[\\\\w.-]*$\");\n"
                          "let identifier = prefix + findMatch(finding[\"match\"], \"^[\\\\w .-]+\");\n"
                          "lower(identifier) contains \"client\" || entropy(finding[\"secret\"]) < 3.5"
                          " || tokenRatio(finding[\"secret\"]) >= 2.5\n"),
        "filter": 'entropy(finding["secret"]) < 3.5 || filter.tokenRatio(finding["secret"]) >= 2.5'
                  ' || matchesAny(finding["match"], ["(?i)^[\\\\w .-]*client"])\n',
        "reason": "the upstream filter is a program; the same label test in the subset rule_filter reads (0.9.7)"},
    # v1.10.0 adds nuget-api-key; the own rule of the same id (own_rules.py) starts with its literal and refuses a word
    # after oy2, so the vendored copy is left out. Of 20,000 random keys in the upstream shape the own rule found all
    # but 6, each without a digit (the own rule wants one); NuGet issues the key in lower case (0.9.7)
    "nuget-api-key": {"skip": "the own rule nuget-api-key covers it (0.9.7)"},
    # a Coveralls personal token has 36 or 37 characters (#506; upstream since v2). Not the upstream text: three or
    # more short parts joined by "-" (a UUID such as COVERALLS_SERVICE_JOB_ID, a name such as a branch) are an id or a
    # name; upstream's tokens have no "-"
    "coveralls-personal-api-token": {
        "replace": (r"([A-Za-z0-9-]{36,37})",
                    r"((?![A-Za-z0-9]{1,12}(?:-[A-Za-z0-9]{1,12}){2,}(?![A-Za-z0-9-]))[A-Za-z0-9-]{36,37})"),
        "reason": "three or more short parts joined by - are an id or a name, not a token (#506)"},
    # the label may join "influx" and "token" with "_" (INFLUX_TOKEN, #504; upstream since v2). Not the upstream text:
    # the value has 88 to 256 characters (a token has 88) and starts with no "=". The unbounded value backtracked over
    # each "influx" in a long run of value characters: 4 KB took 5 to 7 s
    "influxdb-api-token": {
        "replace": (r"([A-Za-z0-9+/=_-]{88,})",
                    r"([A-Za-z0-9+/_-][A-Za-z0-9+/=_-]{87,255})(?![A-Za-z0-9+/=_-])"),
        "reason": "the unbounded value backtracked over each influx in a long run: 4 KB took 5 to 7 s (#504)"},
    # betterleaks v2 (#248): a Mapbox public token is pk.eyJ1Ijoi (the base64 of `{"u":"`), with no label. The filter
    # decodes the payload (let, split, fromBase64), which rule_filter does not read, so the rule was left out; its
    # entropy test alone stays. The end stays upstream's (any character that is no token character): the literal
    # start makes a "," or "|" after the token no list of code
    "mapbox-api-token": {
        "expect_filter": ('let parts = split(finding["secret"], ".");\n'
                          'let payload = len(parts) == 3 ? parts[1] : "";\n'
                          'let padding = (4 - len(payload) % 4) % 4;\n'
                          'entropy(finding["secret"]) < 4 || len(payload) % 4 == 1 ||\n'
                          ' !(fromBase64(replace(replace(payload, "-", "+"), "_", "/")'
                          ' + repeat("=", padding)) matches\n'
                          '   \'^\\\\{"u":"[^"\\\\\\\\\\\\x00-\\\\x1f]+"\\\\s*,\\\\s*"a"\\\\s*:\\\\s*"'
                          '[A-Za-z0-9]+"\\\\s*\\\\}$\')\n'),
        "filter": 'entropy(finding["secret"]) < 4\n',
        "reason": "the upstream filter is a program; its entropy test in the subset rule_filter reads (#248)"},
    **{rule_id: {"skip": f"the own rule {own} covers it (betterleaks v2, #248)"}
       for rule_id, own in BETTERLEAKS_COVERED_BY_OWN.items()},
    # a run of host characters before no word boundary: the host [\w.-]+ and the database name [\w-]+ after it split
    # the run in every way (`mongodb://user:pw@aa` and 8,000 hyphens: 3.9 s, #246). A host name has at most 253
    # characters (RFC 1035) and a MongoDB database name at most 64
    "mongodb-connection-string": {
        "expect": (
            r"""\b(mongodb(?:\+srv)?://(?P<username>[!-9;-~]{3,50}):(?P<password>[!-?A-~]{3,88})@(?P<host>(?:[a-zA-Z"""
            r"""0-9][\w.-]+|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?(?:,(?:[a-zA-Z0-9][\w.-]+|\d{1,3}\.\d{1,"""
            r"""3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?)*)/?(?:(?P<authdb>[\w-]+)?(?P<options>\?\w+=[\w@/.$-]+(?:&(?:amp;"""
            r""")?\w+=[\w@/.$-]+)*)?)?)(?:['"\s;\x60]|\\[nr]|\b|$)"""),
        "regex": (
            r"""\b(mongodb(?:\+srv)?://(?P<username>[!-9;-~]{3,50}):(?P<password>[!-?A-~]{3,88})@(?P<host>(?:[a-zA-Z"""
            r"""0-9][\w.-]{1,252}|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?(?:,(?:[a-zA-Z0-9][\w.-]{1,252}|\d"""
            r"""{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?)*)/?(?:(?P<authdb>[\w-]{1,64})?(?P<options>\?\w+=[\w@"""
            r"""/.$-]+(?:&(?:amp;)?\w+=[\w@/.$-]+)*)?)?)(?:['"\s;\x60]|\\[nr]|\b|$)"""),
        "reason": "the host and the database name split a long run in every way: quadratic (#246)"},
}


# Rules that betterleaks v2 removed, kept as v1.10.1 wrote them (MIT), so that no value they found is lost (#248). Each
# is the whole upstream record, so its registry digest is the one of v1.10.1. A
# client id, an SDK key of a client or a mobile app, and a public or publishable key are no secret to their service;
# upstream dropped them for that. The detector masked them before v2, and the catalog examples of the coverage gate
# need them. An upstream rule of the same id replaces the kept one; tests/test_vendored_sentence_end.py goes red then.
# bittrex-secret-key and cloudflare-api-key are not here: bittrex-access-key and cloudflare-api-key.1 find their
# values under the same label (v2 adds a second label form)
KEPT_FROM = "v1.10.1"   # the upstream version of each kept rule
BETTERLEAKS_KEPT = (
    {'confidence': 'high',
     'description': 'Detected a pattern that resembles an Adobe OAuth Web Client ID, posing a risk of compromised A'
                    'dobe integrations and data breaches.',
     'filter': 'filter.entropy(finding["secret"]) < 3.0 || filter.tokenRatio(finding["secret"]) >= 2.5\n',
     'id': 'adobe-client-id',
     'keywords': ['adobe'],
     'regex': '(?i)(?:adobe)(?:[ \\t\\w.-]{0,20})[\\s\'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60\'"\\s=]{0,5}(['
              'a-f0-9]{32})(?:\\\\?[\'"\\x60]|[\\s;]|\\\\[nr]|$)'},
    {'confidence': 'high',
     'description': 'DevCycle client SDK key.',
     'filter': 'entropy(finding["secret"]) < 3.0\n',
     'id': 'devcycle-client-sdk-key',
     'keywords': ['dvc_client_'],
     'regex': '\\b(dvc_client_[A-Za-z0-9]{8,32})',
     'validate': 'let r = http.post("https://bucketing-api.devcycle.com/v1/variables", {\n'
                 '    "Authorization": "Bearer " + finding["secret"],\n'
                 '    "Content-Type": "application/json"\n'
                 '  }, "{\\"user_id\\":\\"betterleaks-validation-user\\"}"); r.status == 200 ? {\n'
                 '    "result": "valid"\n'
                 '  } : r.status == 401 ? {\n'
                 '    "result": "invalid",\n'
                 '    "reason": "Unauthorized"\n'
                 '  } : validate.unknown(r)\n'},
    {'confidence': 'high',
     'description': 'DevCycle mobile SDK key.',
     'filter': 'entropy(finding["secret"]) < 3.0\n',
     'id': 'devcycle-mobile-sdk-key',
     'keywords': ['dvc_mobile_'],
     'regex': '\\b(dvc_mobile_[A-Za-z0-9]{8,32})',
     'validate': 'let r = http.post("https://bucketing-api.devcycle.com/v1/variables", {\n'
                 '    "Authorization": "Bearer " + finding["secret"],\n'
                 '    "Content-Type": "application/json"\n'
                 '  }, "{\\"user_id\\":\\"betterleaks-validation-user\\"}"); r.status == 200 ? {\n'
                 '    "result": "valid"\n'
                 '  } : r.status == 401 ? {\n'
                 '    "result": "invalid",\n'
                 '    "reason": "Unauthorized"\n'
                 '  } : validate.unknown(r)\n'},
    {'confidence': 'high',
     'description': 'Detected a Flutterwave Public Key, potentially exposing public cryptographic operations and in'
                    'tegrations.',
     'filter': 'entropy(finding["secret"]) <= 2.0\n',
     'id': 'flutterwave-public-key',
     'keywords': ['flwpubk_test'],
     'regex': 'FLWPUBK_TEST-(?i)[a-h0-9]{32}-X'},
    {'confidence': 'medium',
     'description': 'Detected a Lob Publishable API Key, posing a risk of exposing mail and print service integrati'
                    'ons.',
     'id': 'lob-pub-api-key',
     'keywords': ['test_pub_', 'live_pub_'],
     'regex': '(?i)(?:lob)(?:[ \\t\\w.-]{0,20})[\\s\'"]{0,3}(?:=|>|:{1,3}=|\\|\\||:|=>|\\?=|,)[\\x60\'"\\s=]{0,5}((te'
              'st|live)_pub_[a-f0-9]{31})(?:\\\\?[\'"\\x60]|[\\s;]|\\\\[nr]|$)'},
    {'confidence': 'high',
     'description': 'Detected a PostHog Project API Key, a public write-only token used to send events to a PostHog'
                    ' project.',
     'filter': 'entropy(finding["secret"]) <= 3.0\n',
     'id': 'posthog-project-api-key',
     'keywords': ['phc_'],
     'regex': '(?i)\\b(phc_[a-zA-Z0-9_\\-]{41,44})(?:\\\\?[\'"\\x60]|[\\s;]|\\\\[nr]|$)'},
)


def _with_kept(rules: list) -> list:
    """The vendored rules and, after them, each rule of BETTERLEAKS_KEPT whose id upstream no longer has."""
    ids = {r.get("id") for r in rules}
    return list(rules) + [dict(r) for r in BETTERLEAKS_KEPT if r["id"] not in ids]


# The terminator that 336 vendored rules end with takes a quote, a space, ";" or a line end, which is right for an
# assignment and wrong for a sentence: "the key is <token>." or "(<token>)" lost the whole hit. The terminator now
# also takes sentence punctuation before a space or the end of the text; a dot before a letter (a host name) is still
# no end, nor is punctuation next to a quote: `"<value>", "next"` and `<key>: "…"` are code, not a sentence (two
# false alarms in the FP bank). The terminator is outside the secret group, so no value changes (0.7.11)
_VENDORED_END = r"""(?:\\?['"\x60]|[\s;]|\\[nr]|$)"""
# betterleaks main after v1.10.1 (891f99f, 2026-12-18) ends 367 rules with one of two new forms: 219 take ")" too,
# 148 token rules also "&@#,|]}<". Each maps to _SENTENCE_END: no general "," (two FP bank alarms, see above) and no
# general ")". 32 of the 367 are skipReport rules that never load, and nuget-api-key is left out, so 334 reach the
# detector with the sentence end (#248)
_UPSTREAM_ENDS = (
    _VENDORED_END,
    r"""(?:\\?['"\x60]|[\s;)]|\\[nr]|$)""",
    r"""(?:\\?['"\x60]|[\s;)]|\\[nr]|$|[&@#,|\]}<])""",
)
_SENTENCE_END = r"""(?:\\?['"\x60]|[\s;]|\\[nr]|$|(?<!['"\x60])[.,:!?)](?=\s|$)(?!\s*['"\x60]))"""
# betterleaks v2 gives 127 keyword rules two more label forms after the label of v1: the key of a client, a TOML section
# or a YAML block of the provider (`new CoverallsClient({ token: … })`, `[coveralls]`, `coveralls:` then `  token: …`),
# and `name: COVERALLS_TOKEN` then `value: …`. Upstream runs them on RE2. Python's backtracking re pays for them at each
# position of a text: a log or a config file took 75 to 90 % longer, and two runs of the block form were quadratic or
# worse (a YAML line with many "#", a "[" after each name). _patched() cuts both forms out; the label of the rule stays
# (#248). _LABEL_FORMS is where they start, _VALUE_GROUP_START where the value group starts after them
_LABEL_FORMS = '|(?i:(?:(?:(?:(?m:^)|[^=!\\s"\'\\x60]|[^=!]=)'
_VALUE_GROUP_START = '["\']?))('


# Corrections to the global filter of the vendored rules, as (upstream text, corrected text). None now: the one of #138
# (`(?i)^true|false|null$` without a group, so a bare token with "false" inside or "null" at its end was no hit) is
# upstream's own text since betterleaks v2, `(?i)^(?:true|false|null)$`. tests/test_rules_from_the_catalogs.py goes red
# when a sync brings the old text back
BETTERLEAKS_GLOBAL_FILTER_PATCHES: tuple = ()


def _patched_global_filter(text: str) -> str:
    """The global filter of betterleaks.json with BETTERLEAKS_GLOBAL_FILTER_PATCHES applied."""
    for expect, fixed in BETTERLEAKS_GLOBAL_FILTER_PATCHES:
        text = text.replace(expect, fixed)
    return text


def _patched(r: dict):
    """The rule with its BETTERLEAKS_PATCHES entry applied, then the sentence terminator, or None for a rule that is
    left out. A regex or filter correction applies only to the text it expects; the block and name forms of v2 are cut
    out (_LABEL_FORMS). betterleaks v2 names the group of the
    value valueGroup (secretGroup before); without it the first group that matched is the value, which for
    sonar-api-token is the word `token` of its label (#248)."""
    patch = BETTERLEAKS_PATCHES.get(r.get("id"))
    if patch and patch.get("skip"):
        return None
    r = dict(r)
    if "valueGroup" in r and "secretGroup" not in r:
        r["secretGroup"] = r["valueGroup"]
    if patch and patch.get("filter") and r.get("filter") == patch["expect_filter"]:
        r["filter"] = patch["filter"]
    if patch and patch.get("add_keywords"):
        r["keywords"] = list(r.get("keywords") or []) + [k for k in patch["add_keywords"]
                                                        if k not in (r.get("keywords") or [])]
    if patch and patch.get("regex") and r.get("regex") == patch["expect"]:
        r["regex"] = patch["regex"]
    if patch and patch.get("replace") and r.get("regex", "").count(patch["replace"][0]) == 1:
        r["regex"] = r["regex"].replace(*patch["replace"])
    rx = r.get("regex", "")
    if _LABEL_FORMS in rx:
        start = rx.index(_LABEL_FORMS)
        end = rx.index(_VALUE_GROUP_START, start) + len(_VALUE_GROUP_START) - 2   # the ")" that closes the labels
        r["regex"] = rx[:start] + rx[end:]
    for end in _UPSTREAM_ENDS:
        if r.get("regex", "").endswith(end):
            r["regex"] = r["regex"][:-len(end)] + _SENTENCE_END
            break
    return r
