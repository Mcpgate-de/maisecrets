# The detection core

`maisecrets/detection/` is the detector: it finds secrets and personal data in text. It holds no plugin, no home
folder and no reference form of its own. The plugin gives those to it; a library caller can give its own.

The core finds hits; it does not replace them. The plugin replaces them in `maisecrets/redaction.py` (#260), for a
tool result, for the output of a failed call and for a prompt (also through the mod), in these steps, each on the
text as it came:

1. It finds every place: the rule hits, and the stored and resolved values at every place they stand.
2. It joins the places that overlap into components and stores the new values in one write. A component longer
   than 512 characters and than twice its longest part is not one value: each rule hit grown over the stored values
   it reaches is one, and the rest of each stored value shows its own reference.
3. It searches the text once more for the values that step 2 stored, outside every component: in the candidates of
   each token, as they stand and as a base64, hex, URL-encoded or JSON-escaped copy (the release before found them
   again by their fingerprint in the same candidates). Step 1 finds a stored value the same way, and an encoded
   copy is found by its encoded piece also when the plain value stands in the text too; a URL-encoded copy also in
   the same token and with each character encoded when the decoded copy is a candidate of its own (KNOWN-GAPS.md),
   a base64 or hex copy only as a token of its own. A token is a run between separators, a line, the rest of a line
   after `=` or `:`, or a run of a JSON string body that holds an escaped quote (#265); its candidates include each
   part of a path or a query, also before trailing punctuation and after `k=` or `k:` in that part, so a value keeps
   its own `@`, `:` or `+` there (#266). A decoded value with a quote is searched as it is only where its token holds
   it so, or where each of its quotes stands between letters or digits, so it never takes a quote of the JSON around it;
   where a backslash before it in the token escapes its first quote, it is searched with that backslash. The filler for a name service is the places of this step.
   All candidates
   are looked for in one walk over the text through a tree of their characters, and the encoded copies of a token
   are worked out once. At each place the longest candidate that touches no trusted reference and crosses no
   component wins. A find per candidate, as the release before searched, is the floor. From 9 candidates there
   are three ways. If the estimate of the finds is below 1 ms, the finds run alone for 1 ms first. Each way runs alone for twice
   its estimate (a heuristic, scaled by a speed measure taken once per process), the lowest first; if none has ended,
   the ways take turns, the finds for twice the CPU time of each other, the time doubled at each turn, and
   the first that ends gives the result: the finds; a walk through a tree of the candidates' characters (a place costs the
   branch points on the way of the longest prefix of a candidate that the text follows there); and an automaton
   (Aho and Corasick, one reading of the text) for at most as many candidate characters as the text has and 65,536
   more, which drops out when a limit makes it follow more than one link per character. Where a text makes the
   estimates wrong, the search costs at most 12 times the fastest way, plus twice the estimates of the ways that
   ran alone; it is linear in the text only where the automaton ends first (a run of one character, a deep tree of
   branches).
4. It replaces each component and each place of step 3 once, from right to left, and builds the output once.

## Use it as a library

`pyproject.toml` builds the core as a wheel. It holds `maisecrets/__init__.py` and `maisecrets/detection/` with its
rule data, and no module of the plugin. It needs no other package and runs on Python 3.9 and later. It is on PyPI
since 0.8.28 (`pip install maisecrets`); to build it from the checkout:

```bash
python3 -m pip wheel --no-deps -w dist .        # dist/maisecrets-<version>-py3-none-any.whl
python3 -m pip install dist/maisecrets-*.whl
```

The version is the plugin's version (`.claude-plugin/plugin.json`); a wheel from `main` or a tag has the released
one. `importlib.metadata.version("maisecrets")` gives it. Without the plugin modules, each argument left `None` takes
no config, no sources and no reference form: a detector from the wheel never reads the home folder.

```python
from maisecrets.detection import Active, Detector, Host, NO_REFERENCES, NO_SOURCES

d = Detector(
    regions=Active(regions=("generic", "de"), languages=("en", "de"), source="mine"),
    sources=NO_SOURCES,          # rules of your own, allow list, term lists, imported values: a Sources object
    references=NO_REFERENCES,    # how the caller writes a reference into text: a References object
    host=Host(user="me", year=2026),
)
for m in d.findings(text, channel="tool", path="notes.txt"):
    print(m.kind, m.type, m.start, m.end)
```

- **Each argument left `None`** takes the plugin's default when the plugin is there: the config of this computer,
  the readers of the home folder (`maisecrets/sources.py`), the placeholder form (`maisecrets/placeholder.py`), and
  this computer's user name and year.
- **A detector with all four given** reads nothing of the host and imports no module of the plugin
  (`tests/test_detection_package.py` shows this in a fresh process).
- **Two detectors in one process** keep their own rule lists, allow lists and caches, also in two threads and one
  inside a scan of the other (`tests/test_detector.py`).
- **A function given as `regions`** is asked when the rules load: the first scan and each `reset()`. A changed config
  takes effect at `reset()`. `regions()` names the regions that the rule list was loaded for.
- **`with d.activate():`** makes every function of the module in this thread use `d`, for a caller (such as a hook)
  that calls `maisecrets.detect.scan` directly.

## The API

`maisecrets.detection.__all__`:

| Name | What |
|---|---|
| `Detector` | A detector with its own configuration: `scan`, `findings`, `rules`, `allow_list`, `explain_allowed`, `regions`, `reset`, `slowest_user_rule`, `activate`, `label_names_a_number` (since 0.8.30, below), `label_changes_a_number` (since 0.9.6, below). `scan` and `findings` take the text as a `str` (a subclass of `str` too) and raise `TypeError` for anything else, `bytes` and `None` included (since 0.8). A `channel` other than `prompt` or `tool` raises `ValueError` (since 0.9.4). They take an optional keyword argument `fields` (since 0.8, additive): the field names of values in the text, below |
| `Match` | One hit: `kind` (the rule id), `type`, `value`, `start`, `end`. Its `repr()` and `str()` show the rule, the type, the offsets and the length, never the value (since 0.9.4). `start` and `end` count the Unicode code points of the `str` that was scanned, and `text[start:end] == value` |
| `Sources`, `NO_SOURCES` | What a scan takes besides the built-in rules |
| `References`, `NO_REFERENCES` | The reference form of the caller |
| `Host`, `THIS_COMPUTER` | What a scan reads of its computer |
| `Active`, `resolve_regions` | The regions and label languages, and their resolution from a config (`locale=` to give the locale). `Active(..., business_addresses=True)` (since 0.9.11, the setting `business_addresses` `mask`) masks the address of a company, an office or a public place too; the default leaves it as text. A `Detector` given an `Active` with a region or a label language that the JSON entry point does not know raises `ValueError`, which names the known codes (since 0.9.4; before, an unknown region was ignored and an unknown language raised `FileNotFoundError`) |
| `user_rule` | A rule of your own, for `Sources.user_rules` (returns a `Rule`) |
| `TYPES` | The type vocabulary: each type a `Match` can carry, with its `family` and `class` (`maisecrets/detection/types.json`) |
| `ScanIncomplete` | Raised by a scan past its `deadline=` (since 0.8.24): `findings`, `reason`, `read`, `timing`, below |
| `ScanTiming`, `scan_timing` | Where the time of a scan went: the rule pass, the name service and the stage where a deadline stopped it, below |

The rule tables and the helpers of `core.py` are no API: they change with the rules.

**Line ends** (since the next release, #253): the rules end a line at `\n`, so with `\r\n` line ends
`AUTH <value>\r\n` was no Redis line and a password after its label was cut. Now `scan`, `findings` (with and
without `fields`), `findings_with` and `leaves.findings_by_leaf` read a text with `\r\n` line ends, or with lone `\r`
line ends and no `\n`, twice (`line_ends.py`). The first read is the exact call of the release before, `fields`
included. The second reads the LF form (the `\r` of each `\r\n` dropped; in a text with no `\n` each `\r` as
`\n`) and puts each hit back in the caller's text. Each hit of the first read stays as it is, so a filter after the
scan, such as `is_fixture` on the hook path, sees the hits of the release before. Of a hit of the LF form only the
characters that no hit covers are added, as hits of their own that overlap nothing, and only when each hit it
overlaps has its type (where hits of two types touch, nothing is added there): a password cut at its line end gets
its rest as a second hit. A part of white space only, and an AUTH before a SASL mechanism of the IANA list, an RFC
or an HTTP version name (in any case, also before signs), are no addition. The merge sorts the hits once and then
uses one index over all types; it counts its work and stops at the deadline. A cut of the merge of a record names the
leaves it finished in `read`. A cut or an ordinary failure of the second read leaves every hit of the first, and
`findings_with` keeps its remote status. After a cut, the hits found in time are put back once and merged within one
recovery deadline. A record also looks at the deadline while it makes the LF copy and while it lays out both
objects for the second read; a cut there gives the first read as the release before gave it. These bounds are the
library's: the cost of a hook that redacts the hits is the hook's. In a tool
result, a rule hit that overlaps a stored value (resolved in this session, or found by its fingerprint) grows over
the whole chain of stored values and hits that overlap it, so no part of the chain stays in clear
(`hooks._join_exact_places`). A run of `\r` before a `\n` and a
lone `\r` in a text with `\n` stay as they are, and a hit that ran past a lone `\r` before still does (#257 is
open). `findings_with` asks the remote detector once, with the text as given, and returns its status as it is.
`findings_by_leaf` asks a caller's `label` once per path and puts `fields` (layout json) in the JSON text of the
copy; each pair holds the caller's leaf. A text with a CR line end costs two reads; a text without a `\r` is
scanned as before.

`core.py` keeps ten parts in modules of their own, so that each file stays readable: `value_checks.py` (the
checks of a value), `own_rules.py` (`OWN_RULES`, `FALLBACK_RULES`), `text_index.py` (the index of a text and the
test-code check), `encoded_mail.py` (an address with its @ as %40), `keyword_tail.py` (the vendored keyword
rules in linear time), `export_cells.py` (the cells of a password export), `presidio_regex.py` (the
corrections of Presidio's patterns), `deadline.py` (the deadline of a scan and
`ScanIncomplete`), `timing.py` (`ScanTiming`) and `company_numbers.py` (the postcode and the VAT ID of a company's
address: `_free_company_numbers`, `_VAT_GAP_RE` and the other constants of that check). `core.py` imports each of their
names, so `core.<name>` is the same object; of `company_numbers.py` it imports only `_free_company_numbers` and
`COMPANY_NUMBER_TYPES`. `Detector` inherits `label_names_a_number` from `label_number.py`. A patch of such a name on the core does not reach the functions of the part:
patch the module that defines the name.

## A label that names a number: `label_names_a_number` (since 0.8.30)

A caller that scans numbers only up to a cap (the gateway scans at most 2,000 numbers of a response) must still scan a
number whose label can make it personal data. `Detector.label_names_a_number(label)` says which labels those are:

```python
from maisecrets.detection import leaves
d.label_names_a_number(leaves.label(("customer", "steuer_id")))   # True with the region "de"
d.label_names_a_number("order_id")                                 # False
```

- **`label`** is the string that `leaves.label(path)` returns for a leaf. A label that is not a `str` raises
  `TypeError`; `""` (no label) is False.
- **False** means: a digit-only value of 7 to 19 digits under this label gives no finding that the same digits give
  without the label. **True** means: an active rule can read such a number because of the label (a tax id, a phone
  number, a national id, a social security or health insurance number, a number after an id label, a rule of your
  own with a label in its regex). A label that gives a finding only for some numbers is True.
- **It follows the detector:** its regions, its label languages and its rules of your own. `steuer_id` is True with
  the region `de` and False without it.
- **How it answers:** the rules themselves are asked, not a copy of their words. `label_number.SAMPLES` holds one
  recipe per rule that reads a digit-only value only after a label: a length, first digits and the check of the core
  the value must pass (`de-tax-id` passes the tax id checksum, `phone-after-phone-word` is a national number). The
  values are made at run time. A label is True when one sample under it gives a finding that the bare sample does not
  give, in the field form (`fields=` with the path `(label,)`) or in the text form `label: <value>` of
  `findings_by_leaf`, in the tool or the prompt channel. Measured over the 2,747 words of the test's word pool (regions
  generic, de and us), the two forms differ for one word only (`cc `, text form alone); in the test's discovery the
  prompt channel adds one finding the tool channel does not give (a 16-digit card number after a card word). A rule of
  your own has no recipe: its samples are the digit runs its own regex can match, scanned with those rules.
- **Cost:** the first call for a label scans the samples (about 1 to 160 ms on an M-series laptop, median about 36 ms
  for a False label: a True label stops at the first sample that gives a finding); each later call is a dictionary
  lookup. The answers live with the detector until `reset()`, at most `label_number.ANSWERS_MAX` (4,096) labels; the
  oldest goes first. A caller whose keys change with every response (dates, ids) pays the first call for each new
  key: bound the new labels per response. It never scans a value of the caller.
- **A list index given as a string** (`phones.0` split at the dots into `("phones", "0")`) is no key since 0.8.30:
  `leaves.label` gives the key above it, `phones`, as for an int index.
- **What it cannot see:** a rule whose label-only finding needs a value that no recipe makes (a recipe gives one
  value per rule; a rule whose own filters accept only some values of a shape can refuse it), a rule of your own whose
  regex the sampler does not read (it takes the first 8 alternatives of an alternation and skips assertions and back
  references), and a finding that needs more context than the label (a word in a neighbouring field).
- `tests/test_label_number.py` holds the pinned labels, the regions, a rule of your own, the cache, and the
  completeness check: it finds the rules that read a digit-only value only after a label from the rules' own data
  (each rule's regex and check, its context and keywords, the label files and the word tables of `personal.py`), and
  fails on a rule without a recipe, on a recipe its rule does not read, and on a rule of a number type that has
  neither a recipe nor a reason in `NEVER_LABEL_ONLY`.


### Both directions: `label_changes_a_number` (since 0.9.6)

`label_names_a_number` answers one direction: whether a label adds a finding. A label can also take one away: a
16-digit number that passes the Luhn check is a card bare, and no card under `id`, `order_id`, `uuid` or `ref`. A
caller that takes the findings of a number under one label for the same number under another label needs both
directions (ai-gateway #1822: a card under `id` stayed in clear). `Detector.label_changes_a_number(label)` is True
when a digit-only value of 7 to 19 digits under the label gives other findings than bare: one more, one fewer or
another. False means the findings are the same under the label and bare.

```python
d.label_changes_a_number("series")      # False: a series of numbers is no label of a number
d.label_changes_a_number("id")          # True: a card under `id` is no card (label_names_a_number("id") is False)
```

It asks the same samples in the same forms and channels as `label_names_a_number`, and a Luhn-valid number of each
card length from 13 to 19 digits (`label_number.bare_samples()`), which rules find bare. A label for which
`label_names_a_number` is True is True here too. `""` is False, and the answer is cached per label until `reset()`.

## Field names: `fields` (since 0.8)

A caller that has the structure of its data (a JSON response walked with a field path, a key-value record) can give
the field name of a value with the text, instead of the core guessing it back from the text:

```python
d.findings("0171 4829173", channel="tool", fields=[(0, 12, ("customer", "telefon"))])   # one PHONE, 0-12
d.findings("0171 4829173", channel="tool")                                            # no hit
```

- **The shape:** a list or tuple of `(start, end, name)`. `start` and `end` are the span of the value in code points
  of the text, `0 <= start < end <= len(text)`; `name` is the field path, outermost first, a tuple (or list) of `str`
  and `int` parts. A wrong shape raises `TypeError`, an offset outside the text `ValueError`; the message names the
  position (`fields[1]`) and never a part of the text or of a name. Fields may overlap.
- **What a name does:** it is evidence as the same label before the value in text is, and only that. The last part of
  the path that is no list index is put before a copy of the value (`telefon: <value>`) and that line is scanned with
  the rules of the call. A hit inside the value is added when the bare value has none there and the scan of the whole
  text has none there either (`maisecrets/detection/fields.py`). Two parts of a name are read for what they name
  (since 0.8.26, ai-gateway #1764): a last part that only wraps the value (`value`, `number`, `nummer`, `wert`)
  takes the name above it (`("phone", 0, "value")`, `("contact", "phone", "number")`, `("steuer_id", "value")`), and a
  phone word with qualifiers only (`phone_home`, `telefon_privat`, `mobileBusiness`, `phone_cell`, `phoneNumbers`) is
  the phone word. A name with another word (`phone_type`, `phone_country_code`, `mobile_app_version`) stays as it is.
- **What it never does:** take a hit away (the hits of the text stay as they are), add a hit outside its span, bring
  back a hit that the text around the value took away, or parse anything: the core reads JSON and the other formats of
  the text itself, as without fields. A field that names what the core read itself adds no second hit.
- **Names that add nothing:** a name the label rules give no evidence for (`id`, `value`, `data`, `title`, an unknown
  word), `key` alone (in API data it names a ticket key, an object key or a translation key as often as a credential;
  `api_key`, `secret_key` are labels as in text, and so is `token` alone), the cursor of a paged list
  (`nextPageToken`, `syncToken`, `continuationToken`, `purchaseToken`; not `PrevAuthToken`), and a name with a line
  break, `:`, `=` or a quote, or longer than 64 characters. `build_number` stays text.
- **A string after its label starts a line** (since the next release, #245): in findings() and findings_with() with
  `fields=` (a span with or without a label) and in findings_by_leaf (layout lines), a span or a string that holds a
  line break, whose first line holds more than blanks and whose start no line break comes just before (`notes: AUTH
  …`, `notes: | Date of Birth | … |`) is read once more alone, after the whole scan and its late step, as the
  gateway's second scan reads it: after a line break. In a record a line break follows it. With `fields=` the span is
  read with the text after it (up to 256 characters) and with nothing after it, and a hit counts only if both reads
  give it: no match runs past the span, and a cut tail is no end of the text. It is read by each rule that reads a line
  start (`^` in multi-line mode, or a lookbehind that tells a line break from a space: `(?<![^\n])`, `(?<=\n)`; a
  rule of your own too, while its time budget holds), the label and literal rules (a Kubernetes env entry), the
  key/value and bank-block readers (when the first line holds `:` or `=`, the string starts with a base64 or hex run,
  or the string names an IBAN, a Konto or an account) and the Markdown key/value rows. In a record a gzip run in the
  string gives the output that the record scan inflated from its pool: the step inflates no run again. A hit inside
  the string is added where it overlaps no finding (in findings_with, no key part either). Then (#284) a string
  with a lone CR is read a second time, where a lone CR ends a line as an LF does (a CR at the end of the string too)
  and a CRLF stays; a string with a CRLF takes one more read, where a lone CR ends a line and the CR of a CRLF is a
  blank before the LF (#311: the AUTH rule allows blanks before the line end, not a CR). The offsets stay, and the
  first read keeps its hits, as a rule of your own may take a CR inside a value. The hits of #284 enter no
  step of the release before: they wait aside until the entry point (findings, findings_with, findings_by_leaf) has
  its finished result, after this step and its spread, the password alone on a first line (#240) and its spread, the
  read of the LF copy (#253), the rest of a password around a token (#262) and, in findings_with, the name service.
  Only then a hit of the second read is added on free characters, and a hit that holds each finding it overlaps
  whole and reaches past them replaces them with one finding of its span (`requirepass <IBAN>-…` is one SECRET, not
  an IBAN and a clear tail). So each character of the release before stays masked. The hits that the read of the LF
  copy gives are not taken. A union ends before a closing tag in it: `</`, a tag name of letters, digits, `_`,
  `:`, `.` and `-` (a letter first, any length), blanks, `>`, with the `>` at most 64 characters past the hit; a `</`
  with no tag name and `>` is a part of the value (#311: `requirepass <IBAN>-xyz</9x!` is one SECRET). A tag that a
  CR or an LF splits (`</code` and `>` on the next line) is no tag: the union keeps that `</`. The hits are admitted
  in two passes: first each hit as the release before admits it (cut at its first `</`; the reads before the read
  of a CRLF as a blank); then, on characters that are still free only, a union widens up to the closing tag, a hit
  that took no union tries the longer cut, and the hits of the CRLF read come in. So each character that the
  release before masks stays masked, and the part of a union before its first `</` spreads as before. With
  `fields=` a union ends before a field that starts inside it too (at the first separator after the findings it
  holds: `,next=ok` after the value stays out). It is
  taken only where the string alone, read by the rules of the step and the rules of the findings in the string, gives
  the hit too, so a rule that ranks before it and holds a part of it keeps its finding. That read runs once per
  string, not once per set of rules that a union holds, and not by every rule: that would be a second full scan of
  each such string. The finding takes the rule and type of the longest SECRET among them (a card
  number inside a password is no card of a person), else of the longest; the hit on a tie. Every other finding of the
  scan of before stays as it was. A label-rule hit is a fixture as in the scan
  of the text (with `fields=` a test marker before the span counts). In a record a new value spreads to the other
  strings as any value does; a value of #284 spreads as found (exact, as for #240), into free characters only, with
  one lookup per place of its first run and per shape (offset of that run, length) of the values that share it. A
  detector of your own that wraps one (no `_run`) does not take the step in a record.
  Past the deadline the step and its spread raise ScanIncomplete; `read` leaves out each string that the step has not
  read yet and each string that the spread of its values has not searched. A cut in the admission of #284 keeps the
  finished result of the release before; its `read` leaves out each string with a hit of #284 and each string whose
  runs meet the runs of such a hit (a place of its spread). A cut keeps the hits of the spans read
  before it (their fixture check runs to its end) and the findings of the scan before the step, also where they stand
  after a span that the step has not read. A span apart from the spans before it is
  always read; spans that nest are read up to twice the text's length and 4,096 characters more (their own characters),
  and past that a nested span is not read alone.
  A rule of your own that goes over its time budget in these reads leaves the detector as in any scan, also where the
  scan of before alone would have kept it. `scan(fields=)` and layout "json" do not take this step. A hit that a
  finding covers in part adds nothing, a union does not spread into a string where a finding of before holds a part
  of its value, a match that needs the text after a `fields=` span (a lookahead that must see
  it) is not read, and a value that only the record around the string gives (a key/value block of several fields)
  stays with the record scan.
- **A password alone on the first line of a field** (since the next release, #240): in findings(), findings_with()
  with `fields=` and findings_by_leaf (layout lines, a string after its label: also an item of a list under a key,
  not the root string or an item of a list at the root), the tool channel only. The plugin's hook scans a tool result
  without `fields=` and does not run it. A span that does not start inside a token (no letter, digit or one of
  `_ - . + / % # $ ! & * @ ~ ^` before it), whose label does not keep its value, whose first line after blanks is one
  token, with a line break after it and another token after that line break inside the span (blank lines and blanks
  of any length between them). The label is the one the field or the string reads (`fields.named_key`: no list
  index, also one given as a string, and no wrapper such as `value`); it keeps its value when it names a cursor that
  ends in `token` (`nextPageToken`, also `NextToken`), the key of a file or a component, an id or the time or state
  after a word of a credential (`api_key_id`, `token_expires_at`), or is a lone `key`. A plain `id`, `request_id`,
  `cursor`, `next_cursor`, `expires_at` or `revision` keeps nothing. In findings_by_leaf(label=...) the caller's
  label is the label. The token: 8 to 32 printable ASCII
  characters with small and capital letters, a digit and a sign other than `- _ +` (an id of base64 or base64url has
  these only), no code sign, path or address (`" ' ( ) [ ] { } < > = , ; / \ : @ .`), not `#` or `-` first and no
  `++` or `--` last, no markup around it or doubled in it (`**Deploy1**`, `` `x` ``), no URL encoding (`%3D`), no ticket key (`PBE-2738...`) or type prefix (`cus_`, `prod_`) first, and no name: two parts or
  more between signs where each part is words, short runs of letters in one case and numbers, a hex number or a code
  of hex digits beside a word (`Linux-x86_64`, `FRITZ!Box-7590`, `Done!Merged2PR`, `Error#0x80004005`, `WARN#E42a7`),
  words in camelCase (`isCronEnabled3?`), or two numbers with a word that starts with a capital letter after each
  (`Win11Pro22H2!`, `v2Beta3!`). It also refuses a run of 12 letters and digits whose base64 is printable text, and
  it needs the evidence of chance of a value without a label (`bare_value_is_a_credential`). It is a `SECRET` of the
  kind `lone-first-line`. It runs last: after the fixture check, the step above, its spread in a record and the name
  service of findings_with() (its hit hides no span from the service), and it adds a hit only where no finding lies:
  a span of the service over a part of the token leaves the step nothing to add.
  In a record its value then spreads as found, with its signs (`Gamma152*`, not `Gamma152`), into free characters
  only, and not into a string whose label keeps its value (as above, or as for the spread of other values). The
  allow list holds back its exact value, and the rule id `lone-first-line` switches it off. In test code (the path,
  or a test marker before the field: `in_test_code`) its hit is a fixture, as a label rule's hit is. Past the
  deadline of the call (it wins over a deadline around it) it raises ScanIncomplete with the findings so far, in all
  three calls; it checks the deadline also while it reads a long string, and a record string it reads only to the
  token after its first line. After a name service that timed out, or past the deadline when the step starts,
  findings_with() adds nothing and returns its Result, as without the step; in a record its hits so far spread first, and `read` holds the strings read to their end. A field of one line is not read: an id looks the same. The form is narrow: the limits and the measured share
  of generated passwords are in KNOWN-GAPS.md.
- **Without `fields`** (or with an empty list) a scan is the one of before: `scripts/detection_fingerprint.py` gives
  the same bytes. Each field costs two scans of its value, one with the label and one bare. In `findings()` with no
  `path`, a field over the whole text costs one, since the scan of the text is its bare scan; `scan(..., fields=)`
  scans twice.
- `tests/test_detection_fields.py` holds these points; `tests/conformance/cases.json` has cases with
  `context.fields` in the gateway's shapes (a leaf with its field path, and a JSON text with fields of its own keys).

## The API: the decision of 2026-10-20

The wheel (`pyproject.toml`) makes the core usable without the plugin, so its names carry a promise. Decided by the
maintainer on 2026-10-20 (merge request !160):

| Name | Promise |
|---|---|
| `Detector`, `Match` (`kind`, `type`, `value`, `start`, `end`), `Sources`, `NO_SOURCES`, `References`, `NO_REFERENCES`, `Host`, `THIS_COMPUTER`, `Active`, `resolve_regions` | **stable** |
| `user_rule(id, type, pattern, keywords=(), secret_group=0)` | **stable**: the one way for a caller to make a rule of its own. The id becomes `user:<id>`; a wrong argument raises `ValueError` |
| `Rule` | **no stable constructor**: the type that `user_rule` returns and `Detector.rules()` lists. Of its fields only `id`, `type`, `keywords` and `secret_group` are promised; the other 17 belong to the detector |
| `TYPES` and `maisecrets/detection/types.json` | **stable** as the section "The type vocabulary" says: a listed type and its family stay; a class may be refined in a minor release; new types may come |
| `ScanIncomplete`, `deadline=`, `ScanTiming` and `scan_timing` | **provisional** (since 0.8.24, for the gateway's time budget): the names may change in a minor release, until the maintainer decides |
| `LazyRegex` | **removed in 0.8** (deprecated in 0.7.0): give `user_rule` the pattern as a string |
| The text of `scan` and `findings` | **a `str`**: anything else raises `TypeError` since 0.8, decided without a `DeprecationWarning` in 0.7. Before, `None`, `b""` and `0` gave no hits and other bytes or numbers raised whatever the first regex raised |
| The offsets of a `Match` | **Unicode code points** of the scanned `str`, `text[start:end] == value`. A UTF-16 caller (JavaScript, Java, .NET) counts a character outside the BMP, such as an emoji, as two units and converts. In a tool result a value hidden by ANSI codes or zero-width characters has the span of its original text, those characters included; a value that only the scan of a terminal window title on its own finds (OSC 0, 1 or 2, up to 512 characters, the first 64 distinct titles of a text: `detection/osc_titles.py`) has its own span in the title; a finding of the whole text keeps its span |
| `maisecrets.detect` and the other old names | **not API**: plugin modules, not in the wheel |
| The hits themselves | **not API**: a patch version may find more or fewer values; `docs/BENCHMARKS.md` and `scripts/compare_bench.py` report how |

**Changes to a stable name go through a deprecation, also before 1.0:** the old form keeps working with a
`DeprecationWarning` for at least one minor version, the changelog says so under "API" (a commit footer
`API: …`, `scripts/release.py`), and only then it goes. A
1.0 of the wheel would freeze the stable names. `region` and `channel` for `user_rule` come only when they are meant
to be carried as API.

**Checks that hold it:** `tests/test_detection_package.py` pins `__all__`, the parameters of `user_rule`, the stable
`Match` fields, a rule of your own found through a `Detector`, the `ValueError` of a wrong argument, that
`LazyRegex` is gone and the `TypeError` of a text that is not a `str`. `tests/test_code_point_offsets.py` pins the
offsets on texts with emoji and combining characters. `scripts/wheel_smoke.py` makes a rule of its own through
`user_rule` in a fresh venv.

## The type vocabulary

`maisecrets/detection/types.json` lists every type that a `Match.type` of a built-in rule or pass can carry, and
`TYPES` is the same list as a read-only mapping:

```python
from maisecrets.detection import TYPES
TYPES["DE_TAX_ID"]       # {"family": "pii", "class": "pii.tax_id"}
TYPES["SECRET"]          # {"family": "secret", "class": "secret"}
```

- **`family`** is `secret` or `pii`. **`class`** is one of the classes of the benchmark (`bench/cases.py`), such as
  `pii.phone`, `pii.national_id` or `pii.bank_account`, or the family alone when the type does not say which kind it
  is (`SECRET`). The benchmark reads its classes from this file (`bench/sources.py`). The classes today are the
  classes of the benchmark, so several types under `pii.national_id` (postcodes, vehicle plates, tax and company
  numbers) are candidates for a finer class later.
- **Stable:** a type that a release lists is not renamed or removed without the deprecation path above. When its
  last rule goes, the entry stays with a `deprecated` field for at least one minor version. The family of a listed
  type never changes.
- **May be refined in a minor release:** the class of a listed type. The changelog names each type whose class moved.
- **May grow in any release:** new types (a new rule, a new region, a vendored rule set that brings a new entity),
  and new optional fields in an entry. A caller handles a type it does not know by its `family` and `class` from
  `TYPES` of the installed version: that version lists every type it emits.
- **Not listed:** the type of a rule of your own (`user_rule`) and of a term list or an imported value of the
  plugin; the caller or the person chose it. The terms and imports of the plugin take listed types only.

`tests/test_type_vocabulary.py` derives the emitted types from the rules of every region and label language and from
the passes, and fails when a type is emitted and not listed, or listed and emitted by nothing (unless it is
`deprecated`). A vendored rule-set update that brings a new type is therefore red until the type gets an entry.

## The JSON entry point: maisecrets.detect/1

A caller in any language runs the core as a process: one JSON request on stdin, one JSON response on stdout.

```bash
python3 -m maisecrets.detection < request.json > response.json
```

It needs Python 3.9 or later and the wheel installed (or the plugin folder as the working directory), and no other
package. It reads no home folder, no config and no network. Each call is one process; it loads the rules of its
request and ends (about 0.1 s on an M-series laptop). A Python server uses the library in process instead.

The schema of the request and of the response is `maisecrets/detection/detect-1.schema.json` (JSON Schema 2020-12,
`$defs/request` and `$defs/response`); it ships in the wheel next to the code. The contract follows
`docs/DETECTION-CONTRACT-PROPOSAL.md`, with the keys the core fills today.

**The request.** A JSON object in UTF-8 (a byte order mark is allowed):

| Key | Required | Meaning |
|---|---|---|
| `contract` | yes | `"maisecrets.detect/1"` |
| `text` | yes | the text to scan, a string |
| `channel` | yes | `"prompt"` (a person typed it) or `"tool"` (a tool result or a file). The tool channel takes forms a prompt does not, such as a phone number under a key that names a phone |
| `regions` | yes | the country rule sets, such as `["generic", "de"]`: `generic` and the country codes the rules name (`de`, `us`, `uk`, …; an unknown code is an error). `generic` is always on; `[]` gives it alone |
| `languages` | yes | the label languages, such as `["en", "de"]`: the files of `maisecrets/detection/rules/labels/`. English is always on |
| `context.path` | no | the file the text came from: a value of a test file can then be a fixture and no finding |
| `context.fields` | no | the field names of values in the text: a list of `{"start", "end", "name", "format"}`, the span of a value in code points, its field path outermost first (strings and integers, at least one part) and an informative format. It is the `fields` argument of `Detector.findings` ("Field names" above): evidence as a label, never a finding taken away. A wrong field is an error with the path `context.fields[i]…` |

The order of `regions` and of `languages` does not matter. A key that the table does not name is an error, so a
misspelt key never goes unnoticed. One key of the proposal is
not in `maisecrets.detect/1` yet: `exclusions` has no form in the core today (a reference form is a `References` object of six questions, not a list
of spans). A caller drops a finding inside its own placeholders itself. A later release may accept it as a new
optional key; a request without them keeps its meaning.

```json
{"contract": "maisecrets.detect/1",
 "text": "{\"customer\": {\"telefon\": \"0171 4829173\", \"build_number\": \"20261021\"}}",
 "channel": "tool", "regions": ["generic", "de"], "languages": ["en", "de"]}
```

**The response.** One line of JSON with a fixed key order:

```json
{"contract": "maisecrets.detect/1",
 "engine": {"name": "maisecrets", "version": "0.8.0", "ruleset": "sha256:…"},
 "findings": [{"start": 26, "end": 38, "type": "PHONE",
               "provenance": {"rule": "phone-after-phone-word", "origin": "builtin", "layer": "deterministic"}}]}
```

- **`start` and `end`** count Unicode code points of `text`, `end` exclusive. The value is `text[start:end]`; the
  response never carries it, so a secret stays out of the output stream. A UTF-16 caller (JavaScript, Java, .NET)
  counts a character outside the BMP, such as an emoji, as two units and converts.
- **`type`** is a type of `maisecrets/detection/types.json` (section "The type vocabulary"), with its family and class
  there. The findings are sorted by `start`, `end`, `type` and `rule`, and no two of them overlap.
- **`provenance`** is informative: `rule` is the rule id (`Match.kind`), and it may change with the rules; `origin`
  is `builtin` and `layer` is `deterministic` in this release. There is no confidence.
- **`engine.version`** is the version of the plugin or the wheel. **`engine.ruleset`** is a sha256 over the rule list
  the request loaded (each rule's id, type, pattern, keywords and checks, in scan order), the regions, the label
  languages and the year. It is computed from the loaded rules, not from the files: a checkout with CRLF line ends
  and the release tree give the same digest. The same request, version and ruleset give the same bytes.
- **The year** is the one input from outside the request: a birth date must lie before the current year (UTC). It is
  part of `ruleset`, so the digest changes on 1 January.

**Errors.** An error is a response too, on stdout, with a non-zero exit status. stderr stays empty.

```json
{"contract": "maisecrets.detect/1", "error": {"code": "invalid_request", "path": "regions[1]", "message": "is no known region"}}
```

| `code` | Exit status | When |
|---|---|---|
| `invalid_json` | 2 | the input is not one JSON document in UTF-8, has a key twice in one object, or holds `NaN` |
| `unsupported_contract` | 2 | `contract` is not `maisecrets.detect/1` |
| `invalid_request` | 2 | a required key is missing, a value has the wrong type or is not known, a key is not defined, or the process got arguments; `path` names the field (`channel`, `regions[1]`, `context.path`; `""` for the request itself) |
| `internal_error` | 3 | the engine failed; the message names the class of the exception |

Exit status 0 is a response with findings. Any other status (1 from the interpreter itself, for example when the
package is not found) means no response was written. The message of an error is a fixed text of the engine: it
never holds a value of the request, not even the name of an unknown key, since a key is input as well.

`tests/test_detection_entry_point.py` runs the conformance cases (`tests/conformance/cases.json`) through the entry
point and compares each response with the Python API, checks every response kind and the two examples above against
the schema, runs one request twice in fresh processes and compares the bytes, and sends a secret-shaped value in each
wrong field and checks that no output holds it. `scripts/wheel_smoke.py` calls the entry point from the installed
wheel.

## A parsed object: findings per string, few scans (since 0.8.10, provisional)

A caller that holds a parsed response (a `dict` from an API) can scan each string in it apart, after its key. A call
has a fixed cost of about 0.6 ms, and a gateway response has 69 strings on average (prod, 7 days, 2026-11-02), so
most of the time goes to the calls. `maisecrets.detection.leaves.findings_by_leaf` scans fewer texts and gives each
finding back in the coordinates of its string:

```python
from maisecrets.detection.leaves import findings_by_leaf
for leaf, m in findings_by_leaf(detector, response):     # layout "lines", the default since 0.8.11
    leaf.path, leaf.value[m.start:m.end], m.type          # path: dict keys and list indices, outermost first
```

- **numbers=True** (since 0.9.6): an integer of 13 to 19 digits (the length of a card number) is a leaf too, as the
  string of its digits, found in the same scans; a card stored as a number then comes back with its path. Without it
  a number is never a leaf. Scan such numbers this way, not each apart: a call has a fixed cost, and a metric series
  of 2,680 epoch-ms timestamps scanned one by one took 1.7 s, in one call with `numbers=True` 0.09 s (Apple M5, the
  answer of ai-gateway #1822, 2026-11-11). A short text scanned alone costs less since 0.9.6 too (it walks only the
  rules its alphabet allows), but the cost per call stays.
- **label=** (since 0.9.61, layout "lines" only): a function of a string's path that gives the label written before
  the string, `""` for none, in place of `leaves.label(path)`. A caller that reads each string alone after a label of
  its own (its last key, where `label()` takes the key above a wrapper such as `value`) gets the same guarantee in one
  scan per record: each string's findings hold those of that string alone after that label. A label that cannot stand
  on a line of a record (more than 64 characters, a line break or a control character, one of `: = | " '`, a page
  cursor) is scanned alone, as written. The function must return a `str` (else `TypeError`); with layout "json"
  `ValueError`. 1,520 cells of 38,813 characters under their last key: 1.13 s of CPU time scanned one by one, 0.22 s
  with `label=` (ai-gateway #2596: a card under `{"id": {"value": …}}` is no card after `id`, and a card after `value`).
  The guarantee is that of `RECORD_CONTEXT_PER_FIELD` (4 or more), with the exclusions listed there (record context
  that marks a value as no person's or no secret).
- **layout "lines"** (the default since 0.8.11): one scan per record, each string on a line of its own after its last
  key, as written. A record is an item of the outermost list on a string's path; the strings in no list are one record
  of their own. So the scan of a string sees what a scan of that string after its key sees, plus the other strings
  of its record (`last_name` next to `first_name`), and nothing of another record. On the shapes of the gateway's
  check (a line break, JSON inside a string, a context word in a neighbouring record) it finds what each string
  alone after its key finds (`tests/test_detection_leaves.py`, `LinesLayoutTests`).
  A context of one field that speaks against a finding (a test marker, a company word, a template) counts only
  inside that field (`tests/test_record_negative_context.py`). `leaves.RECORD_CONTEXT_PER_FIELD` names the level of
  this guarantee and moves up each time a window that crossed a field is closed: 2 since 0.8.18 (the street after
  its label), 3 since 0.9.60 (a record over the normalisation limit of 1,000,000 characters is scanned whole and
  again cut into parts under the limit, normalised, so a token split by a zero-width space next to a large field
  is still put back together; a field over the limit alone is scanned once, as it is). A release without
  the constant is below 2; 4 since 0.9.61 (the scan of the cleaned copy, for a value in HTML entities or with a
  zero-width space, and the parent of an XML element keep the fields of the record, #198); 5 since the next release (a
  terminal OSC escape that opens in one field and closes in a later one no longer takes the fields between them out
  of the cleaned copy, #199); 6 since the next release (an unclosed vCard in one field ends with that field, #204);
  7 since the next release (a private key's match ends with the field it starts in, so it hides no phone number or
  IBAN of a later field; a full key after a key cut short, or glued to the END line of a key, is masked whole in
  each field it is in when key material follows its BEGIN line. The check of key material reads whole lines (of
  at most 64 characters each, a longer line in parts of 64) until it holds 64 characters or more, so at most 127:
  base64 lines of 64 characters, or of 8 or more before a line break (not before a space or a `|`), all of one
  width but the first and the last, no line the same as the line before, and a second line not the same as the
  first. These characters hold at least 40, not all hex digits, with an upper and a lower case letter and a digit,
  `+` or `/`. A `/` is in no more than one of 12 characters, and two or more lines under 64 hold a `+` or a `/` or
  start as DER (`M`) or OpenSSH. After the armor of an encrypted PEM key (`Proc-Type: 4,ENCRYPTED`, then
  `DEK-Info:` with a known CBC cipher and an IV of one cipher block in hex) three rules do not apply (the `/` rule,
  the rule for lines under 64 and the start check below) when the body decodes to whole blocks of that cipher, or,
  for a body cut short, when its characters look like random bytes: at least one sixth capital letters, one sixth
  small letters and one 24th digits. Such a body is still no cipher text when a padded key line has a padded line of
  the same length after it (a list of padded digests), or when it starts as a DER SEQUENCE (a length of the
  supported DER length subset: the short form or a long form of 1 to 3 bytes) with a SEQUENCE or an INTEGER inside
  that starts no key and runs into its last line (a certificate, a public key or an RSA public key). Other armor
  lines (`Version:`, `Comment:`) change no rule: the body of a PGP
  block starts with its secret key packet. Under 64 characters, only the end, a `-----` line, a quote or a last
  short line may follow. The lines of a key cut short after its match then follow the same rules line by line: the
  key ends before a line longer than the others, after a shorter line, after a line that ends in `=` padding, or
  after more than 64 characters of line breaks; then a last short line (before the end or a line break, not after
  padding) and, only in a PGP block, the checksum line (`=` and 4 characters). A line that
  comes again in these lines (A, A or A, B, A, B) makes them no key lines at all. So words, a table, a log line, a
  path or a list of ids after a header is no key body. The first bytes of the material are those of a private key:
  a DER SEQUENCE (`0x30`) with a length of the supported DER length subset in its shortest form, then the
  version 0 or 1 (PKCS#1, PKCS#8, SEC1) or the
  SEQUENCE of a PKCS#5 or PKCS#12 encryption algorithm (an encrypted PKCS#8 key); an OpenPGP secret key or secret
  subkey packet (tag 5 or 7, old or new format, version 3 to 6, a known public key algorithm); or `openssh-key-v1`.
  A line that ends in `=` padding is the last one. So distinct ids, base64 of text, JSON or counting bytes, lists
  of digests (sha256, sha384, sha512), certificates and public keys are no key body. After the armor of an encrypted
  PEM key, some digest lists are whole cipher blocks of random bytes, so they are masked (docs/KNOWN-GAPS.md). A
  longer line ends the key also at the end of the text. The private-key regex runs first, exactly as before this
  change, with its own placeholder and other checks;
  its findings come first. The pieces of key material come in the last step, with the `late` rules: a piece is
  cut at the bounds of the regex's matches and judged by the same checks, and only its parts that no finding
  covers are added. A piece that fails a check adds nothing. A regex match that a finding of another rule
  overlaps stays as before; only the BEGIN line of a key whose lines go on past that match is added.
  A match that is one whole key with key material keeps the parts that no finding covers, also where another rule
  overlaps it: in a later string of a record, core judged the match of the record, not this one. A piece that is
  a whole regex match adds something only if it has key material after one of its BEGIN lines, or if it is one
  whole key (its BEGIN and END lines, no BEGIN between) whose body starts a key (lines joined with spaces) or that a
  private-key finding before it runs into: in the same text the
  regex step judged it, and in a string of `findings_by_leaf` the release before read it only as a part of the
  record.
  `findings_with()` adds the same parts as `findings()`. Past the deadline, the late step gives the parts of the
  passes that ran to their end. So every character that a finding masked before stays masked, in each channel, in
  a text, with `fields=`, in `findings_with()` and in both layouts of `findings_by_leaf`.
  `tests/test_pem_next_baseline.py` checks this against the spans that the release before (8d845f94) itself wrote
  for 80 cases; random texts are compared against that release's regex path patched into this tree. `findings_by_leaf` reads each string alone for this
  step. In a record scan a regex match that runs past its field ends at that field end; it is judged on the
  whole match, as before. Where that field holds only the BEGIN line (with its armor lines and a closing quote),
  the finding stays only if the release before reported a private-key finding at that start: a second scan of the
  record under the regex path of the release before decides it, once per record and only for such a field. So a
  header alone in a field is no new finding in either layout. Before the
  material, armor header lines (`Name: value`, such as `Proc-Type:`, `Version:`, `Comment:`) and line breaks are
  skipped. A line break is a real one, `\n` or `\r` escaped, `\u000a`, `&#10;`, `%0A`, ` | ` or `|`, and between
  key lines also a tag of 1 to 4 letters (`</td><td>`, `<span>`). An armor value ends at the next line break of
  the kind before its header (`<br>`, `<p>` and `<div>` for HTML, the same tag for another tag), so a `<b>`, a `|`
  or a `%` of another kind is text in it. A real line break ends a value of every kind. A value has at most 1,024
  characters, the line break after it not counted; where no line break came yet, it is one word. A token glued
  to the END line stays in the key's finding as before, a `-----BEGIN` glued to it included. A key cut short
  alone in its field stays as before, #252).
  A private key with key material after its BEGIN line is no placeholder: `/fake`, `+dummy` or `sample` in its
  base64 is noise, and the key stays masked (#254). A key with no key material (`your-private-key-here`) is a
  placeholder, as before. A key written as a list, one string per line, is read as one key: findings_by_leaf joins
  a string that is a private BEGIN line alone and the strings after it in the same list, up to the first with an
  END line, scans them as one text, and adds the key's part in each string that no finding covers (#256). Only
  the key of that text is added: a private key, or the body of one with no END line that the base64 key rules
  read (a list cut before its END item). The step checks the deadline every 256 strings and before each run;
  a deadline names no string of a key list as read.
  Some exclusions read past their field on purpose: record context that marks a value as no person's or as no
  secret. A scan of the field alone does not see that context and reports the value (#195, #198):
  - a Figma file, component or style key (22 to 24 letters and digits, or 40 hex) after `key` or `file_key` when a
    Figma sign (`editorType`, `componentSetId`, a `node_id` such as `1:23`, a figma.com thumbnail) stands within
    600 characters in the same scan text. In a record over the limit the cut scan can report the key again when
    the cut falls between it and the sign (a false alarm, never a loss);
  - a street after a street key next to another field of the record whose key starts within 300 characters of it:
    a key that names the business of the record (`company`, `organization`, `firm`, `business`, `vendor`,
    `supplier`, also with `_name`; not camelCase, `companyName` stands in a person's contact), a field that names
    a place or the kind of the record (`category`, `type`, `location`, `venue`, `store`, `office`, `merchant`, …)
    with a business or public-place sign in its value (`category: restaurant`, `location: Hotel Adlon`), a name
    field (`name`, `display_name`, `displayName`, `legal_name`, `business_name`, `trade_name`, any case) that ends
    in a legal form the rule knew before (`Acme Inc`, `Beispiel GmbH`; not `SE` or `Co.`, which end a person's name
    too; a place word in a name is a surname: `Jane Park`), or a whole value that is a placeholder place (`Anytown`,
    `Muster…`). Only a sign that ends inside the 300 characters counts: a business or test
    address. Since 0.9.61 a word inside another field (a note `Bank`, a line of test code), a place key with a
    neutral value (`location: Berlin`), `org`, `employer` and `merchant` alone no longer count; in the street's own
    field every sign counts as before;
  - a VAT id on the line after its company's address (`address: Beispiel GmbH, …` then `vat_id: …`);
  - every single name of a record in which a single-name value is a label translation (`Vorname`, `Name`): a form
    schema or an i18n file;
  - a placeholder name pair in two fields (`John` and `Doe`);
  - one gzip pool for the whole object: a large gzip run in one field leaves less for the next (#116).
  A caller that compares a record scan with a scan per field must not take these differences for a loss.
  A positive context still spans the record, so it can also give the same span a more specific type: a German VAT
  id after `tax_id` is an `ID_NUMBER` alone (the label rule) and a `DE_VAT_ID` in a record with an invoice word
  (`Rechnung`, `USt-IdNr`) in another field. The span and the mask are the same; compare spans, not types.
  A string that its record already holds after the same label (Slack writes each message twice, in `text` and in
  `blocks`) is scanned once, and the copy gets the findings of the first (since 0.8.18).
  A value in an inline node of its own after a cue node (since 0.8.18): the text nodes of an Atlassian document
  paragraph are scanned also as one sentence, and the findings are cut into the nodes; a value found in one string
  of a response is masked in the other strings that hold it as a whole word (Slack's bold or code element after
  `Passwort: ` in its blocks, found from the message's text field). A name or user name spreads with two words or
  more, any other value with 8 to 256 characters, a letter and a digit and none of the common shapes (a date or a time,
  `host:port`, `file:line`, `__name__`, `@Annotation`, a ticket key, a version): one word (Wolf, Sommer, a word after
  `password:`) is also a word of other strings. A string whose key
  names no secret (a cursor, `component_key`, a lone `key`, an id, `token_expires_at`, a revision) gets no spread.
- **layout "json"** (the default of 0.8.10): one scan of `json.dumps(obj, ensure_ascii=False)`. In that text a line
  break is the two characters `\n` and a quote gets a backslash, so an address can run over a line end and a label
  inside a string is lost; and a context word of one record can give a finding in the next. The gateway's check of
  0.8.10 found 4 such differences in 48 cases. `json_text(obj)` gives that text with the place of each string.
- **The name of a person's role** (since 0.8.12): under `author`, `reviewer(s)`, `assignee(s)`, `reporter`,
  `creator`, `organizer`, `attendee(s)`, `committer`, `approver`, `requester`, `merge_user`, `merged_by`, `closed_by`,
  `approved_by` and `requested_by`, the key `name`, `displayName` or `fullName` is written as `<role>_name`
  (`author_name: …`), a person label of the core: a full name whose surname is also an English word is found there,
  which after the weak `name` read as words. A value with a word of an account, a group or a state (Deleted User,
  Platform Team, Plattform Mannschaft) stays text after such a key, in a scan of text too.
- **The label** of a string is its last key, unless that key could change the label line: a key that is empty or
  longer than 64 characters, holds a line boundary (`\r`, U+2028 and the others of `str.splitlines`) or a control
  character, holds one of `: = | " '`, or names the cursor of a paged list (`nextPageToken`, as the gateway). Such a
  string stands on its line without a label, and starts a scan of its own: after another string, that string's last
  line (`password:`) would read as its label. `leaves.label(path)` gives the label of a path, "" for none (since
  0.8.16; `_label` stays an alias).
- **A span** is one of the string as the caller holds it; `m.value` is `leaf.value[m.start:m.end]`. A finding in a
  key, a label or the structure belongs to no string (`leaf` is None); one that runs past the end of its string is cut
  there; a span of length zero stays one, also at the end of a string. A string that is empty or white space only
  is not scanned and does not cut its record (it holds nothing to find). Placing the findings is
  one pass over the strings and the findings. A value JSON cannot hold raises `TypeError`, a cycle `ValueError`.
- `tests/test_detection_leaves.py` holds these points.
  So a password and a first and last name reach such an element; a single surname alone in it stays as it is.

## A deadline: stop a scan in time (since 0.8.24)

`Detector.findings(text, ..., deadline=)`, `Detector.findings_with(text, ..., deadline=)` and
`leaves.findings_by_leaf(detector, obj, ..., deadline=)` take a `time.monotonic()` value. Without it nothing changes.
`findings_with()` bounds both its steps by it: the rules as `findings()` does (since 0.9.4; before, only the remote
step), and the remote request.

Past the deadline the scan stops between rules, between the hits of a rule (since 0.8.25), between its steps (the
personal data, the cleaned copy, the terms) and between record segments. `findings_by_leaf()` also checks it before
and while it prepares the scan (since 0.9.42, #152): before the JSON text, after each record, and before the rules of
the response. A deadline that has passed at the call stops there, with no findings, before any text is built; in layout
`lines` this holds also for an object with no string, which returned `[]` before. The step of the personal data
checks it at each hit of each of its regular expressions too, and a cut step frees no number of a company (since the
next release, #203). The last step (the late rules) makes no copy of a text without its disguise characters past the
deadline (since the next release, #258), in `findings()`, `findings_with()` and `findings_by_leaf()` alike, also in
the hints before it and in the strings that a cut scan reports as read: in the tool channel, a text with a character that the copy takes out or
changes (any non-ASCII character, `&` or ESC) then stops with ScanIncomplete, also when the copy would hold no word
that starts a late rule (`Grüße aus München`, `a=1&b=2`). How far past the deadline a scan can run is the time of the step that is running then; a regular
expression of one rule always runs over the whole text. Measured on the reference host (`bench/`, a quiet Zen 5 core)
on synthetic tool results of 1, 2 and 4 MiB (code, a password export, a password table over the whole text, prose,
one run of characters without a space, a table of names, addresses and passwords), deadlines of 0.5 s and 2 s, the
most of 3 runs per cell, 36 cells per run and two runs of each version (#203):

| | Most past the deadline | Median |
|---|---:|---:|
| before the checks inside the personal step | 851 ms (the password table of 1 MiB) | 30 ms |
| with them | 496 ms (the run without a space of 1 MiB) | 37 ms |

These are measurements of these shapes, not a guarantee. Before the checks at each hit, a reviewer's table with a
password and a street, postcode and city in each row ran 1.9 s in one block of the personal step on a busy laptop;
the address table above did not reach that block's slow path on the reference host. The longest steps left are single regular expressions over
a run without a space (`email`, `generic-api-key`: about 0.6 s per MiB each). So plan with about 0.6 s past the
deadline on the reference host for a text up to 1 MiB; of the shapes measured, only such a run made it grow with the
size, and a slower host takes longer in proportion. On a busy host one step stretches with the load: a caller measured
2.6 s past the deadline on a laptop at load 25. With `fields=` the step of the fields checks the deadline at each hit
too (since the next release, #203): on 800,000 characters with 21,616 hits and a field over the whole text, a deadline
at 0.7 to 0.97 of the scan returned "done" 3.2 to 7.2 s late before, and now stops 67 to 112 ms after it; the whole
scan took 19.5 s before and 12.5 s now (a test of each hit against all hits before it is gone). After a cut inside the personal step,
the scan still adds what the step found, so the time past the deadline also grows with its number of hits (about
0.35 s for 27,000 hits on a laptop). Measure an overrun with a deadline late in the scan and with many hits too, not
only early. It raises
`maisecrets.detection.ScanIncomplete`:

- `findings`: what it found so far, in the call's return shape and offsets (`Match` for `findings()`,
  `(leaf, Match)` for `findings_by_leaf()`);
- `reason`: `"deadline"`;
- `read` (`findings_by_leaf()` only): the leaves whose findings in `findings` are complete. Their segment ran to its
  end; a string of a record over the normalisation limit needs its cut part too (since 0.9.60). A copy of a
  string, and the nodes of a joined sentence whose sentence was not read, are not in it. A value
  found only in a leaf outside `read` is not spread into the leaves in it. `None` for `findings()`.

- `timing`: a `maisecrets.detection.ScanTiming` with `stopped_in` set, below. `None` on an exception that a caller
  builds itself, and on one from the module functions of the plugin (`detect.findings`).

The text after the last finding is not scanned by every rule. A caller treats the rest as unscanned, for example
with its own patterns.

### Where the time went: `ScanTiming`

A scan that stops in its rules puts a `ScanTiming` on `ScanIncomplete.timing`; it needs no block. Every other outcome
returns as before, so a caller who wants the record of a scan that completes, or of a `findings_with()` whose name
service the deadline cut, opens a block around the call. The block holds the scans that run in its context, also
those in a copy of it (`asyncio.to_thread`, a task):

```python
from maisecrets.detection import scan_timing

with scan_timing() as t:
    result = detector.findings_with(text, remote=ner, deadline=deadline)
log.info("scan %s", t.as_dict())
```

The record holds numbers and the name of one step only, never a text, a value or a finding. Its fields (times in milliseconds of
`time.monotonic()`):

| Field | Meaning |
|---|---|
| `rules_ms` | The rule pass of `Detector.findings()`, with the check of the fixtures after it |
| `prepare_ms` | The work of `findings_by_leaf()` before its first scan: the JSON text, the records and their segments, and the rules of the response (since 0.9.42) |
| `ner_ms` | The name service: each `RemoteDetector.ask()` from its start to its return |
| `ner_calls` | The requests to the service: a proof and a retry each count |
| `ner_chunks` | The pieces of the text that a request started for |
| `ner_wait_ms` | The time a piece slept on the `Retry-After` of a busy service. The wait in the service's queue is part of the request, so it is in `ner_ms` |
| `chars_total` | The characters of the texts the scan was given (for `findings_by_leaf()`, the texts of its segments, each string after its label) |
| `chars_scanned` | Those that every step checked to its end: all of a complete scan, none of a text whose rules stopped, the `checked_to` of the name service |
| `stopped_in` | Where the deadline stopped the scan: `prepare` (`findings_by_leaf()` before its first scan; the stopped call adds nothing to `chars_total`), `rules` (also when the rules used the budget before the name service was asked), `ner_request` (the service did not answer in time), `ner_wait` (a piece slept on a busy service), `ner_merge` (the spans of the answers were sorted out). `None` when nothing stopped it: also when a request's own `timeout`, not the deadline, ended the name service (then `chars_scanned` is below `chars_total` and the `RemoteStatus` says `timeout`). A stopped name service raises no exception: `findings_with()` returns its `Result`, and the record in the block names the stage |
| `slowest_rule` | The step of the rule pass with the longest time on one text: a rule id, or `export`, `personal` (the personal data and the cleaned copy of a tool result), `terms` or `imports`. Its time holds its regex, its checks and its hits, so a slow `References` callback counts for the rule whose hit asked it. A scan inside a step, in the same thread and under the same record (the cleaned copy of a tool result in `personal`), counts for its own steps, not for the step around it. A step that the deadline or an error ends counts until that moment. `None` when no rule pass ran. On a coarse clock (Windows before Python 3.13, about 15.6 ms) a fast step can count 0 ms, so the field means something only for a step far above the tick |
| `slowest_rule_ms` | The time of that step |

With pieces in parallel, `ner_*` stages name the first piece whose spans are not kept yet: the piece that
`checked_to` waits for. Times of pieces in parallel, and of scans in several threads under one record, add up: a
sum, which can be more than the time on the clock.

Without a deadline and without `scan_timing()` a scan reads no extra clock. With one, `Detector.findings()` reads
`time.monotonic()` at its start and at its end, and each scan reads it at its start, once per step and once at its end. With a
deadline the loop read the clock once per rule before; the same read now also ends the step before. The record counts the scans of
`Detector`; the module functions of the plugin (`detect.findings`) give none.

One rule's regex on one text cannot be interrupted, so a scan can pass its deadline by its slowest single step. A
`References` you give is asked during the work on each hit: a slow one adds its own time per hit, but past the
deadline only the hit in work still asks it (before 0.8.25 every hit of the running rule did).
Measured on the reference host (AMD EPYC 9645, 2026-11-05), five runs per budget of 0.05 to 1 s:

| Input | Whole scan | Time past the deadline |
|---|---:|---:|
| 1 MB tool text, `findings()` | 9.2 s | at most 109 ms, median 5 to 53 ms |
| Slack history of 88 KB JSON, `findings_by_leaf()` | 0.32 s | under 1 ms |

## Many texts at once (since 0.9.49, provisional)

`Detector.findings_many(texts, channel, *, workers=None, deadline=None)` returns one list per text, in the order of
`texts`: the list that `findings(text, channel, fields=...)` gives. An item is a string or a `(text, fields)` pair. An
empty batch gives `[]`; one string as `texts`, or a `workers` that is no int, raises `TypeError`.

- **Threads only without the GIL.** On a free-threaded Python (3.14t) the texts run in a pool of up to
  `os.process_cpu_count()` threads over the one detector. With the GIL a scan gains nothing from threads, so the texts
  run in the calling thread unless `workers` asks for more. For several cores with the GIL, a host runs its own
  processes or subinterpreters, each with its own detector.
- **A cold detector scans its first text alone.** The first batch with threads scans its first text in the calling
  thread before the pool starts: a cold detector builds state in its first scans, and 8 threads that build it together
  used 10 to 35 % more CPU (#162). The mark is an attribute of the detector, so two first batches at the same time
  both do it; only the speed differs.
- **One deadline for the batch.** Past it the call raises `ScanIncomplete`: `findings` has one entry per text (the
  full list, the hits so far of a text that stopped, or `None` for a text that did not start), `read` the sorted
  indices of the texts that completed, and `timing` the record that the first stopped text carried (inside a
  caller's `scan_timing()` that is the caller's record of the whole batch; `None` when the deadline passed between
  two texts).
- **Each text runs in its own copy of the caller's context**, also serially: a text changes no context variable of
  the caller. A `Sources` or `References` object of the caller is called from the pool threads and must allow that.
- An error of a scan, or an interrupt of the caller (Ctrl-C), stops the texts that have not started. The error
  reaches the caller when the threads end; an interrupt reaches it at once, and a scan that runs then ends in its
  thread after the call returned (it may still call the caller's `Sources` or `References` object).

`tests/test_one_detector_many_threads.py` holds that one detector in 8 threads finds in each text what one call finds;
CI runs it also on 3.14t, and a release waits for that job. Its limits: it scans with `findings()` on the `tool`
channel (a third of the texts with a field and a far deadline), without a `Sources` or `References` object, and it
does not reliably catch a cache that is published before it is filled. `tests/test_findings_many.py` holds the points above.

## A remote detector (optional)

The rules find few names (docs/NER-EXPERIMENT.md). A named-entity service can add them after the rules, through
`maisecrets/detection/remote.py`. It is off unless a caller gives one, and the entry point above never asks one: it
reads no network.

```python
from maisecrets.detection import remote

ner = remote.RemoteDetector("http://127.0.0.1:8765/", format="hf", model="d3-onnx-fp32@d421f57d", timeout=0.3)
result = detector.findings_with(text, channel="tool", remote=ner)
result.findings          # the findings of the rules as they are, and the spans of the service (Match.score set)
result.remote.state      # "ok", "partial", "unavailable" (result.remote.reason: timeout, refused, network, policy, http, answer), "too_long"
result.remote.checked_to # where the unchecked rest of the text starts: total after "ok", 0 when nothing was checked
response = contract.result_response(detector, result)    # the same as JSON (maisecrets.detect/1)
```

- **Offsets** of the answer are code points of the text, as a Python service counts them (`str` indices). A service
  that counts UTF-16 units or bytes masks the wrong place after a character outside the BMP; the rules' findings
  stay, the name does not get masked.
- **Wire formats.** `hf`: Hugging Face token classification, `{"inputs": text}` in, `[{"entity_group" (or
  `entity`), "start", "end", "score"}]` out. `presidio`: Presidio Analyzer, `POST /analyze` with `{"text",
  "language"}`, `[{"entity_type", "start", "end", "score"}]` out. A label `B-PER` or `I-PER` counts as `PER`.
- **Classes.** `classes` maps a class of the service to a type of `types.json`. The default is `PER` and `PERSON` to
  `NAME`, the one class the NER experiment measured; an operator adds more (`{"LOC": "ADDRESS"}`). `min_score` sets
  the least score per type; there is none by default, and no threshold here was chosen from a benchmark.
- **A product name, a greeting and a button word are no person.** A name span that `remote.is_no_person(span)`
  accepts is dropped: a product name (`remote.is_product_name(span)`: a word of `PRODUCT_WORDS` alone, or one followed
  only by words of `PRODUCT_WORDS` and `PRODUCT_TAILS`, as "Claude Code"), a word of `GREETING_WORDS` alone, and a word
  of `UI_LABEL_WORDS` alone ("Allow", "Deny", "Submit") and a word of a test runner's summary alone (`RUNNER_WORDS`:
  "Ran", "Passed", "Skipped") and a word of `NEVER_A_NAME` alone ("WebFetch", "PostToolUse", "Users"). That list
  holds only words that are never a name in any language. Since 0.9.22 also a code with a digit and no word of three
  letters ("D8"; a name with a digit next to it, "Schmidt2", stays), an initial and one to three acronyms of
  `ACRONYMS` ("G. PII"; "J. LEE" stays), and a greeting phrase (`remote.is_greeting_phrase`: every word a greeting
  or a word of `GREETING_ADDRESS_WORDS`, one a greeting: "Hallo Ihr Lieben", "Liebe alle"). On 334,158 gold name
  spans (Nemotron test, Gretel, Mendeley, Privy, DialogPII dev and val) the digit rule drops 3 person spans (Nemotron
  2, Gretel 1) and 498 spans of Gretel's broad `name` label; the other two rules drop none. Since 0.9.23 a word of
  `ACRONYMS` alone is no person either ("NER", "MCP"): the service took "NER" alone for a name. Since 0.9.53
  `is_no_person_in` also drops a name that an import line imports (`remote.is_import_target`): one word without
  white space, with two or more changes from a small ASCII letter to a capital, in the list of names after `import`
  at the start of its line, with only commas and `as` between (`from .jira_oauth import JiraOAuthHandler`,
  `import { getElementById }`). The same word in prose stays a name ("Dr. DeLaCruz", "import the contacts of
  MaryJaneWatson"), and so does a name with one change ("import McDonald"). A line in the form of Python
  (`from berlin import MaryJaneWatson`) is taken for code; an import over several lines is not read.
- **A word that is a name somewhere is freed only by its context in the text.** "Code", "Bash", "Edit" and "Home"
  are also surnames or given names. `remote.is_no_person_in(text, start, end)` frees them only in these contexts:
  - a product tail right after a product word, with only spaces between (`is_product_tail`: "Code" in "Claude
    Code", "Actions" in "GitHub Actions"). A tail that is a name (`TAILS_THAT_ARE_NAMES`: "Server") stays a name.
    "Code" stays a tail: "Claude Code" is in nearly every session, so a person named "Claude Code" is masked only
    by the rules;
  - a tool name in a hook label (`is_hook_label`, `is_hook_label_tail`: "PostToolUse:Bash"), before "(" or
    " tool", or after "ran", "run", "runs" or "via" (`is_tool_in_context`: "Bash(ls)", "the Edit tool", "ran
    Bash");
  - a folder name or a product word next to a `/` or a `\` (`is_path_segment`: "home" in /home/x), or a path of
    only such words (`is_path_words`: "Users/Shared"). A login name in a home path is personal data and stays a
    name, also as "Users/" and the login name, and also when it is a folder name ("Home" in /Users/Home/).
  A caller that applies the spans itself calls `remote.is_no_person_in(text, start, end)`, the whole rule of the
  remote path (since 0.9.15; `is_no_person` since 0.9.8, `is_product_name` since 0.8.15).
  - since 0.9.54, a brand word alone where the text shows no person (`is_lone_brand`: a word of `BRAND_WORDS`, built
    by `scripts/build_brand_words.py` from Simple Icons less every word that Wikidata or a name list names as a
    person's name; not after a title or a greeting, not next to a first name or a name span of the service, not a
    home folder login).
    `is_no_person`, which sees the span alone, keeps such a word a name (#166).
- **A word that is never a name is never stored.** A NAME of the service made only of `NEVER_A_NAME` words (one
  word, a hook label or a path, `remote.is_never_stored_name`) is masked where it stands, as `⟦NAME⟧`, and never
  goes into the store (`Vault.put_many`), whatever the filters before let through. A word that is a name somewhere
  is stored when the filter keeps it.
- **A company is no person.** A name span that `remote.is_company_name(text, start, end)` accepts is dropped: it ends
  in a legal form that is never a title or an initial, in its usual spelling (GmbH, mbH, LLC, LLP, Ltd, Inc, Corp,
  Limited, PLC), or one follows it without a comma. Public since 0.9.11 (#46). Known limits: "X, Y and Z", "X-Y" and
  a company with SE, AG, KG, S.A. or N.V. read as persons (those forms are also titles and initials).
- **It only adds.** A span is kept only where no finding of the rules and no span kept before it lies. A finding of
  the rules is never removed, made smaller, moved or retyped. A span that ends inside a word is widened to the whole
  word.
- **The service never sees a finding of the rules.** Each one goes out as filler (`_`) of the same length, so the
  offsets of the answer fit the text. `mask=False` sends them as they are: the filler costs the model of the NER
  experiment 21 of 2,482 names on the V3 samples (docs/NER-EXPERIMENT.md, "The remote path"). The plugin allows it
  only for a service on loopback or a Unix socket.
- **A failing service changes nothing.** Slow (over `timeout`, or past the `deadline` of `findings_with`, one budget
  for several texts), refused, an HTTP error, or an answer with any item it cannot read: the findings of the rules
  alone, and `result.remote` says `unavailable` and why. Nothing of the service raises.
- **A long text goes in pieces** (since 0.9.29, #105). A text longer than `max_chars` is cut into pieces of
  `max_chars` (`remote.plan_pieces`). The cuts are made on the text with its JSON escapes turned into characters, at
  a line break, else at a space, else where the size ends, and each piece reads 200 characters (a quarter of
  `max_chars` at most) past its core on each side. A span belongs to the piece whose core holds its start (the rule
  of the mcpgate gateway), so a name on a cut is found once and whole; spans widen to whole words on the whole text,
  and the findings of the rules go out as filler in each piece they reach. Up to `parallel` pieces of one text are in
  flight at once (1 by default, at most `remote.PARALLEL_MAX`, 3): they start in order, and when one ends the next
  one starts, until the deadline. The spans are kept in the order of the pieces, whatever order they end in, so a
  name on a cut is decided as with one piece after the other; a piece that ends before the pieces in front of it
  waits for them. After a failed piece (or `rate_limited`, or the deadline) no further piece starts. The secret of a
  container (`secret=`) is proven once per text, before the first piece. `pieces=False` keeps the old rule: a text
  longer than `max_chars` is not sent (`too_long`). The plugin sends 3 pieces at once to a service on this computer,
  and to a gateway as many as its `ner_parallel` says (1 to 3; 1 without it).
- **Each piece waits at most `timeout`; the deadline ends the whole text.** Each request waits at most `timeout`
  from its start (the first one from the start of `ask`, the proof of the secret included), so a one-piece text
  waits as before 0.9.29 and a service that hangs holds a short text no longer. A `deadline` that the caller gives
  can only shorten this: it is the one end of all pieces and retries of the text. Without a deadline the whole text
  gets `timeout`, as before. With pieces at once (`parallel` above 1 and more than one piece), each request waits
  to the deadline of the text instead: the pieces queue in the service behind each other and behind other sessions,
  and a later one would pass its own `timeout` long before the deadline. A long text whose pieces went at once
  gives no sample of the rate (`remote_layer.note_rate`): its time is not the sum of its pieces. A 504 of the service (the gateway's own deadline) is the reason `timeout`.
- **The time left.** Each request carries `X-Request-Timeout-Ms`: the whole milliseconds until its own end, less 20 ms
  for the way of the answer (50 ms for a service that is not on this computer; never more than a quarter of the time),
  read after the connection stands. A service that knows the header can drop a text whose caller will be gone; another
  one ignores it. When less than 1 ms would be told, the text does not go out. A 503 with the `error` `deadline` (the
  text cannot finish in that time) is the reason `timeout`, without a retry; `RemoteStatus.late` holds the characters
  of the refused text. Where a timeout is a sample of the service's rate (a tool result in one piece, the wait scaled
  by its length), such a refusal counts with the whole wait, not with the few milliseconds it took, and not at all
  when the line cache answered a part of the text.
- **Retry-After once per piece.** A 429 or 503 that names `busy` (or a 503 without an `error`, an older gateway's
  busy slot) and a time to come back (the header `Retry-After`
  in seconds, or the body field `retry_after`) is sent again once, when the wait and the expected time of the piece
  still fit the deadline. The expected time is the measured time of the piece before it in the same text, and for the
  first piece 60 ms per 1,000 characters times 1.5. After `rate_limited` no further piece of the text is sent. A 503
  with another `error` (`temporarily_unavailable`, `ner_unavailable`; not `deadline`, see above) is an outage: the
  reason `unavailable`, and no retry.
- **The checked share.** `RemoteStatus.checked_to` is the offset in the text (escapes included) where the first
  unchecked character stands, `total` its length; both are 0 in a status made without them. The state is `partial`
  when `0 < checked_to < total`: the spans of the checked pieces are kept, `reason` says why the rest was not
  checked, and the text from `checked_to` on got the rules alone. A span of a checked piece can end after
  `checked_to`; none starts there. With pieces at once, `checked_to` is the end of the pieces checked without a gap:
  a later piece that ended before an earlier one failed or timed out does not move it, and its spans are dropped.
- **`kind`.** `ask(text, occupied, deadline, kind="prompt")` or `kind="result"` sends the field `kind` at the top of
  an `hf` request, for a service that orders its work by it; without it the request is as before. The plugin sends
  `prompt` for a prompt and `result` for a tool result, only to a gateway source and to the container it started. A deadline that passes while the rules scan raises `ScanIncomplete`, as in
  `findings()` (since 0.9.4), and the service is not asked.
- **No network unless asked.** The URL must be a loopback address (127.0.0.0/8, `::1`, `localhost`) or a Unix socket
  (`unix:/path`), else `RemoteDetector` raises `ValueError`; `allow_network=True` allows any `http` or `https` host.
  A host name is looked up at each request: without `allow_network` every address must be loopback, and the
  connected peer is checked again before a byte is sent, so a `localhost` that a hosts file sends elsewhere is
  refused.
- **TLS trust.** An `https` service is checked against the system roots; `cafile=` adds a CA file besides them
  (before 0.9.56 it replaced them). A Python that trusts no CA at all (python.org's macOS build before "Install
  Certificates"), with neither `SSL_CERT_FILE` nor `SSL_CERT_DIR` set, takes the CA bundle of the operating system
  (`remote.tls_context()`).
- **The deadline holds for the whole request.** Name lookup, connect, send and the answer run in a thread that the
  caller leaves at the deadline, so a service that sends its answer a byte at a time cannot hold the caller. A wrong
  setting (`classes`, `min_score`, `timeout`, `max_chars`) raises `ValueError` when the detector is made.
- **The model version is the operator's word.** Neither format names its model in the answer, so `model` is what the
  operator states, and `engine.remote.model` of a response is only as true as that setting. The reference service
  (`examples/ner_service.py`) reports its own at `GET /info`, so an operator can compare.
  Its model (D3) is AFL-3.0 and its base model Apache-2.0: an image that contains them keeps their notices
  (`docs/NER-EXPERIMENT.md`, "Licence of D3").
- **More classes than names.** `{"inputs": text}` asks the reference service for persons only. With
  `"parameters": {"labels": [...]}` it answers the spans of those classes, each with its class in `entity_group`; a
  class that `GET /info` does not list in `labels` is a 400. `RemoteDetector` sends the labels only with
  `ask_labels=True` (the Hugging Face API has no such parameter) and when `classes` maps a class beyond
  `PER`/`PERSON`, so any other service gets the request it always got. `GET /health` answers `{"status": "ok"}`. The image `mcpgate/ner` runs this service, and in the plugin `/maisecrets:ner` sets it
  up ([ADMIN.md, "Names from a service"](ADMIN.md#names-from-a-service-optional)).
- **In a response** (`contract.result_response`), a finding of the service has `score` and `provenance.origin` and
  `layer` `model`; `engine.remote` holds `format`, `model`, `state` and, when unavailable or partial, `reason`, and
  for `partial` also `checked_to` and `total`. Without a
  remote detector the response is the one of the entry point. The schema has both fields as optional.

These names are **new and provisional**: `RemoteDetector`, `RemoteStatus`, `Result`, `Detector.findings_with`,
`contract.result_response`, `Match.score` (`None` for a finding of the rules) and `Match.label`.
`Match.label` says what the label of a value of 1 to 19 ASCII digits names, when a keyword rule found it: `credential`
(`password:`, `access_tokens:`, `access.tokens:`), `unknown` (`estimated_tokens:`: a `tokens` label whose words name
neither a count nor a credential) or `count`; it is `None` for every other finding. A host that copies a finding into
other texts can copy only a `credential` one (#169). A response carries it as `provenance.label`. They are not in `__all__`; a
change to them goes into the changelog under "API" without a deprecation until a minor release makes them stable.
`tests/test_remote_detector.py` holds the points above against a fake service of each format.

## A token inside a longer credential (since the next release, #262)

A token rule runs before the password and URL rules and takes its span first. In `password=abc.<token>.xyz` or
`https://user:<token>!xyz@host` the wider password hit then overlapped it and was dropped, so `abc.` and `.xyz` stayed
in the clear. Each entry point (`scan`, `findings`, with or without `fields=`, `findings_with`, `findings_by_leaf` in
both layouts) now adds, as its last step, the parts of the wider value that no finding covers
(`maisecrets/detection/enclosing.py`):

- **When:** a SECRET hit of a shape rule that is not alone on its line, in a window that holds a word of a password,
  key, token or Authorization label in any label language (the prefilter literals of `rules/labels/` and the password
  words of the keyword rules), a curl user option or a URL user part (`enclosing._hint()`; for fields= also the field
  name). A URL path or the end of a sentence costs no second scan. In a quoted value a comma, an `@`, an `&`, a
  colon or a blank does not end the value: the scan below decides where it ends.
- **How:** the text around it is scanned once more, late rules included, with the token replaced by a neutral value
  of its length. The window is up to 200 characters on each side; a line start or end up to 200 characters further is
  taken in. Joined windows stop at 1,600 characters; the next one reads back over the last. Where the windows cover
  more than a third of the text, one copy of the whole text is scanned instead, with each token neutral, and a wider
  hit is clipped to the window of its token. Measured cost on 2,000 repeats of a shape, against the release before: 1.3 to 2.2 times base on long lines with
  tokens and label words; about 4 times where every 40 characters hold a token in a password, because each such
  password is a hit that the allow list checks; linear in the length of the text. For findings_by_leaf the string is read after its key. A SECRET hit there that holds the token and more
  is the wider hit, if a credential rule made it: a label or keyword rule, or a rule that reads a value from the
  structure of a credential (`enclosing.CREDENTIAL_SHAPES`: URL user parts, connection strings, curl options). Each
  of its parts that no finding covers and that holds a letter or digit becomes a finding of its rule. After `bearer`
  in another case a DER key body and its rest stay the late auth rule's own case (a rest of 16 characters and more).
- **findings_with:** the parts are found before the name service is asked. They go out as `hide`, as the key parts,
  where the service's ask() names it, so a name beside a part keeps its span; any other service gets them as
  occupied spans, and drops a name that touches one (docs/KNOWN-GAPS.md). They come back whole: the 16 characters that a rest of auth-scheme-any-case needs after the
  name service do not apply to them, so findings_with masks what findings masks.
- **findings_by_leaf:** the wider value spreads to the other strings that hold it as a whole word, as the values of
  the other findings spread. The caller's label is asked once for each path.
- **What it never does:** change the span, rule or type of a finding, or add a part of a value that the allow list
  names, an address around a token, or a hit of another shape rule that the neutral value makes. Past the deadline it
  raises `ScanIncomplete` with the findings of before.

`tests/test_token_inside_a_password.py` checks every prefix family of `rules/prefixes.txt` in composite passwords, URL
credentials and quoted values: the masked characters are a superset of those of the same text with a neutral value.

## The old names

`maisecrets.detect` and `maisecrets.checksums`, `lazy_regex`, `normalise`, `regions`, `registry`, `rulespec`,
`rule_filter` and `personal` stay. Each is the same module object as its module in `maisecrets/detection/`, so an
import or a patch through an old name reaches the core itself. The plugin and its tests use them.
`detect.scan()`, `detect.findings()` and the other functions use the default detector, which `use_regions`,
`use_sources` and `use_references` configure.

## The boundary tests

| Test | It holds |
|---|---|
| `tests/test_detection_boundary.py` | No module outside the core uses a private name of the core, by any of its names. A plain scan imports only the plugin modules on a list that may only get shorter. |
| `tests/test_scan_context.py` | A scan writes no new module state; the state left is the per-thread text index and caches that depend on no configuration. |
| `tests/test_detector.py` | Two detectors, their caches, their threads and the snapshot of a rule load. |
| `tests/test_detector_host.py` | An explicit host reads neither the user name nor the clock; an explicit detector gives one result on two hosts. |
| `tests/test_detection_package.py` | The API, the old names, the rule data, and a library caller that imports nothing of the plugin. |
| `tests/test_code_point_offsets.py` | The offsets count code points: emoji and combining characters before, around and inside a value, in a JSON line and in the cleaned copy of a tool result. |
| `tests/test_detection_entry_point.py` | The JSON entry point: the conformance cases through it, the schema, the errors, the bytes of two runs, no value in any output. |
| `tests/test_detection_fields.py` | The `fields` argument: evidence as a label in text, nothing for a weak name, no hit taken away, the same hits on a JSON text the core parses itself, the `TypeError` and `ValueError` of a wrong shape. |
| `tests/test_library_consumer.py` | A server-like caller of the public names only (`examples/library_consumer.py`): its own sources and rules, `reset()`, two detectors in eight threads, a large input, many requests, no file under HOME. |

`scripts/detection_fingerprint.py` records the hits of 27,337 inputs. A change that moves the code and not the rules
leaves the fingerprint byte-identical.

## A language-neutral spec

`docs/DETECTION-SPEC-DRAFT.md` measures how far the core is from a spec that a second implementation could follow:
what is data today, what is Python, about 31 semantic primitives, and a case format that tells normative cases from
snapshot records. It is an analysis; nothing in the runtime depends on it.
