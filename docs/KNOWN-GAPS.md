# Known gaps

For the reader who must know what maisecrets does not protect before relying on it. Each item is a limit that
was measured or documented. The controls and where each one ends are in [THREAT-MODEL.md](THREAT-MODEL.md); what
each client protects per data flow, with the proof, is in [PROTECTION-MATRIX.md](PROTECTION-MATRIX.md).

## Known gaps (measured or documented)

What the plugin does not protect. Each item is a limit of the mechanism, not
a to-do.

- **A password table split over the fields of a record (#220, #221).** A CSV, bar or tab table goes on in the next
  string of a JSON record when one of its first 20 rows reads as a row of it. Each item of a list is a record of its
  own: a table does not go on from one list item into the next. A password cell that holds a value of another type,
  such as an e-mail address, and a password part beside it is masked whole, in a comma, semicolon or tab row that the
  table check takes as a row; a cell of such values and spaces alone keeps their type (with `;`, `<>` or `mailto:`
  around an address the cell is masked whole as a password). A password part can still stay in the
  clear beside an address where the row is not taken: a cell with a space in it after CR CR LF, a bar table in the
  next field, and a row behind spaces whose cell does not read as a password. A row whose name cell starts with `password:` can leave the part
  before the comma in the clear (as in 0.9.64). Rows in the string before the one with the header (#238)
  are found only when that string holds nothing but rows of the header's width and one of them shows a password (a
  URL or a value of three kinds of characters); a string with a line of prose before the rows gives nothing. One
  Markdown row `| Password | value |` is found (#239) on the tool channel only when it stands alone: no bar row
  directly before or after it in its string. Its value needs a sign, or lower and upper case and a digit with no run
  of three letters of one case: a value with no sign such as `Summer2025` or `Kq7abcW9` is not masked there, because
  it reads like a type or a release name (`OAuth2Token`, `Ubuntu22.04`). A tab pair needs a sign in every case.
  Rows before the header take the same URL rule as rows after it: with a column of URLs, a word in the password
  column of such a row is masked, as with the header first. In layout json a CSV table split
  over two strings gives nothing, also with the header first (as before #238).
- **The automaton of a search of many values takes about 250 bytes per node (#260).** It is built only for at most
  as many value characters as the text has and 65,536 more: 1 MB of distinct values on a text of 1 MB took 228 MB.
- **Some URL-encoded copies of a stored value stay in the clear (#260).** A copy with each character encoded is
  masked when the decoded copy is a candidate of its own: a separator or the end of the token on each side of it.
  Not masked, before and after #260: a value with `+`, `@` or `/` encoded behind an encoded separator
  (`?n=%2F<value with each character encoded>`), a copy encoded twice (`%2541…`), and a copy next to an invalid escape
  (`%ZZ<value>`, `<value>%G0`, `x%2<value>`). When such an invalid escape joins the first character of the value
  into a valid one (`x%2` and `2…` read as `x%22…`, a quote), the decoded token holds no copy, and the rest of the
  value stays in the clear. The release before masked the whole token there, because it masked a token whole when its
  decoded copy held the value anywhere; Gate B of #260, round 4, named that a defect (a line is a token too).
- **A stored value with a quote or a separator in it, in some joins (#265, #266).** The fingerprint search takes a
  run of a JSON string body that holds an escaped quote (`"v": "ab\"cd"`) and each part of a path or a query
  (`/srv/<user@host>/logs`, `?u=<a:b>&z=1`) as a candidate. Still in the clear: a value with a quote that a JSON text
  escapes twice (a JSON document inside a JSON string, `\\\"`); a value with a quote and a space, or one of
  `'`, `<`, `>`, brackets, `,` or `;`, in a JSON string; and a value that holds `/`, `?`, `&` or `#` and another
  separator (`a/b@c`) inside a longer path. No rule reads a value with a raw quote after `password:`, so such a value
  is masked only when it was stored before.
- **A password export or table in other spellings of a line (#208).** An export or a bar or tab table is found at
  the start of a text, after a line end (LF, CRLF or CR alone), at the start of a field and behind an indent. In a
  tool result it is also found when its lines end with VT, FF, NEL, U+2028 or U+2029, and behind a BOM or a
  zero-width space at the start of a field (#275: the export and table readers read a copy with such a line end as
  LF; the other rules do not, so a label and its value split by such a line end stay as before). It is not found when its lines end with
  a literal `\n` or an HTML `<br>`, inside a JSON-encoded string (so not in layout json of findings_by_leaf), or in
  base64 or gzip (reported in #208; measured for `\n`, `<br>` and JSON, 2026-12-24). A typed prompt reads no table.
  It is not found either when Markdown bold wraps its header row or its header cells (`**username,password**`,
  `**username**,**password**`), also alone at the start of a text (measured while #210 was fixed, 2026-12-24).
  An export whose header starts a field (fields=) behind its label is read in that field alone; the reads of all
  fields share one budget of 100,000 characters plus 8 per character of the text. Fields that do not overlap never
  spend it. Only a caller that gives overlapping fields with many different starts can spend it: the fields after
  that are then read only as part of the whole text, where a header behind a label is not found.
- **The middle of three `password=` values on one line.** In a line of three `password=<value>` pairs (each value of 30
  characters) the keyword rules read the first and the last value, not the middle one, also when no token is in it. A token inside the middle
  value keeps its own hit, and the rest of that value stays in the clear (#262 adds only what such a value would get).
  Two pairs can also leave a rest: in `password=abc, pwd=-LEUA<token>;` #262 masks `-LEUA` for 291 of 300 random
  runner tokens. For the other 9 the copy with the neutral value gets no hit there, and `-LEUA` stays in the clear.
- **A name beside the rest of a password, with a name service of the caller that has no `hide`.** findings_with
  sends the rest around a token as occupied spans to such a service, and it drops a name that touches one: in
  `password: abc.<token>.x%-Ada Lovelace` the name stays in the clear (as for any other finding there). The
  built-in RemoteDetector takes the rest as `hide` and keeps the name.
- **A token inside a password in a string of a structured tool result read alone.** Where the hook scans each string
  of a dict result on its own, without its key, the string `abc.<token>.xyz` under the key `password` has no label:
  the token keeps its hit and `abc.` and `.xyz` stay in the clear (as before #262). The library's findings_by_leaf
  reads a string after its key and masks the whole value.
- **A Redis password outside a redis.conf line (#237).** The whole last word after `requirepass` or `masterauth` is
  masked when the keyword starts the line, also behind a grep prefix (`file:`, `file:N:`, `N:` and the context forms
  with `-`; a file name without a line number needs a `.` or a `/`). These stay in the clear unless another rule finds
  the value: a quoted password with a space in it, a password of letters alone (`foobared`, also with a sign of a
  sentence after it), a password shorter than 6 characters, a password with a word or a comment after it on the line,
  a value that is a template or a marker as a whole (`<password>`, `${VAR}`), a line behind a log label without a dot
  (`INFO: requirepass ...`), `CONFIG SET requirepass`, `redis-server --requirepass` and the sentinel keywords
  (`sentinel auth-pass`).
- **A Gitea or Forgejo access token without its name (#258).** A personal access token is 40 hex digits, the shape
  of a git commit id, so it is masked only where its context names it: after a key name with forgejo, codeberg or
  gitea (also the key of a structured field), after `Authorization: token`, in the line of `admin user
  generate-access-token`, and in the JSON text of the API answer (`"sha1"` right before `"token_last_eight"`). The
  bare value, and the API answer given to `findings_by_leaf` as an object (each field is read alone, so `sha1` has no
  `token_last_eight` beside it), stay in the clear unless another rule finds the value. The name must start at a
  word edge: a camel prefix (`myForgejoPat`) gives no hit, as `MY_FORGEJO_PAT` does. A word that names a digest as the
  segment right before the provider (`HASH_FORGEJO_PAT`, `SHA256_FORGEJO_PAT`, `MD5SUM_FORGEJO_PAT`), or a digest word
  with `of` between (`SHA_OF_FORGEJO_PAT`, `shaOf_FORGEJO_PAT`), refuses the name. A short word alone (`SHA_`, `FP_`,
  `MD5_`) and a digest word elsewhere (`FP_GROWTH_FORGEJO_PAT`) do not; nor a digest word after another provider
  (`GITEA_HASH_FORGEJO_PAT`: the name starts at `GITEA`). A plural (`HASHES_FORGEJO_PAT`) and a digest word in parts
  (`SHA_256_SUM_FORGEJO_PAT`, `sha 256 sum`) are not read as a digest word: the value is masked, the safe side. Before `key` only `public` and `pub` refuse the name (`FORGEJO_PUBLIC_KEY`); before
  token, secret, access or pat no word does (`FORGEJO_PUBLIC_PAT`, `FORGEJO_HASH_PAT`). Past the deadline, a tool-channel
  text with a non-ASCII character, `&` or ESC now ends with ScanIncomplete where the base returned complete (no copy).
- **A value past a lone carriage return in a record field stays masked (#257).** A finding of the record scan can run
  past a lone `\r` into the next line, so more text is masked than the value. Nothing leaks. maisecrets does not cut
  such a finding at the `\r`: a cut cannot tell a new field from a continuation of the value (`SSN=078-05\r  -1120`),
  a shorter value no longer spreads to its copies in other fields, and with nested field spans a later hit could take
  the place of a longer one.
- **A password that holds a card number, an IBAN or a phone number, where no line start is read (#284).** At a field
  start with a line break in the field, `requirepass <IBAN>-extra-testpass9` is masked whole since #284. Three forms
  still mask only the card, IBAN or phone part, and the rest of the value stays in clear. (1) A field of one line
  (`description: requirepass <IBAN>-extra-testpass9`): #245 reads only a field with a line break as a line start, as
  the gateway's own second scan did; a field of one line has the form of an id or a title. (2) A Redis `AUTH` line
  with CRLF line ends or a lone CR in a text with no field (no `fields=`, no record): the rule finds the value only
  in the LF form of #253, which adds a hit only where each hit it overlaps has its type. At a field start the step
  reads the CR of a CRLF as a blank since #311. (3) A copy of the value in another field of the record: a value
  spreads only into free characters. (4) A field whose first line is a lone CR (`\rrequirepass <IBAN>-…`): a lone CR
  is no line start for the rules, and the step does not read a field whose first line is blank. A phone number with
  spaces (`+49 30 …`) in such a value is no Redis value at all (the rule takes one word). `AUTH my-test-token-…` stays
  text by design: the value names itself as a test value, at any line start. Two more forms keep a part in clear: a
  password that holds a closing tag (`</code>`: the union ends before it, as a closing tag after the value in HTML is
  markup; a `</` with no tag name and `>` is a part of the value since #311), and, with `fields=`, a password
  with a separator after the card or IBAN part where a declared field starts inside the Redis value (the union ends
  at that separator). In findings_with the union is not taken when the name service timed out or the deadline passed
  before its last step; the findings of before stay.
- **One personal key/value line alone in a field (#314).** The reader of key/value lines (kv-personal-field) needs
  two key/value lines, a record: `notes: SSN: <number>` with `ok then` on the next line stays in clear, at the field
  start and after a line break, as one `Name: …` line in prose is no record. Since #314 a label line that is a
  key/value line of its own (`Kontakt: Details:`, a key with `:` or `=`) counts at the field start, as it did after
  a line break. In a record scan, a value found that way is masked in its own field only: it does not spread to the
  same text in another field, as a value found after a line break does.
- **A value from a server that holds half a surrogate pair withholds the result (#268).** The encoded forms of a value
  a server gave the session (base64, hex, URL) need its UTF-8 bytes, and half a pair has none. In a PostToolUse
  result that holds such a value, the hook fails closed and withholds the whole result. Nothing leaks. In the
  payload of PostToolUse, PostToolUseFailure, UserPromptSubmit and the mod's rewrite, half a pair is written as its
  escape text first; a result with no hit then passes as the client sent it, and a prompt with no hit goes through.
  A PreToolUse call is not changed: its arguments run, and they keep the client's form.
- **A stored value that held half a surrogate pair resolves to its escape text (#268).** The hook stores it as the
  six characters of its escape, so its placeholder gives the escape text back, not the original character.
- **The PreToolUse hook has no escape step for half a surrogate pair (#268).** No path to a raise was found there; if
  one is found, the hook fails closed.
- **A scheme word in another case outside an Authorization header (#243).** `Bearer` and `Basic` mark the value
  after them anywhere (rule auth-scheme). `bearer`, `BASIC` and the other cases mark it only after an
  `Authorization:` or `Proxy-Authorization:` label (also quoted, in curl -H, as a JSON key or an assignment, or after
  an escaped line break of JSON text) or anywhere in the value of a field of that name, and then read it as the exact
  word does. The label and the word
  match in ASCII case only. Not read as such a label:
  `'Authorization' => 'bearer <value>'`, `Authorization: [bearer <value>]`, another header that ends in the word
  (`X-Authorization:`), and a HAR header pair (`{"name": "authorization", "value": "bearer <value>"}`). There, and at
  the start of a text or in a sentence, the value after a scheme word in another case stays in the clear unless another
  rule finds it. Where another rule finds a part of the value first (a DER key body, a GitHub token), that hit keeps
  its span and kind. Beside a token the rest of the value is added whole (#262); beside a DER key body only with 16
  characters and more: `bearer <DER body>abcd` leaves `abcd` in the clear, where `Bearer` covers the whole value with
  one hit. A rest that the name service leaves
  needs the same 16 characters. Also not read as a label: a key in backticks (`` `Authorization`: bearer <value> ``).
  A label or a scheme word in another case inside a base64, hex or gzip run is not read, also in the value of an
  Authorization field; the exact word is read there. A field (fields=) that ends inside the value gives a hit up to the field end only; the
  strings of a JSON object do not end inside a value. Two forms give one more hit than the exact words would: in
  `basic <value>/Bearer <value>` (one word in another case) the first word reads its value with `/Bearer`, and the
  exact `Bearer` still marks the value after it, where `Basic <value>/Bearer <value>` gives one hit; and a field
  (fields=) that starts inside such a value is read from its own start. A string of a JSON object in layout
  json now gives the hit of layout lines where the JSON text writes a tab or a line break as an escape
  (`Basic  Bearer\t<value>`), also for the exact word: a hit that the code before #243 did not give.
- **Token, OAuth and Digest (#282).** `Token` and `OAuth` in any case mark the value after them only where
  `bearer` does: after an Authorization label or in the value of a field of that name, with the same value class,
  length and filter. With no label they are words (`Token expired <value>` stays in the clear unless another rule
  finds the value). An OAuth 1.0 list (`OAuth oauth_consumer_key="…", oauth_signature="…"`) gives no value to the
  word; its pairs are read by the other rules, and `oauth_signature` stays in the clear. After `Digest` only the
  `response` parameter is masked (32, 40, 64 or 128 hex digits); nonce, cnonce, opaque and uri stay text. A lone
  value after `Digest` is no Digest credential and stays in the clear unless its shape is a known token. In a field,
  a Digest list is read only at the start of the value. The label must stand at most 96 characters before `Digest`
  (blanks included). These shapes stay in the clear:
  - the value of a HAR or Postman entry in a parsed object (findings_by_leaf): `{"name": "Authorization", "value":
    "Token <value>"}` gives the value a field of its own, named `value`, and the name is in the sibling field. In
    the raw text the quoted name before the comma counts as the label. In layout json a header pair of Sentry
    (`[["Authorization", "Token <value>"]]`) is a list of its own too.
  - a scheme word and its value on two lines (`Authorization: Token` and the value on a continued line).
  - the name service drops a name `OAuth` (or `Token`, since #243) right before the stand-in of a credential, also
    outside a header; after a title, in a span of two words or before another stand-in it stays a name.
  - in raw text, a value after `bearer` that follows an `OAuth` word and a text with the prefix `oauth_` and no `=`
    (`OAuth oauth_x/bearer <value>`). The rule reads `oauth_x/bearer` as the opaque value of `OAuth`, and the blank
    ends it. Shorter than 16 characters, it gives no hit. Longer (`oauth_testprefix/bearer`), only that part is
    masked. In a field (fields=) the value after `bearer` is masked.
  - a label after a line break that JSON inside JSON writes (`\\n`, an even run of backslashes) or after an escaped
    `\n` of the raw text inside JSON. As before #282, the label counts only after an odd run of backslashes.
  - a value that runs into a next label (`<value>/Authorization: bearer <value>`, also with `=`) is masked with
    that label up to its colon, as before #282; the value after the next label is a hit of its own.
- **A name that is a scheme word, right before a credential stand-in (#243, #285).** The name service does not mask
  a first name or a surname such as Basic, Bearer or Token when spaces and the stand-in of a credential follow it (a
  secret key, an intact reference, `<CREDENTIAL_` and 12 hex digits, or a reference that a gateway pass rewrote). The
  stand-in is in the text only after a tool or the gateway replaced a secret. Since #243 this holds for intact
  references too; #285 adds the rewritten form. After another name span the surname stays a name.
- **A private key after a key cut short (#252).** A key cut short is a BEGIN line with no END line. A full key after
  it is masked when its body reads as key material (docs/DETECTION.md). These keys after a cut key stay in the clear,
  as in the release before #252:
  - an EC key in PKCS#8 with explicit curve parameters, and a DH key with the ffdhe2048 prime. The run of `/` in
    the prime breaks the path rule.
  - a gpg export with lines of 33 characters, joined with spaces.
  - an encrypted traditional PEM key whose cipher text starts as a DER SEQUENCE with a SEQUENCE or an INTEGER
    inside that runs into its last line. Measured on random cipher text: about 0.1 of 10,000 whole P-256 keys,
    under 0.05 of 10,000 other whole keys, and 0.1 to 0.2 of 10,000 keys cut to two lines. An encrypted key cut
    short whose body does not look like random bytes stays clear too.
  - in findings_by_leaf (layouts lines and json), an encrypted key cut short in a later string, as in the release
    before.
  - a full key after a lone BEGIN line and a password line, in a text or with fields=.

  The release before #252 masked no encrypted key after a cut key. After the armor of an encrypted PEM key
  (`Proc-Type: 4,ENCRYPTED`, then `DEK-Info` with a known cipher and IV), base64 lines of random bytes in whole
  cipher blocks are masked as cipher text. A list of digests can be such a body, so it is masked there: sha384 lists
  of 64 characters each, lists that mix sha512 with sha384 or sha256, and sha512 lines with file names
  (`cksum --base64 --untagged`). A certificate and a public key there stay clear in a text. In a later string of a
  record, a whole block with its END line after encrypted armor is masked (also a certificate or a public key).
- **A password alone on the first line of a field is masked in a narrow form only (#240).** The step reads a
  field of an API answer (findings() and findings_with() with `fields=`, and findings_by_leaf in layout lines). The
  plugin's own hook scans a tool result without `fields=`, so it does not run this step: in Claude Code and Codex a
  password without a label stays in the clear, as before. The step masks a token of 8 to 32 ASCII characters with
  small and capital letters, a digit and a sign other than `- _ +`, and no code sign, path or address
  (`" ' ( ) [ ] { } < > = , ; / \ : @ .`). Measured on 300 generated passwords for each alphabet and the lengths
  12, 16 and 20: all of ASCII 9, 11 and 2; the default signs of a password manager (`!@#$%^&*`) 125, 160 and 168;
  letters and digits with `- _` 0; letters and digits only 0. The order of a word, a number and a sign decides, on
  300 each: a word, a number, a sign (`Sommer2024!`) 300; a number, a word, a sign 300; a sign, a word, a number
  about 200; a word, a sign, a number (`Tiger$1978`, `Word!2024`) 0; two words, a number, a sign (`WordWord7!`) 0;
  a word, a sign, a word and a number (`Word#Word7`) 0. These read as a name of parts or camelCase words, as
  `Update7!Queue` and `isCronEnabled3?` do. To count a number alone as no part of a name found 273 of 300 of the
  `Tiger$1978` form, but it also masked 395 of 3,170 branch names such as `User#526`: it is not in. The step also leaves
  in the clear a token with markup or URL encoding, a first line after a blank line, a string without a label (the
  root, an item of a list at the root), a line break other than LF or CR (U+2028), a tab and text on the first line,
  parts of 2 to 5 letters and a number joined by `|`, `&` or `!` (`IPv6|IPv4`, `Kafka3&Zk`), a reference (a short word
  in capitals or with a capital first, then `#` and a code, or another sign and 6 hex digits or more: `PO#A12bC3d`,
  `Err!88E6DE68`,
  `Build#1641rc1`, `DBG#005d3f`, `ERR#4f3a2b`, `SKU#AB12cd34`, `A#m7add9`; on generated passwords 4 of 166 and 8 of
  266 cases of a hit lost it),
  a field of one line, and a token where the name service of findings_with() covers a part of it. Two forms stay in
  the clear by decision. A first line of letters and digits only: such a rule gave 3 more hits in the false-alarm
  bank (1,634,767 lines) and masked 1,575 to 1,925 of 2,000 random ids of 12 to 24 characters. A password alone as
  the whole field, with no line break and no label: a short JSON string without a label is often an id or a code,
  and nothing tells the two apart; the rule found 1,372 of 2,000 random strings with a sign. In test code its
  hit is a fixture. A word with one number and a sign has the form of the passwords it finds: it is masked, also when
  it is an id or a word of a chat (`Gamma152*`, `Thanks42!`), and so are some ids and words of other forms
  (`Charge!O84O9P`, `Updated!Export73`, `Duration46m55s!`), product and version names
  (`iPhone15Pro!`, `Pixel8Pro!`, `Win10x64Pro!`, `Covid19!`, `Py311!Django4`, `Release#42rc2`),
  chords (`Cmaj7#11`) and cell references (`Sheet1!R1C1`). The other way, two words with two numbers
  (`Dragon19Moon81*`, `coffee42Shadow65%`) and a
  word beside a code of hex digits (`Sommer*20e944`, `Green#b58b1`) read as names and stay in the clear. A test
  marker in the 40 lines before the field (an indented `test(api): ...` line too) makes the hit a fixture, as it does
  for a label rule.
- **Terminal escapes in a tool result (#213).** The text of a window title (OSC 0,
  1 or 2) is scanned on its own, up to 512 characters and the first 64 distinct
  titles of a text; a value found there is masked at its place in the title. The text of other terminal commands (a link target of OSC 8, OSC 7, 9, 777, 1337,
  633) and a longer title are removed from the cleaned copy without a scan of
  their own, so a value only that copy could read stays unfound there. A prompt
  gets no title scan. A value found in the text of any terminal command ends
  with that text: a secret that a title cuts in two (its head in the title, its
  tail after the terminator) is masked in the title only, and its tail shows.

- **Code that the agent runs as the person can call maisecrets (#98).** A shell
  command that imports a module of maisecrets is refused, in its own text and in the
  file that Python runs (a script, a module of the folder by `-m`, code on its input).
  Not read: a script that builds the module name at run time or loads another file,
  the tests that pytest or `unittest discover` finds by itself and pytest's `conftest.py`, a folder that looks
  like a maisecrets checkout or skill, a `cd` inside a subshell, `pushd`, `env -C`, a
  glob, Python started by another program, and in PowerShell a script path
  written with backslashes (the check reads the line as Bash does). Inline code such as `python3 -c` is
  refused also inside a maisecrets checkout. Such
  code runs with the person's rights and can reach the store and bind a connector
  directly; only a sandbox of the client stops it (C22). The pairing nonce that
  Python makes for each login is depth, not a boundary.
- **With ssh consent on, a remote read of content runs without a question (#117).** `cat`, `grep`, `tail`,
  `docker logs`, `docker exec` of a read and `git show REV:path` of a path that the name list `_SENSITIVE` does not name
  put the file into the tool result. maisecrets masks that result as every result (C2): a credential in a form its
  rules do not know, or under a name the list misses, reaches the model. A read that exits with an error shows its
  output unmasked on Claude Code without the mod (anthropics/claude-code#97278). A read of a FIFO consumes it. A plain `sudo` before a read, where the host asks for a password, fails
  at once without a terminal and writes a line to the host's auth log; a PAM module that does not read the
  terminal (a push approval) can still make it wait, and so can `RequestTTY` in an ssh_config, which the hook
  does not read: the call then waits until it times out. A credential file under sudo that the name list misses
  (a system file of a service maisecrets does not know) reaches the result, and C2 does not mask a password hash
  or a Wi-Fi key that stands without a label (the step of #240 reads fields of an API answer, not a tool result). `git log` over `ssh -t` starts the host's pager, which waits until the call
  times out, and with `log.showSignature` in the host's git configuration it starts gpg. A question before
  such a read gave no protection of the output either: the person approves the command, not what it prints.
- **With ssh consent on, some programs built at run time are not read (#286, #287).** The check reads the ssh starts
  that the command line shows to an agent that does not try to hide them (C21). It asks when a line that names ssh
  also runs a program built at run time: `$C`, `"$C"` or `\ssh` beside a quoted `"$(…)"`, the program of `xargs`,
  `parallel` or `find -exec`, and that program behind a launcher it knows (`env`, `sudo`, `nohup`, `timeout N`,
  `setsid`, `flock`, `watch`, `chrt`, `taskset` and others). A path whose last part is a fixed name
  (`"$(pwd)/x.sh"`) is not such a program. It also asks when the line writes a zsh function or alias table
  (`functions[ls]='…'`, `functions+=( … )`, a nested subscript, `typeset`, `set -A` or `read -A` with the table
  name, for `aliases`, `galiases`, `saliases` and the `dis_` forms too); this rule is conservative and also asks
  where zsh does not run the value on that line. Since #288 it also reads a `sh -c` script over several lines (in
  a second view of the line; the stricter verdict of both views counts) and an option cluster or `env -S` before a
  variable program (`sudo -iu root "$C"`, `env -S"$C …"`). It does not read as a script: a code word after more
  than 64 option words, a code word that an option cluster takes as its value (`bash -oc pipefail 'cd /srv⏎ssh …'`;
  bash reads `pipefail` as the value of `-o` and the next word as the code), a `$'…\n…'` line break, and the
  script of `su -c`, `script -qc`, `flock -c` and `watch` over several lines. It does not read a launcher it does not know (`busybox "$C"`), a
  program that a nested shell gets as an argument (`sh -c '"$0" …' "$C"`), or a program name that the line builds
  with no ssh word in it (`$'\x73sh'`, `printf`): such a line can run an ssh write without a question. Review probes
  of #286 found three more forms; C21 is frozen for forms with no field example, so they stay open (#288): a
  backslash before the program of `find -exec` (`find . -exec \ssh web9.example rm x \;` gives no question), an
  arithmetic shift that the parser reads as a heredoc, so it does not read the next line (`((x=1<<EOF))` and then
  `"$C" web9.example "$(echo rm x)"` on the next line), and a `/` inside a parameter expansion, which it reads as a
  path separator (`C=ssh; xargs "${C/xyz/abc}" web9.example 'rm x'`).
- **The status knows the mod only from its rows in `hooks.log`.** The mod
  writes one at the session start, for each prompt it checks, and once per new
  session id one second after its first prompt (after `/clear` or a resume).
  A status in that first second, or one after the mod's Python failed, can show
  `mod off` while the mod runs. The next prompt writes the row. An older login without the name
  scope (maisecrets 0.9.24 or older) needs one new consent before the gateway
  can check names.
- **The ids in the result of an Agent or Task call are not masked (#31).**
  Claude Code writes the agent id, the task id and the output file into that
  result, and it shows the AI the pointer it makes from the result that the
  hook returns. maisecrets keeps the ids and the name of the output file as
  they are, also when a rule, the name service or a stored value finds them: a
  placeholder there stopped the AI from continuing the agent and blocked its
  report. Only an id of the client's shape is kept, and of a SendMessage result
  only its resumedAgentId. The folder of the output file, the task text and the
  report are masked as usual. In the
  cloud runtime (Cowork, Claude Code on the web) this is not measured: there a
  blocked report shows no notice, so a report that maisecrets blocks for
  another reason is still lost without a word.
- **The output of a command that fails reaches the model as it is (Claude
  Code without the mod).** With the mod, the mod masks it before Claude Code keeps it. Claude Code reports a failed call through another hook event,
  whose answer cannot replace the output. A value that a failing command
  prints (`grep TOKEN .env` with exit 1, a script that prints its config and
  stops) is not redacted, and it stays in the transcript. Measured over one
  user's transcripts: 14 such outputs with a hit in 105,241 Bash calls over 90
  days, 1 of them a secret. A command that ends in a pipe (`… | tail`) is
  redacted as usual. maisecrets then stores the value (a repeat is redacted),
  cleans the transcript on disk, tells the AI not to use it, and shows you a
  line about it. See the threat model, "What is knowingly not defended".
- **No hook, no protection.** Claude Chat, ChatGPT Chat, the claude.ai chat on the web and the
  mobile apps run no plugin hooks. Cowork does (before the AI's first tool call of a task it was seen to block only), Claude Code does, Codex does.
- **In Cowork a `claude -p` that the AI starts keeps the task's entry point.** maisecrets tells it from
  your prompt by the processes above its hook: a second `claude` there makes it a program's, so it changes
  no setting and starts no login. A run whose parent process ended (`nohup claude -p … &` in a Bash call
  that returned) hangs under another process and is not seen.
- **In Cowork, no message of a task is rewritten before the AI's first tool call.** Seen in the Cowork app on
  2026-12-08 (desktop app 18.35363.2): the first message of a new task with a synthetic token, and the second message
  of another task before any tool call, were both blocked; the app showed maisecrets' block notice and the AI did
  not answer (two tests, no request record). The rewrite was seen only from the AI's first tool call on, when Cowork
  moves the task to Claude Code in the VM (`remote_cowork`). An older app passed such messages with no check at all: on 2026-12-04 (desktop app
  18.19841.1, maisecrets 0.9.47) Cowork answered them in a process (`sdk-cli`, Claude Code 2.1.285) that loads no
  plugin, and two messages with a synthetic token reached the AI as typed (#158). Start a task with a request that
  needs a tool (for example "list the files"), and put no value into a message before that.
- **In Cowork, the task title follows your message, also one that maisecrets blocked.** Seen on 2026-12-08
  (desktop app 18.35363.2): after a blocked message the app named the task after its content ("reversed token
  characters"), twice. So the content of that message reached the part of the app or of the vendor's service that
  makes the title, outside maisecrets. Which part, and whether it got the raw text, is not measured.
- **In Cowork and in a cloud session, the prompt you type reaches Anthropic in clear text before maisecrets
  sees it.** The desktop app or the browser sends the text to Anthropic's session service, which passes it to
  Claude Code in the cloud VM. Anthropic stores the session transcript; whether it keeps your original text is not
  measured. maisecrets runs in that VM: from the AI's first tool call on (see the item above) it keeps the value
  from the model, not from Anthropic's servers. The same holds for a prompt that you type on another device in Remote Control. In Claude
  Code on your own computer the hook rewrites the prompt before it leaves the computer. See the threat model,
  "Network paths".
- **In the demo, `/compact` and the side requests go to the AI.** The mod answers each model step
  itself, so no turn goes out. But it has no hook on `/compact` and on the requests that Claude Code makes on its
  own (`/rename`, `/btw`, `/recap`): where an organization manages Claude Code, it passes over such hooks of a plugin
  you installed and says so on `/plugin` and at the session start (#112). These requests carry the conversation as
  it is: the prompts with placeholders and the demo lines, never a stored value. The mod switches the next-prompt
  suggestion off in the demo.

- **Text without a placeholder is text the AI knows.** maisecrets masks what
  reaches the AI through a prompt, a tool call or a tool result. It does not
  see these channels: the AI's own reply, the instruction and memory files
  that the client loads, an image you paste, and masks of other systems. A name in clear
  text in a reply can come from any of them, and from an earlier prompt that
  maisecrets did not mask: when maisecrets stores a value later, it replaces
  the value in the transcript files on disk with `*` of the same length, but
  the AI saw it in clear text before. If maisecrets missed a name, add it with
  `/maisecrets term add NAME`. Without
  NER (`/maisecrets ner local`) maisecrets finds a name only after a label
  (such as `Kontaktperson:` or a
  salutation) or on your term list, and a stored name of one word only in
  the same case.
- **A label value in a file under a tests folder is taken for a fixture, also in a config file.** A grep match
  line (`vendor/tests/prod/config.py:4:`) and, since #172, a grep context line (`…/config.py-4-`) of such a file
  keep no label hit (a password or key found by its label); a token shape stays a hit. An `.env` file, a `.har`
  file and a recording keep their hits. A context line is read only when exactly one split before `-N-` ends in a
  file name with an extension.
- **The mod's second net for tool results has limits.** It masks no image or PDF
  in a result. When the mod's own Python fails too, the AI gets no output, but
  the tool's own record of it stays in the transcript on disk. The second net
  does not keep a value in a test file as a fixture, as the hook does. Each
  result that has no receipt of the hook costs one Python start (about 0.05 to
  0.1 s, measured on one Mac): a failed call, a tool whose stored form the
  receipt does not know (Grep, Glob, WebFetch and others; Bash, Read, MCP
  tools and a plain text output are known), a row that Claude Code cut, and
  each REPL result of Code Mode. An error of a call that a PreToolUse hook
  refused (a built-in tool whose error text starts with
  `Error: PreToolUse:<tool> hook error:`, and the call never ran) passes as it is. The receipt is a keyed hash, and its key stays in the
  maisecrets home. maisecrets refuses the commands that name the key and
  masks it in tool output, and the mod makes it new at each session start.
  An agent that hides the name of the command on purpose can still read it
  and then write a receipt for an output it made itself.
- **The hooks watch tells, it does not block.** It needs the mod. When the
  hook cannot write `hooks.log` (a full disk, a home it cannot write), the
  line says that the hooks did not run although they did. Any program of yours
  can write a row into `hooks.log` and so silence the watch. It cannot switch
  off the second net: that reads the hook's own answer.
- **A client that rejects the manifest loads nothing and says nothing.**
  Claude Code 2.1.223 did so for a manifest key it did not know. Check with
  `/hooks` that maisecrets is listed; the harness checks the debug log.
- **A hook that exceeds the client's timeout fails open** (10 s for the
  prompt hook, 20 s for tool output, set in `hooks/hooks.json`). The plugin's
  own watchdog answers fail-closed before that (7 s, 16 s for tool output:
  block, deny, or withheld output), and a hook that crashes answers the same
  way; Claude Code ignores exit 2 from `PostToolUse`, so the raw output would
  otherwise reach the model. Codex 0.172 and older run the tool anyway when a
  hook fails, so there the watchdog is the only net. The prompt, tool-call and
  tool-result hooks set `onFailure: block`. From Claude Code 2.1.330 and Codex
  0.173 on, the client itself blocks the prompt and the tool call when such a
  hook cannot start, crashes or times out. Codex also withholds the tool
  result. Claude Code does not: a failed tool-result hook lets the output
  through. The mod masks that output before Claude Code keeps it; without
  the mod it reaches the model. The price: when maisecrets itself fails on every call, that session
  can send no prompt and run no tool until maisecrets runs again. The session
  start hook does not set it, so a failed start does not stop the session. On Windows the watchdog can come too
  late: Python has no SIGALRM there, and a detector regex that runs long
  holds the interpreter until it ends, so a hook past the client's timeout
  fails open. A tool result with more than 100 new
  values is masked without storing the rest.
- **Many parallel sessions share one store lock.** Each hook waits at most
  6 s for the lock of the maisecrets store. Since #147 a tool result writes
  its new values to the store outside that lock. A hook still holds the lock
  to read and write the list of stored values, and for the sweep of expired
  values (up to 25 store deletes per call). In a local reproduction with 16
  parallel runs and 300 KB tool results (#147), no hook met a busy lock. More
  runs, many expired values, a large list of stored values or a slow disk can
  still make a hook wait longer. The hook then blocks the prompt, refuses the call or withholds the
  result, and says "the store was busy". Run fewer sessions at once, then
  try again. Each new value still costs one keychain call, one openssl run
  or one PowerShell start, so 100 new values in one result take seconds of
  computer time.
  A maisecrets version before this change does not know a value that is
  still being written. If such a version runs a wipe, a forget or a repair on
  the same store at that moment, the late write can stay in the store with no
  index entry. After such a wipe, a new key can resolve to the other value
  until the first writer ends; then that key's value is deleted, and its
  placeholder no longer works. If the first writer stopped, the wrong value
  stays until the key expires. That needs an open session on the old version
  and the command inside the second of the write. Update all sessions, then
  run the wipe.
- **Every prompt is `Blocked` without a reason after a Codex update: trust the
  hooks again.** Start `codex` in a terminal, open `/hooks` and trust the
  maisecrets entries. Codex 0.173 puts `onFailure` into the hook's trust hash,
  so a trust from 0.172 or older no longer counts, and Codex blocks the prompt
  without a reason (`hook: UserPromptSubmit Blocked`). maisecrets cannot say it
  at the session start, because Codex does not run an untrusted hook.
  `/maisecrets status` reads the version from the `codex` on PATH
  (`codex --version`). If none answers there, it says "trust unknown". The
  ChatGPT app and an IDE extension bring their own Codex, which may not be on
  PATH: there the status says "trust unknown", or names the form of the other
  Codex when it has another version.
- **Tool output above 50K characters** is spilled to a file by Claude Code
  and is not rewritten.
- **An image or a PDF that Claude reads** goes to the model as a picture or a
  document, not as text. maisecrets does not look for shapes in it: a secret
  in the text of a PDF or in a screenshot reaches the model. Only the exact
  match of your stored values checks its base64 form, and it finds a value
  only where the file holds its bytes uncompressed at an offset that is a
  multiple of 3 (no OCR, no decompression, by design). The same holds for a
  Bash output that Claude Code sends as an image.
- **A tool result with much gzip output loses its later gzip strings (#119).**
  The strings of one result share one gzip pool of 1 MB above each run's own
  4 bytes per encoded character. A string whose gzip a limit cuts short or
  never lets start (the spent pool, the rest of the text's 64 KB of gzip, no
  gzip run left), or with bytes after its first gzip member (#214), is withheld
  with a note. So is a gzip run that is not read in full for another reason:
  over 16,384 characters, after 63 other gzip runs, or cut into lines (wrapped
  base64); a stray byte after the member counts too. The 64th gzip run of a
  text is not inflated and is withheld, also when bytes of the 64 KB remain:
  this is intentional, its output has no run left.
  A gzip run that is inflated spends a budget of its own (#264): 64 runs and
  64 KB for its bytes and its output. So gzip keeps no plain base64 or hex
  run of text out of the check: a text reads its runs of text as the same
  text without gzip does, and a key in such a run is masked. Gzip inside a
  decoded run is not inflated and counts as ordinary bytes of the text.
  A broken gzip stream (a bad CRC or length, a bad block) is withheld:
  `gzip -dc` prints its data before the error. In a text with a gzip run, a
  run of text past 64 KB or 64 runs of text is withheld too. A string with no
  gzip run whose runs of text pass that bound is not withheld: the runs past
  it reach the model as base64 or hex, unread.
  A private key body without its header inside a gzip run is found in the
  inflated copy (#250); outside a gzip pool (a prompt) a gzip run is not read
  for it. Not covered, as
  before: gzip whose output is not text (a .tar.gz, output with about 20 %
  binary bytes) joins no copy, and its text parts reach the model in gzip
  form; gzip inside a decoded run or inside gzip output is not inflated a
  second time (a Helm release secret is base64 of base64 gzip), a text over
  1 MB is not decoded, a zlib stream without the gzip header is not inflated,
  and a run glued to other run characters is no run; their bytes reach the
  model as base64 or hex. In 584,426 tool results measured locally, the largest gzip
  output of one result was 26 bytes.
- **After the gzip budget of a record scan is spent, highly compressed text is
  read only in part (#116).** The library's record scan (`findings_by_leaf`)
  shares 64 KB of gzip output across the records of one call. After that, each
  gzip run is read to 4 bytes per encoded character: a key file (about 1 byte)
  is read whole, but a token at the end of a log that compresses more than 4:1
  is not found.
- **`@file` mentions** inline a file outside the hook pipeline. The prompt
  hook blocks them when the path exists; ask Claude to read the file instead.
  An `@` before slashes alone, as in the sed expression `s/=.*@/x/`, names no
  file and is no mention.
- **A name without a label is not detected, unless it is on a term list** (Terms). Regex only, by design: "Emma Johansson" alone looks like any two
  capitalised words. A name after a name label, before an e-mail address or in a CSV name column is masked
  in a tool result (0.6.21); in a typed prompt the rules detect no name (a name service you set checks it in
  Claude Code with the mod). A name in a non-Latin script is masked only after
  a person label (`full name`, `native name`, `patient_name`, vCard `FN:`, also with parameters such as
  `FN;CHARSET=UTF-8:`; 0.6.24), not after `name:` or `owner:`,
  which also name products and languages. A street address without a postcode or an address label, or in a form of a
  region that is not active, passes too. Inside a vCard (after `BEGIN:VCARD`), an `ADR` in its fields, an `N`
  and a `BDAY` of eight digits are masked in a tool result, with or without parameters (0.6.25), also when the property
  is folded over two lines. A vCard line without its `BEGIN:VCARD` is masked after a `.vcf` file name (grep output) or
  in the structure of its property: `ADR` in capitals with a parameter of a card (`TYPE=home`, `PREF`) and an empty box
  and extended field, `N` in capitals with its five fields, `BDAY` with a parameter of a card. `adr:`, `n:`, a `BDAY:`
  date alone, a grep context line (`file.vcf-12-`) and a property in lower case folded more than 2,048 characters after
  its `BEGIN:VCARD` are not. The check for a
  company before an address label reads 120 characters of the line: in minified JSON a company address with its
  company word farther back is masked, and a person's address with an employer or a hotel within that reach passes.
  Its postcode stays masked when an employer label, a person's name or a key of a person's record stands near the
  company's name. The other way round, a company's postcode and VAT ID stay masked when a department line stands
  between the company's name and a street and postcode on one line (the address rule then masks the whole address),
  when the department is not a word of the list (Einkauf, Buchhaltung, Accounts Payable), and, in the street and
  postcode on two lines or after `Kunde:`, when the company's name has more than two words: a person's name glued to
  it (`Lena Brückner Lindner GmbH`) reads the same. On one line, after a company word, such a name frees the values
  as in 0.6.26.
  A wider reach was measured and left out, because it lets more home addresses pass (0.6.25).
- **The forms of 0.6.24 act on tool results only.** An ID after `member`, `record` or `account`, an address after
  `Address:`, a FHIR identifier, a `::add-mask::` value, a `SharedAccessKey=`, a Postman variable with a secret name and
  the other forms in `maisecrets rules list` (column "needs": label or form) are masked in a tool result or a file. A
  typed prompt with the same text is not blocked by them. A card number without a card word is masked in a tool
  result only when it is written in groups of four with the prefix of a card network; one run of digits needs the
  word (a float, a timestamp and an IMEI pass the Luhn check as often).
- **A pasted image is invisible to the hooks.** Claude Code gives the prompt
  hook only the text: `[Image #1]` in the terminal, an empty text for an image
  alone in `claude -p` (measured on 2.1.325; 2.1.296 gave the typed text). A
  block of the prompt stops the image too, so the demo mode stops it. An image or a PDF that the
  AI reads is in your hands ("PDFs and images"); maisecrets does not scan or
  clean an image, and does no OCR.
- **An image in an MCP tool result passes as it is.** `read_image` acts on
  the Read tool, on a Bash output that Claude Code marks as an image, and on
  the images of a notebook; not on an MCP result.
- **A large image as text is withheld (#206).** An image of about 2 MB or
  more as base64 in a place that the AI reads as text (a shell output, an MCP
  text block) uses up the 16 s of the tool-result check: the rules read it at
  6 to 8 s per MB (measured). The result is then withheld, so nothing leaks,
  but the image is lost. An image at a place the client sends as an image (an
  MCP image block) is not read as text. A follow-up will let the rules read
  only the parts of such an image that can spell a value.
- **`block` stops the Read tool, not a shell read.** `pdftotext x.pdf -` or
  `strings` give the AI the text of the file; only secrets of a known form in
  it are masked. On Codex the PDF and image settings act on nothing measured.
- **A clean folder trusts the files that were there when the session
  began.** A file you put there yourself during the session waits for the
  next one. The start of a session is a note that maisecrets writes at the
  session start (the client sends no start time). The AI's tools may not
  touch the maisecrets folder, but that guard reads the command text: a
  command that hides the path (built from pieces, `find … -exec`) can still
  move the note and make a copied file count as clean. A client started
  under another program name (an npm install runs as `node`) is not seen as
  nested. Windows: no file counts as clean.
- **A term placeholder is never resolved** (Terms, mask only): a command or a
  file the AI writes keeps the placeholder.
- **A transformed value can pass.** For a value this session resolved, the
  output is checked as a substring in plain, base64, hex, URL-encoded and
  JSON-escaped form, and a resolving command may not encode it in the first
  place. Every other live value is matched by whole token, by the pieces of a
  URL or a `KEY=value` line, and by the rest of the line; a value split across
  lines, or encoded by a command that carried no placeholder, comes back
  unredacted. Values shorter than 8 characters are matched by shape only.
- **Every store hands a value to any process of the same user**, and so does
  a FIFO that waits for a granted command: another process of yours can read
  it during the up to 120 s the command takes to start. The gates stand in
  front of the agent, not in front of you; a Touch ID gate needs a signed
  helper and is not built. See "Vault" and `docs/THREAT-MODEL.md`.
- **Every e-mail address, phone number with a country code and public IP
  counts**, also your own and your colleagues'. `git log`, `dig` and `ip addr`
  come back with placeholders. Set `"regions": []` to drop the country
  identifiers, and list your own values in `~/.maisecrets/allow.txt` (see
  "Rules of your own").
- **Placeholders resolve in Bash, MCP tool arguments and the file tools.** In
  WebFetch or a subagent prompt they stay text. A subagent shares its parent's session; a
  headless run (`codex exec`, `claude -p`) is a session of its own, so a
  reference from an earlier run is foreign there.
- **A claude.ai connector gets no stored value, and its results pass Anthropic first.** The call of a
  claude.ai connector (in Claude Code `mcp__claude_ai_<connector>__<tool>`; in Cowork `mcp__<display name>__<tool>`,
  without `claude_ai_`) goes through Anthropic's connector proxy, where TLS ends. So maisecrets refuses a call of
  such a tool that would carry a stored value; add the server directly (`claude mcp add`), or, if the connector is
  your gateway, use its own references. The one exception is a deposit (`docs/PROTOCOL.md` section 6): for a
  connector that is bound to your gateway by a pairing proof, and a call that the gateway names as a deposit
  target, maisecrets sends the value to the gateway over its own connection, and the call carries a one-time
  handle. When the gateway also names `deposit_any_field`, a name, an e-mail address, a phone number, a postal
  address, a birth date, an IBAN, an IP address or a user name can go in this way into any text field of a tool that
  the gateway lists, and only in the actions that the gateway lists for that tool. Today these are the GitLab and
  Jira actions that create an issue, add a comment and update an issue; the gateway adds more actions one by one.
  maisecrets refuses every other action before the value leaves, with the line that this action of the connector
  does not take a stored value and that it was not sent. A secret, a card number, an ID number, a value of your own rule or of your term list, and every
  other type go only to a deposit target. The result of a connector passes the proxy before maisecrets masks it: there only the gateway's own
  scrubber protects it. In Cowork every MCP server outside your own config counts as a connector, and in a remote
  session a server of the source `dynamic` does. A server of a plugin or an agent named `claude.ai X` is refused
  too.
- **Your own rule makes a stored personal value strict only when it finds that value.** maisecrets keeps the first
  kind that stored a value. If a built-in rule stored an e-mail address and your own rule or an import matches the
  same value later, maisecrets marks the entry strict at that match; the address then goes only to a deposit
  target. Until your rule sees the value again (for example, a rule that you add after the value was stored), the
  entry can still go into any text field of a listed action.
- **A changed copy of the gateway's metadata on your computer.** maisecrets keeps the gateway's metadata for at
  most an hour in its home folder, with a MAC made with the binding key in the store. A copy that a process changed
  without that key, for example with `all_types` switched on, fails the MAC, and maisecrets reads the metadata again
  from the gateway. A process of your own user that reads the store key can still sign a changed copy (A3). Then an
  added type still fails the check against maisecrets' own list, but an added tool, action or `all_types` passes.
  The AI cannot write the maisecrets home folder (C14), and the gateway checks each call again and refuses an action
  that it does not list (`binding_mismatch`).
- **A declined call leaves the value at your gateway for up to 300 s (accepted risk).** A deposit sends the value to
  your gateway in PreToolUse, before the question comes: the question and the handles are one answer, and no hook
  runs between your answer and the call. When you decline (rehydration `confirm`, Claude Code's auto mode, or a
  permission rule of your own), the deposit stays unused at your own gateway, bound to that call and usable once,
  until it expires (at most 300 s). No third party gets it.
- **A prompt injection can put a stored value into a public issue (known risk).** With rehydration `automatic`, a
  listed action takes a deposit without a question from maisecrets, as every MCP call takes a value in 0.9.22. A
  text that the AI reads can make it write a stored value into an issue or a comment, and with `all_types` a
  secret too. This is a design decision: a value in a ticket must not work worse than in 0.9.22. Set rehydration
  to `confirm` if you want to answer each call; the value then waits unused at your gateway until you answer.
- **With `all_types`, a secret can come back through Anthropic's proxy (open point).** When your gateway sets
  `all_types` to true, every stored value, a secret, a card number and an ID number too, goes as a deposit into
  any text field of a listed action, such as the text of a ticket. A later read of that ticket through the
  connector returns the value through the proxy, and the gateway's result scrub finds only known secret formats.
  maisecrets has no answer for this read-back of its own. Since gateway v2.0.4132 (ai-gateway #2048), the gateway
  returns a SECRET that it took into a listed action as a Sensitive Reference when the same person reads it
  again, and maisecrets treats that reference as any other (C31). The gateway refuses a SECRET that is too weak to
  find again (`weak_secret`): such a value does not go into the action. Any other read-back depends on the
  gateway's result scrub.
- **One login for each host of Sensitive References.** A login belongs to the MCP server it was made for. A second
  MCP URL on the same host uses it only when it names the same endpoints. When the gateway moves its endpoints,
  the second URL waits until the first URL renews the login. A new login for another server of the host replaces
  the first one (#218). A login made with a version before 0.9.65 does not name its server: the first server of the
  host that uses it after the update gets it, and keeps it. To bind it to your own server at once, log in again
  there. A device code that waits belongs to the server that started it.
- **A value that names a configuration file in its words is refused for Bash.** A value that a server chose and that
  holds a file name of maisecrets, of ssh or of the client configuration (`.claude.json`, `.config.json`) is refused
  when a command fetches it, also when the file name stands in a sentence. Two references side by side in one word
  can spell such a name together; maisecrets does not join them (#217).
- **Detection can take a secret for a personal value.** If maisecrets types a secret as a phone number or a
  name, the gateway's `deposit_any_field` lets that value go into any text field of a listed tool. A later read
  of that field through the connector passes Anthropic's proxy, and only the gateway's own result scrub masks it.
- **The gateway checks a listed action again at call time.** maisecrets refuses an action that `actions` does not
  list. The gateway also checks each call: an action takes a personal value only when it sends a JSON body (POST,
  PUT or PATCH) and every hook that it runs is on the gateway's audited list, and no handle may stand in a field that
  goes into a URL (such as a project or an issue key of a lookup). Examples that do not take one: an action that
  encodes its body (a Gmail send), a dispatcher. For such a call the gateway answers `binding_mismatch` before it
  uses the deposit, so the value is not sent upstream; the deposit expires unused. The AI gets one line that says so.
- **The deposit does not work in Cowork.** maisecrets finds the binding of a connector by the tool-name prefix
  `mcp__claude_ai_<connector>__`. Cowork drops `claude_ai_` from the tool names (measured 2026-11-22). So in Cowork
  (and in the desktop app's local agent session) a connector call with a stored value stays refused.
- **A gateway login in Cowork needs a device login of the gateway (#134).** The browser login of the terminal waits
  for a redirect to a port on this computer, and in Cowork maisecrets runs in a Linux VM that the browser cannot
  reach. In Cowork `maisecrets: sref login URL` uses the device login (RFC 8628): it shows a code and the gateway's
  page, you give the consent in any browser, and the same command again ends the login. It works only where the
  gateway's metadata names a `device_authorization_endpoint`; else the command says so and names the terminal. The
  VM reaches a gateway on the internet directly (measured 2026-12-01). The VM knows no MCP server of the gateway (a
  gateway there is a claude.ai connector), so you name it by its address. Each Cowork task starts a new VM with an
  empty store, so the login lasts for one task. Each step of the login has the few seconds of a typed command in
  Cowork: when the store is busy at the moment the gateway hands over the tokens, the login is lost and the next
  `maisecrets: sref login URL` asks for a new code. The user code and the page reach the model, because Cowork shows
  you only what the model writes. So a model can also show a code of its own: it can register a device client at the
  same gateway from the VM and show that code in place of the one maisecrets got. The page then names the right gateway.
  Approve a code only right after your own `maisecrets: sref login URL`. The consent page cannot tell the two programs
  apart (each names itself, and each Cowork task registers a new one). The gateway sends a notice after each approval,
  with the link to sign the program out. The mcpgate AI Gateway offers the device login from v2.0.4401. Not yet
  measured in the Cowork app: a whole device login against it.
- **A gateway's refusal of a deposit reaches the AI as raw text, next to its line.** When the gateway refuses a
  call that carried a deposit handle, its tool result is `deposit_refused: <code>` with `isError: true`. Claude
  Code 2.1.330 reports such a call as failed (PostToolUseFailure, seen in the live probe of 2026-11-22), and that
  answer cannot replace the output (anthropics/claude-code#97278). So the AI sees the code itself, which holds no
  value and no handle, and maisecrets adds its one line as context. A code that maisecrets does not know reaches
  the AI with no line. The `error` field that maisecrets reads is the text of the result's blocks, joined by a
  line break and trimmed, with no prefix. That form is read from the 2.1.330 bundle; it is not measured against a
  live payload of a refusal.
- **Codex has connectors too, and maisecrets does not detect them.** Codex's `codex_apps` server (ChatGPT app
  connectors behind OpenAI's apps gateway) relays a call like a claude.ai connector. Codex sends no server source,
  so maisecrets cannot tell such a call from a direct server, and it puts the stored value in.
- **A value resolved into a Bash command can reach a connector through that command.** The connector rule reads
  only the MCP call itself. A command that sends the value on is the destination the person allowed (C16).
- **A reference in a prompt is admitted as typed by a human**, also when the
  prompt was built from an issue body or a log in a headless run.
- **A slow rule of your own on Windows can outrun the hook's time limit**
  (see "A hook that exceeds the client's timeout fails open" above). The
  checks of "Rules of your own" keep a backtracking rule out, and a rule that
  is slow in one scan is left out from the next one on.
- **Claude Code on Windows without Git Bash** offers a `PowerShell` tool in
  place of Bash. maisecrets checks it like Bash for the store, in any case
  and with either slash, and refuses a placeholder in it with the reason:
  the rewrite knows POSIX quoting only. A placeholder in a file tool or an
  MCP argument works as on the other systems. The `/maisecrets:*` commands
  run through Bash and need Git Bash.
- **Codex on Windows** runs commands in PowerShell, where the bash quoting
  contexts of the grant rewrite do not apply. The prompt block, the output
  redaction and the inline MCP resolve run through `hooks/run.cmd`; a
  placeholder in a shell command is denied with a reason, and the reason
  names the route that works: apply_patch puts the value into a text file
  that the script reads, and the script then runs with no placeholder in the
  command. The launcher is
  proven in the GitHub Actions Windows job in the exact form Codex uses
  (`cmd.exe /C`, block and pass with a UTF-8 payload), not yet in a live
  Codex session.
- **One Credential Locker item that cannot be read withholds outputs (#155).** maisecrets reads only the error code
  0x80070490 ("Element not found") as a missing item. Measured on the GitHub Windows runner (2026-12-02, the step
  "Credential Locker codes" of each run): `Retrieve` of a missing item, `FindAllByResource` of an empty resource and
  `Remove` of an item that is not there each give 0x80131501 with 0x80070490 inside, and the store reads all three
  as absent. Any other error fails closed: one stored item that the Locker cannot read for another reason makes
  each output that needs the values of the session withheld, until the item can be read or is deleted
  (`maisecrets forget`). By design. The runner is not a desktop with a signed-in person; a Locker there is not
  measured.
- **A downgrade leaves the list of waiting background results on disk (#155).** From 0.9.41 a blocked MCP result
  waits in `pending/<session>.results.json` beside the blocked prompt. A version before it does not read the list
  and its session start does not delete it, so after a downgrade the file stays until the next upgrade's session
  start (after 15 minutes) or `maisecrets wipe`. It holds the notification text with placeholders, never a value.
