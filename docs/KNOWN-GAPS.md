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
  before the comma in the clear (as in 0.9.64).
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
  or a Wi-Fi key that stands without a label. `git log` over `ssh -t` starts the host's pager, which waits until the call
  times out, and with `log.showSignature` in the host's git configuration it starts gpg. A question before
  such a read gave no protection of the output either: the person approves the command, not what it prints.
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
  never lets start (the spent pool, the rest of the text's 64 KB, no candidate
  left), or with bytes after its first gzip member (#214), is withheld with a
  note. So is a gzip run that is not read in full for another reason: over
  16,384 characters, after 64 other runs or a spent budget, or cut into lines
  (wrapped base64); a stray byte after the member counts too. Not covered, as
  before: gzip inside a decoded run or inside gzip output is not inflated a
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
