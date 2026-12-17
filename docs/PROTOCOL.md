# maisecrets protocol (draft 0)

This document is the specification that a client (hook plugin) and an
execution point (a gateway) share. The plugin repo owns it; a gateway
implements it.

## 1. Placeholder

`⟦TYPE_cN⟧` or `⟦TYPE_cN:display⟧` (brackets U+27E6/U+27E7, mask character
U+2022 in the display). Chosen by measurement against real parsers: `<…>` vanishes in HTML and is a shell redirection, `[…]`
is a Jira link and a regex class, `***` is a regex quantifier; `⟦…⟧` with
`•` survives CommonMark, HTML, XHTML, URL query, regex and SQL LIKE.

- `TYPE` is one of `SECRET`, `EMAIL`, `IBAN`, `CARD`, `IP`, `PHONE`.
- `c` marks a client-minted reference. A server mints `⟦TYPE_N⟧` or `⟦TYPE_N:display⟧` without `c`
  and never mints the `c` range, so the two never collide.
- `N` is a per-client, per-type counter. It is never derived from the value.
- Resolution matches the key `TYPE_cN` only. The display part is for humans
  and may be dropped or altered by a model.
- The gateway treats a `⟦…⟧` token as its own only when the display part is
  empty or is itself a display (a fixed point of the mask transformation); a
  real value in token form is still scanned.
- The earlier `<TYPE_cN>` form is recognised for rehydration, never minted.
- The display rules (`maisecrets/pii_display.py`): e-mail shows at most two
  characters of the local part and, for a non-freemail domain, only the
  top-level label; phone shows the first two digits and the last two; card the
  last four; IBAN the first and last four; IPv4 the first two octets; IPv6 the
  first two hextets before `::`. A display hides at least three characters and
  always carries a bullet; a value the rules cannot mask gets no display.
- A gateway that resolves placeholders itself answers a client reference it
  cannot resolve with an error instead of calling the API with the literal
  text.

## 2. Vault entry

| field | meaning |
|---|---|
| key | `TYPE_cN` |
| type, kind | placeholder type; detector pattern name |
| fingerprint | HMAC-SHA256(store key, value)[:16], for "same value, same reference", exact-match redaction and records |
| display | human hint, never for secrets |
| created, last_used, uses | audit |
| expires, max_expires | TTL, renewed on use up to the cap |
| purged | value deleted; metadata kept |

A value never leaves the backend except into (a) a tool's arguments at
execution time, (b) `maisecrets get` for a human.

## 3. Rehydration at the client

`PreToolUse` on `Bash`: the command is prefixed with one read per key into a
shell variable (`if __ms_1="$(cat <fifo>)" && [ -n "${__ms_1}" ]; then :; else …; exit 97; fi;` on POSIX, a resolver call
under a one-time grant on Windows Git Bash), and every `⟦TYPE_cN⟧` becomes that
variable in its quoting context. The value is never in the command text. A
context the rewrite cannot place (a nested shell, a quoted heredoc, `$'…'`,
backticks) and a command that would encode, slice or trace the value are
refused with the reason. Unknown, expired, foreign-session or capped
references deny the call with a reason that names the key and the status.
Partial resolution never happens.

`PreToolUse` on an MCP tool: every string argument is walked; references are
resolved inline under the same session rule and cap. A token without `c` and a
gateway's reference in an MCP argument stay as they are.

Session rule: a reference resolves only in the session that minted it or in
one where a human typed it into a prompt (`UserPromptSubmit` admits it).

`PostToolUse`: every string in `tool_response` is scanned by shape, and every
token (and the rest of a `KEY=value` line) is compared by keyed fingerprint
with the live entries; hits become references (existing reference when the
fingerprint is known). The response keeps its shape.

## 4. Vault references (removed)

Removed in 0.9.65 (#215). In this draft a server got a `Client-Vault` header with the hash of a key that the vault had
made, and gave the values of its own tokens (`⟦TYPE_N⟧`, without `c`) back to that key. The one server known to speak it
removed its side on 2026-11-08.

Sensitive References replaced it (THREAT-MODEL.md C31, `maisecrets/sref_client.py`): the gateway writes
`⟦sref:<kind>:<id>⟧` with a random id, the person signs in once, and the gateway's resolver gives the values. A token of
the old protocol was a counter that a server can give out again for another person, so the client had to prove when it
first saw one; a random id needs no such proof.

A token of the old form is plain text for the client: no request, no note and no refusal. Section 1 still keeps the range
without `c` out of the client's own keys. `maisecrets/old_vault_refs.py` takes back what an earlier version wrote
(ADMIN.md, "Vault references").

## 5. Failure rules

- A hook that cannot decide fails closed and says why.
- A timeout is fail-open in Claude Code and in Codex: the prompt goes to the model, the tool runs, the
  output goes to the model as it is (Claude Code 2.1.302 and codex-cli 0.162.0, measured 2026-10-17). The
  detector must stay a regex in milliseconds.
- `hooks/hooks.json` sets `"onFailure": "block"` on `UserPromptSubmit`, `PreToolUse` and `PostToolUse`. Claude Code
  2.1.330 and Codex 0.173 (openai/codex#62831) read it. When such a hook cannot start, crashes or times out, both
  clients block the prompt and refuse the tool call. Codex also withholds the tool result; Claude Code counts the
  failure as exit code 2 and the output still goes to the model (both measured 2026-11-23). Older clients ignore the
  field.
- Codex reads a hook until its stdout closes; Claude Code reads it when the process ends. A child process
  that keeps the hook's stdout open makes the hook time out in Codex after it answered. The launcher
  (`hooks/run.sh`) gives its Python probes no descriptor of the hook and 2 s in total.
- Nothing a hook prints contains a value. Reasons name keys and counts.

## 6. The deposit for a claude.ai connector (#100)

The contract is `docs/design/e2e-connector-values.md` (sections 3 to 7 and appendix A; it moves here in full when a
second gateway implements it, decision D12). The client side is `maisecrets/deposit.py`:

- **The order.** A directly configured MCP server gets the value (section 3). A claude.ai connector gets a deposit
  when every condition of the contract's section 6.1 holds. Every other case gets the refusal of #99
  (`connector_proxy.refusal`), with the first condition that failed. No answer, field or setting selects clear text.
- **The binding.** Only a connector that a pairing proof bound (#91) takes a deposit. That binding carries a MAC with
  a key in the store (D7), checked before each deposit. The binding is found by the tool prefix
  `mcp__claude_ai_<connector>__`; Cowork names its tools without `claude_ai_`, so the deposit is off there.
- **The metadata.** The deposit fields of `sensitive_references` are read over the direct channel and kept at most an
  hour (`sref/deposit-metadata.json` in the maisecrets home, no value). The sref login asks for `deposit_scope` when
  the gateway names usable fields; an older login is refused before any value leaves, with a hint to log in again.
- **Any field.** The metadata can name `deposit_any_field`:
  `{"types": [...], "tools": [...], "actions": {"<tool>": ["<action>", ...]}, "all_types": true}` (`all_types`
  optional). A placeholder whose class is in the
  intersection of maisecrets' own personal types (`deposit.ANY_FIELD_TYPES`: ADDRESS, BIRTH_DATE, EMAIL, IBAN, IP,
  IPV6, NAME, PHONE, USERNAME) and the gateway's `types` may stand in any string value of a call of a tool in `tools`
  (the name after the exact prefix of the bound connector) whose `action` argument is a string that `actions[tool]`
  lists. Without `actions`, with `actions` that is no object, without an entry for the tool, with an entry that is
  no list of strings, or without a string `action`, no personal value goes outside a target's paths. A listed tool
  with an unlisted action is refused before the deposit, with the line "this action of the connector does not take
  a stored value; it was not sent". When `all_types` is the JSON boolean true (no other value), every class passes
  on a listed tool and action, also SECRET, CARD, ID_NUMBER and the strict cases of the next bullet; a weak entry,
  a value that holds a gateway reference, a vault type that differs from the key, an object key, an unlisted tool or
  action and malformed `actions` stay out. A field of a wrong shape is ignored, and the targets still apply. Each
  placeholder of a call passes the target rule or this rule, or the call is refused. The request is unchanged.
- **The class.** The class is the type of the vault entry. It must equal the type before the last `_c<digits>` of
  the key (`deposit.class_of`; a type has 1 to 32 characters of A-Z, 0-9 and `_`). These stay strict: an own rule,
  a term, an import, a model's finding, a weak entry, a value that holds a gateway reference, and an entry that an
  own rule or an import found after a built-in rule stored it (the entry's `strict` mark; the first kind stays).
- **Object keys.** A deposit takes only a string value. A placeholder that stands only in an object key is no
  string value: the hook finds no placeholder, and the key reaches the connector as text, with no value. A
  placeholder in a key next to other placeholders refuses the whole call.
- **The gateway's own check.** The gateway also checks each action at call time (a JSON body and audited hooks only,
  no handle in a URL field) and answers `binding_mismatch` for any other action. The client cannot see that check.
  Its line for the model says that this action takes no stored value and that the value was not sent.
- **The request.** `POST deposit_endpoint` with the person's sref access token, the JCS digest of the arguments as
  the model wrote them, and each value padded (section 5.1). The metadata read, a token renewal and the request
  share one deadline of 5 s. A gateway certificate whose issuer names a known interception CA stops the request
  before its body is sent (D9).
- **The answer.** One handle `msdep1_` + 65 characters for each value, all distinct, in the order of the
  placeholders in the JCS text. The hook writes the handles into `updatedInput` and decides by the rehydration policy
  (`confirm` asks, and the reason names the keys and the host). The audit line names the key, `deposit`, the host,
  the tool, the paths and the lifetime; a deposit counts in the limiter also when it fails.
- **At call time.** A tool result `deposit_refused: <code>` (`isError` true) for a call that carried handles
  becomes one line for the model in PostToolUse, and the same line goes next to the code in PostToolUseFailure.
  maisecrets never retries by itself. The codes (`deposit.CALL_CODES`): `expired`, `unknown_handle`,
  `binding_mismatch`, `used`, `unavailable` (the store does not answer; a retry may pass), `weak_secret` (a SECRET
  too weak for the gateway to fingerprint: the line names a stronger value or a directly added MCP server) and
  `fingerprints_unusable` (the person's fingerprint store at the gateway does not open: the line says not to retry
  and to ask the gateway operator to reset the store). Any other code keeps the gateway's text.
