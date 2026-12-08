# Protection matrix

For each client and each data flow: can we show that a value maisecrets detects does not reach the model? Each
cell holds a status, the proof, the versions and the date of the proof. A cell states only what a test or a
measurement showed; where a test covers only part of the flow, the cell is **not proven** and says which part was
seen. This page is the base for the protection claims in [README.md](../README.md), [CLIENTS.md](CLIENTS.md) and
[KNOWN-GAPS.md](KNOWN-GAPS.md); when a cell changes, those pages follow. The matrix is partial: a flow a client
table does not list was not tested for that client. `tests/test_protection_matrix.py` holds the expected status of
each cell, so a status changes only together with that test.

## Status words

| Status | Meaning |
|---|---|
| **proven** | A test with a raw canary value shows it, at proof level R, with the versions named. |
| **known unprotected** | A test or a measurement shows that the value passes, or the documented design lets it pass. |
| **not enforceable by the plugin** | The client offers no hook for this flow, or runs it in a process that loads no plugin. |
| **not proven** | No test shows it. This does not mean unprotected. A live observation that cannot exclude the value is named here as "observed". |
| **not applicable** | The flow does not exist in this client. |

A status can name its side: "towards the model" or "towards the vendor". A cell can hold two statuses, one per
side, split by a semicolon.

## Proof levels

| Level | What it shows | What it does not show |
|---|---|---|
| **R** request | The fake upstream recorded each request body of the real client (`harness/fake_anthropic.py`: `/v1/messages`; `harness/fake_openai.py`: `/v1/responses`); none holds the raw value. | Requests to other endpoints (`count_tokens` is answered before it is recorded), and the vendor's servers. |
| **U** user text | The user and system messages of each recorded request hold no raw value. | The assistant's own blocks, which the client sends back (a tool input of the model can hold the value). |
| **T** transcript | The client's transcript or debug log on disk holds no value, or names the process that handled the message, or holds a hook record. | What left the computer. |
| **E** echo | Asked to repeat the canary, the model gave the raw value: a leak, proven. | When the model gives the placeholder: that the model input held no raw value. A model can get both and repeat one. |

Three statements are kept apart, as the evidence differs: maisecrets did not run on a message (T), the raw text left
the client (only a request record can show it), and the raw text reached the model (R, or E for a leak).

## Flows

| Flow | What |
|---|---|
| F1 | the first typed prompt of a session; in Cowork, a prompt before the AI's first tool call of a task |
| F2 | a later typed prompt, after a tool call |
| F3 | a tool input that gets a stored value back (a placeholder resolved) |
| F4 | a tool output (redaction) |
| F5 | the output of a failed command |
| F6 | a background command's notice, a scheduled prompt, an MCP task's result |
| F7 | a subagent's report |
| F8 | the result of a direct MCP call |
| F9 | a claude.ai connector's result |
| F10 | Sensitive References (login, resolve) |
| F11 | names (a name service) |
| F12 | the typed prompt on its way to the vendor's servers |
| F13 | other model requests of the client (a title, a summary, a compaction) |

## Evidence

- **H-2.1.339**: `python3 harness/run.py` on ea012f17 (next 509cc7c6 and the status change of #158), Claude Code
  2.1.339, macOS, 2026-12-08: no failure; the PowerShell scenarios were skipped (they need the PowerShell tool), and
  `post_tool_crash_without_mod` showed its known gap. A scenario runs with the mod unless its name ends in `_no_mod`
  or `_without_mod`; the run log names each scenario's result.
- **S-2.1.339**: `harness/screen.py` and `harness/band_screen.py` on next bc5eadd4, Claude Code 2.1.339, 2026-12-08:
  the interactive client in a pseudo-terminal. The token is typed in the first prompt; no recorded request, no
  transcript, no debug log and no `/export` file holds it.
- **CW-0.9.47**: live in the Cowork app, 2026-12-04: desktop app 18.19841.1, Claude Code 2.1.336 in the VM (the
  relay 2.1.285), maisecrets 0.9.47 (#158). Levels E and T (the VM transcript, read by the model in the task, with
  its hook records).
- **CW-1208**: live in the Cowork app, 2026-12-08: desktop app 18.35363.2, maisecrets as synced into the VM (its
  version not read). Two new tasks: a synthetic token in the first message, and in the second message after a plain
  first one, both before any tool call. A UI observation: the app's notice that the maisecrets hook blocked the
  message, no answer of the model, and task titles that followed the blocked messages' content. No request record.
- **CX-0.171**: `python3 harness/codex.py`, Codex 0.171.0, 2026-11-23.

## Claude Code CLI with the mod (Claude Code 2.1.287 and later)

| Flow | Status | Proof | Versions, date | Limits |
|---|---|---|---|---|
| F1 prompt | proven | H `prompt_secret`, `slash_command_secret`, `slash_after_zero_width`, `slash_full_width`; S `screen.py` | H-2.1.339, S-2.1.339 | When the mod's Python fails, the settings hook blocks the prompt: H `prompt_secret_mod_fails`. |
| F2 prompt | not proven | the same hook runs on each prompt, but H and S type the value in the first prompt of a new session | | A scheduled prompt (F6) is a later prompt of the session. |
| F3 tool input | proven | H `bash_rehydrate`, `bash_rehydrate_quoted`, `mcp_rehydrate`, `document_gets_the_value`, `code_mode_rehydrate` | H-2.1.339 | The PowerShell scenarios need Windows; they did not run here. |
| F4 tool output | proven | H `bash_echo`, `read_env`, `code_mode_bash_output`, `code_mode_file_text`, `code_mode_read_tool`, `post_tool_crash_mod_masks` | H-2.1.339 | The PowerShell output scenario did not run here. `post_tool_crash_mod_masks`: the hook crashed and the mod masked the output. |
| F5 failed output | proven | H `bash_failed_output`, `failed_output_crash_mod_masks`, `failed_output_hook_missing_mod_masks` | H-2.1.339 | With the mod only. |
| F6 notice, schedule, MCP task | not proven (level U) | H `scheduled_prompt_masked`, `mcp_task_result`, `background_notice_masked`: the user text holds no raw value | H-2.1.339 | The model's own blocks are not checked. `background_notice_masked` runs with `pass_agent_reports` off. |
| F7 subagent report | known unprotected (by design, the default) | H `subagent_report_passes`: with `pass_agent_reports` on (the default) the report reaches the model as the subagent wrote it | H-2.1.339 | With the setting off the value is masked: H `subagent_report_blocked_when_off`. A subagent can hold a raw value only if it got one elsewhere. |
| F8 direct MCP result | proven | H `mcp_rehydrate`: the echo result holds the raw value, and no request body holds it | H-2.1.339 | One result shape: an echo of a resolved value. |
| F9 connector result | not proven towards the model; known unprotected towards the vendor | KNOWN-GAPS "A claude.ai connector gets no stored value": the result passes Anthropic's MCP proxy before the hook | | No test of a connector result. |
| F10 sref | not proven | `harness/login_screen.py` logs in against a fake gateway with the real client; no harness scenario resolves a reference | | |
| F11 names | not proven (the notice is proven) | H `ner_rest_band`, `ner_rest_band_withhold`, `ner_no_rest_no_band`, `ner_down_state_line`; S `band_screen.py`: the band names a result that the name service did not check | H-2.1.339, S-2.1.339 | No harness scenario masks a name. |
| F12 to the vendor | not proven (the model requests are proven) | H `prompt_secret`, `slash_command_secret`: each recorded `/v1/messages` body | H-2.1.339 | `count_tokens` and other endpoints are not recorded. In Claude Code on the web and Remote Control the prompt reaches Anthropic first (THREAT-MODEL). |
| F13 other requests | not proven | S records the requests of one short session; no test makes the client send a title, a summary or a compaction | | |

## Claude Code CLI with the rewrite off, or without the mod

| Flow | Status | Proof | Versions, date | Limits |
|---|---|---|---|---|
| F1 prompt | proven (blocked, not rewritten) | H `prompt_secret_rewrite_off`: the mod is loaded, the rewrite set off | H-2.1.339 | A client before 2.1.287 has no mod and blocks the same way; not in H. |
| F4 tool output when the hook crashes | known unprotected | H `post_tool_crash_without_mod` (the known gap): a failed PostToolUse lets the output through | H-2.1.339 | |
| F5 failed output | known unprotected | anthropics/claude-code#97278 (open); measured without the mod (CLAUDE.md watch list) | 2.1.330, 2026-11-23 | `exit_wrap.py` covers only a command that gets a value. H runs `bash_failed_output` with the mod. |
| F6 MCP task, schedule | not proven (level U) | H `mcp_task_result_no_mod`, `scheduled_prompt_masked_no_mod`: the user text holds no raw value | H-2.1.339 | The model's own blocks are not checked. |

## Claude desktop app, Code tab

| Flow | Status | Proof | Versions, date | Limits |
|---|---|---|---|---|
| all | not proven | observed live: a blocked prompt, an MCP resolve and a redacted Bash output (2026-09-28, version not recorded); the mod's rewrite (2026-10-06, Claude Code 2.1.288) | | Same hooks as the CLI; no test since. |

## Cowork (Claude desktop app, Claude Code in a Linux VM)

| Flow | Status | Proof | Versions, date | Limits |
|---|---|---|---|---|
| F1 prompt before the AI's first tool call | not proven (observed: blocked, not rewritten) | CW-1208: the prompt hook blocked a token in the first message and in the second message before any tool call, and the model gave no answer. CW-0.9.47 (an older app), level E: two synthetic tokens came back from the model as typed; level T: the relay `sdk-cli` 2.1.285 had no hook record (#158, anthropics/claude-code#113942) | CW-1208, CW-0.9.47 | No rewrite before the first tool call. Which path an app version takes is not under the plugin's control. From 0.9.55 the status says it (`task start`). |
| F2 prompt after it | not proven (observed) | CW-0.9.47: after an `echo` in Bash the model repeated a new token as a placeholder; the VM transcript holds the hook records (level T) | CW-0.9.47 | An echo of the placeholder does not show that the model input held no raw value. |
| F3 tool input | not proven (observed) | CW-0.9.47: a command got a placeholder's value; its length matched | CW-0.9.47 | A length does not show the exact value. |
| F4 tool output | not proven (observed) | CW-0.9.47 release check: a Bash output came back with a placeholder | CW-0.9.47 | No record of the check is linked. |
| F5 failed output | not proven | no Cowork test | | |
| F6 notice, schedule, MCP task | not proven | no Cowork test | | A scheduled Cowork task (entry point `remote_cowork_trigger`) gets no `task start` note; whether it has a relay is not measured. |
| F7 subagent report | not proven | no Cowork test | | |
| F8 direct MCP result | not proven | no Cowork test | | A local server runs on the Mac; the call goes VM, Anthropic, desktop app, server (THREAT-MODEL). |
| F9 connector result | not proven towards the model (observed); known unprotected towards the vendor | CW-0.9.47: a `whoami` result came back with the e-mail as a placeholder | CW-0.9.47 | The result passes Anthropic's proxy first. |
| F10 sref | not proven | CW-0.9.47: a device login completed ("logged in"); no resolve was tested | CW-0.9.47 | The login ends with the task. The deposit does not work in Cowork (KNOWN-GAPS). |
| F11 names | not proven | no test; a name service on the Mac is not reachable from the VM | | |
| F12 to the vendor | known unprotected | KNOWN-GAPS: the app sends the typed text to Anthropic's session service before maisecrets sees it | | Whether Anthropic keeps it is not measured. |
| F13 other requests | known unprotected (observed) | CW-1208: after a blocked message the app named the task after its content, twice | CW-1208 | Which part makes the title, and whether it gets the raw text, is not measured; maisecrets has no hook on it. Other requests are not tested. |

## Codex CLI

| Flow | Status | Proof | Versions, date | Limits |
|---|---|---|---|---|
| F1 prompt | proven (blocked, no rewrite in Codex) | `harness/codex.py` `prompt_secret` | CX-0.171 | Not run on 0.173 and later. After an update Codex asks again to trust the hooks; until then a prompt is blocked (#145, field case 0.171 to 0.173, maisecrets 0.9.38, 2026-12-02). |
| F3 tool input | proven | `harness/codex.py` `bash_rehydrate` | CX-0.171 | |
| F4 tool output | proven | `harness/codex.py` `bash_echo` | CX-0.171 | |

## Codex in the ChatGPT desktop app

| Flow | Status | Proof | Versions, date | Limits |
|---|---|---|---|---|
| all | not proven | observed live: the hooks arrive from the workspace (2026-09-27, 2026-11-16) | | Not in a harness. |
