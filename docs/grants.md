# Not being asked every time: approvals, grants, lock, --password and --totp

How to let reads through without a touch each time, for 5 minutes, for a while, or for one program, how to end
that, and how to approve with your Mac password in the terminal or, from afar, with a code from your phone. macOS
only, except where it says Windows.

| | Covers | Ends | Works with |
|---|---|---|---|
| 5-minute approval | the app that asked, for those keys | after 5 minutes, when the app quits, `lock` | `run` |
| Timed grant | the app you ran `grant` from, and what it runs | at the time (24 h at most) or after the uses, when the app quits, `lock`, logout | `run` |
| Standing grant | one script or signed program | when you revoke it, or at its own `--for` / `--uses` limit | `get`, `run` |

Other apps and other keys still ask. `export` always asks.

## For 5 minutes

Tick **Don't ask again for 5 minutes** on a `run` prompt (only `run` offers it; there is no flag, or an agent would
always pass one). For those 5 minutes any command from that same app (that Claude Code session, say) gets those
keys **without asking**, including one a booby-trapped page talked it into. Each use flashes a notice at the top
right; in the menu bar a ring around the lock shrinks as time runs out, and its menu shows each
one's time left and **Lock Now**. It never covers other apps or other keys, and ends when
the app quits. Each key gets its own 5 minutes from the prompt that approved it: approving another key later doesn't
lengthen the first one's. Ticked on an SSH signing prompt, it covers signatures with that key only, never a
`touchenv run` or `get` of it. Don't tick it for the keys that matter most.

## While you step away: timed grants

Driving an agent from your phone or over SSH, you can't touch the sensor. Before you leave, allow what the task
needs:

```sh
touchenv grant --for 8h --uses 20 ASC_KEY OPENAI_API_KEY
```

One touch; the prompt spells out the keys and both limits (both are required). Then the app you ran it from (that
Claude Code session, or everything in that terminal app) and the commands it starts get those keys from
`touchenv run` without asking, **also while the Mac is locked**. It ends at the time (24 hours at most), after that
many runs (500 at most), on `touchenv lock` or **Lock Now**, when that app quits, or when you log out. `get` still
asks. Inside tmux or screen, the app is the tmux (or screen) server: the grant, or a 5-minute approval, covers every
window and pane in it.

Until it ends, anything that app runs can take those keys, as with the 5-minute approval but for longer and with
nobody watching. Grants also cover SSH signatures (see [ssh.md](ssh.md)).

## For AI agents: ask once

An agent that asks for Touch ID several times over a long task (a release: notarize, a store upload, signing)
needs you there each time; when you aren't, prompts are declined or time out and the agent tends to retry. Better:
the agent asks **once, up front**, for every key the task needs, with a timed grant:

```sh
touchenv grant --intent "release 2.3.0" --for 2h --uses 20 ASC_KEY_PATH MSSTORE_CLIENT_SECRET SIGNING_KEY
```

To nudge it there, touchenv adds one line on stderr, only when an agent asks (it gave `--intent` and is a known
agent, or `CLAUDECODE` / `AI_AGENT` is set); your own terminal sees none of it:

| When | The line |
|---|---|
| A `run` prompt was approved | `touchenv: tip: if this task will need more secrets later, ask once now: touchenv grant --intent "<why>" --for 2h --uses 20 KEY OTHER_KEY ... (a timed grant covers this app and what it runs; run only)` |
| The same app's second (or later) prompt in 30 minutes | `touchenv: Claude Code has asked for Touch ID 3 times in 30 minutes (KEY1, KEY2, KEY3). Ask the person once for the rest: touchenv grant --intent "<why>" --for 2h --uses 20 KEY ...` |
| Nobody approved the prompt | `touchenv: the person may be away. Don't retry in a loop: finish the work that needs no secret, then ask them once when they are back (or ask now for one touchenv grant covering every secret still needed).` |

The count comes from the [access log](access-log.md) (touch-id and cancelled reads by that app in the last 30
minutes): nothing new is kept, and never a value.

`touchenv: not approved` now says why when touchenv knows: `(declined)`, `(the Mac locked while the prompt was
open)`, `(the system closed the prompt: another Touch ID prompt opened, or another app took over)`, `(the prompt
was closed before anyone answered)`, or `(stopped while the prompt was open, with no answer)` when touchenv was
ended (a tool's time limit, Ctrl-C) during the prompt. And `no secret named X` now means just that: when the
Keychain can't list the synced secrets (the Mac is locked, say), touchenv says `couldn't check whether X is
stored: the Mac is locked, and the Keychain can't be read until it is unlocked (keychain error -25308)` instead.
From 1.9.3 that only happens to a synced secret stored before 1.9.3 that touchenv hasn't seen with the Mac unlocked
since: synced secrets are now readable after the first unlock since login, so a grant approved from afar works
with the Mac locked. Any touchenv command run once with the Mac unlocked (`touchenv ls`, say) upgrades the old ones.

## One program, from now on: standing grants

Some programs read a secret over and over with nobody there: a helper script that hands Claude Code an MCP
server's token every time it connects, also from scheduled tasks. A timed grant runs out and belongs to the app
you made it in. A standing grant belongs to one program, with no end until you end it:

```sh
touchenv grant --always --for-program ~/.claude/mcp-trinh-headers.sh MCP_TRINH_AUTH
touchenv grant --always --for-program /Applications/Tool.app --for 90d --uses 10000 TOOL_KEY   # with limits
touchenv grant --list                        # every grant: program, secrets, made, last used, reads
touchenv grant --revoke ~/.claude/mcp-trinh-headers.sh       # no Touch ID
touchenv grant --revoke-all
```

One touch; the prompt names the program and the secrets and says this is from now on (`--for` up to 3650 days,
`--uses` up to 1,000,000, both optional). After that, when that program runs `touchenv get` or `touchenv run`, it
gets those secrets without a prompt, after a restart too, and **also while the Mac is locked** (once you have logged
in since it started). Named secrets only. A new grant for the same program replaces the old one. An AI agent still
has to give `--intent`, and every read is in the [access log](access-log.md).

**What counts as that program** is checked on every read, against the process that ran touchenv:

- **A shell script** (`#!/bin/sh`, bash, zsh, dash, ksh or csh, also through `#!/usr/bin/env` when the first one on
  your PATH is the Mac's own in `/bin`; a Homebrew bash first on PATH is refused at grant time, since the grant could
  never match: write `#!/bin/bash`):
  - The process must be the Mac's own shell in `/bin`, its Apple signature checked, started on that file:
    `sh helper.sh`, `/full/path/helper.sh`, the script run directly, through a symbolic link, or with options like
    `-e`. Not `sh -c '…'`: those are someone else's commands.
  - The file must still have the SHA-256 it had when you made the grant.
  - It and every folder above it must be changeable only by you or root (a root-owned sticky folder like `/tmp` is
    fine), with no symbolic links on the way.
  - **Edit the script and the grant stops**: touchenv refuses outright, with no prompt, so an unattended run fails
    instead of waiting, and logs why. Make the grant again after you have checked the change.
  - Call touchenv from the script, not with `exec touchenv`. If the script `cd`s elsewhere before calling
    touchenv, start it by its full path.
- **A signed program or app**: its code signature, checked by macOS on the running process. Team and identifier
  for a Developer ID program, so its updates keep the grant; the exact build for an ad hoc signed one. The process
  must be the app's own executable, not a helper inside it. A program that runs whatever code it is given
  (python, node, ruby, perl, osascript, a shell from Homebrew…) is accepted with a warning in the terminal and the
  prompt: the grant then reaches every script it runs.

A grant that expired or used up its uses is logged and then touchenv asks as usual.

It is not tied to the app that runs the program: scheduled tasks start it from `launchd`, Claude's app or the
`claude` CLI, not from the terminal where you made the grant, and a rule like that would stop the very runs it is
for.

**The check is on the process, by its id.** touchenv checks its parent process, and the parent is known by process
id and start time, which stay the same when a process replaces itself with another program. So a program running as
you can start a `touchenv get` that waits a moment, then turn itself into the granted script or program: by the
time touchenv looks, its parent *is* that program, and the read goes through. touchenv can't tell this apart, and
macOS gives it no way to: treat a standing grant as reachable by anything running as you, as below.

**What it does not stop.** Any program running as you can run that script or program and read what it prints, or
start the script's shell with code of its own slipped in, or use the trick above, and so get the secret. See
[security.md](security.md#standing-grants). Grant one program and the fewest secrets, and prefer a program that uses
the secret itself over one that prints it.

`touchenv set` of a granted secret updates the grant's copy; `touchenv rm` takes it out of the grant (a grant left
with no secret ends). Grants stay on this Mac: export and import don't carry them.

## Seeing and ending them

```sh
touchenv grant --list        # standing grants, timed grants and 5-minute approvals
touchenv lock                # ends every 5-minute approval and timed grant, and says which standing grants remain
touchenv lock NAME ...       # only those secrets' approvals and grants
touchenv lock --everyone     # from an AI agent: everyone's, not just its own (below)
touchenv lock --all          # ends standing grants too
```

Run by an AI agent (Claude Code, Codex…), `touchenv lock` ends only what was given to **that session**: the grants
asked for from it and its own 5-minute approvals. Another session of the same agent keeps its grants, so one session
finishing a release doesn't cut off another that is halfway through work over SSH. It says how many other grants are
still on; `--everyone` ends them too. Typed by you, and **Lock Now** in the menu bar, still end everyone's.

**Lock Now** in the menu bar ends 5-minute approvals and timed grants and leaves standing grants on. The menu bar
icon shows only while a 5-minute approval or timed grant is on; its menu then also lists the standing grants.
Revoking needs no Touch ID: anything running as you can end a grant, which only means it asks again.

Right after an update from touchenv 1.7.2 or older, a background copy still running from before can't be used:
touchenv says so and asks for Touch ID instead. `touchenv lock` (or **Lock Now**) ends it.

## Typing the Mac password instead (synced secrets only)

Over ssh, or with the lid closed, there is no sensor to touch. For secrets synced through iCloud Keychain
(`set --sync`), `--password` takes your Mac password, typed in the terminal:

```sh
touchenv get --password --intent "deploy" API_KEY | pbcopy    # stdout carries only the secret
touchenv run --password API_KEY -- ./deploy.sh
touchenv grant --password --for 8h --uses 20 API_KEY          # timed or standing grants too
```

- touchenv first prints what you are approving on the terminal (who asks, which secrets, the intent, a grant's
  limits), then asks `Mac password for <you> (not shown):`.
- The password is read only from the terminal (`/dev/tty`), with echo off; echo comes back on however touchenv
  ends, Ctrl-C included. It is never taken from an argument, the environment or a pipe: with no terminal (an AI
  agent's shell, a script) `--password` is refused.
- With `run`, anything typed ahead is dropped before the command starts.
- A password approval never starts a 5-minute approval: each `--password` read asks again. Use
  `grant --password` to cover a while. A standing grant or a timed grant that already covers the read is used
  first, without asking.
- **Local secrets refuse it.** If any secret named is kept on this Mac only, the whole request is refused before
  the prompt, naming them. macOS itself locks those, and only Touch ID or the system's own password window can open
  them: it has no public way to take a password typed elsewhere. Ask again without `--password`.
- **Wrong passwords:** three tries per run. Each wrong one doubles the wait before the next (1 s, 2 s, 4 s … up to
  an hour), counted across runs, so a loop of `touchenv get --password` gets no faster. A right password clears the
  count. Your account's own lockout policy, if it has one, counts them too.
- An AI agent still has to give `--intent`.

How the password is checked and what it doesn't protect against: [security.md](security.md#typing-the-mac-password).

## From afar, with a code from your phone (synced secrets only)

A timed grant lasts a day at most. Away from the Mac for longer, driving an agent from your phone with no way to
touch the sensor or type a password, you can approve the next grant with a six-digit code from an authenticator app
(Google Authenticator, 1Password, Apple Passwords, any app that does time-based codes).

On Windows it works the same from afar, after one more step at the PC (`touchenv totp allow NAME …`, since nothing is
synced there): [windows.md](windows.md#grants-from-afar-with-a-code-from-your-phone).

Once, at the Mac, yourself, in a terminal:

```sh
touchenv totp setup                               # a code approves at most 12 hours and 100 uses
touchenv totp setup --max-for 8h --max-uses 20    # or choose the most a code may approve
```

Touch ID, then a window shows a QR code: scan it with the app and type the code the app shows. The key behind the
codes is shown in that window only, never in the terminal, and an AI assistant can't run `totp setup`: one that saw
the key could make its own codes for good.

Then, from afar, read the code to the agent, which runs:

```sh
touchenv grant --intent "deploy" --totp 123456 --for 8h --uses 20 API_KEY
```

- **Synced secrets only**, as with `--password` and for the same reason: a secret kept on this Mac only is locked by
  macOS behind Touch ID, and no code opens it. Naming one refuses the whole request. `touchenv ls` marks the synced
  ones; `touchenv sync NAME` makes a secret one (read [what that gives up](security.md#local-and-synced-secrets)
  first).
- **Works with the Mac locked** (from 1.9.3; run any touchenv command once with the Mac unlocked to upgrade
  synced secrets stored before that).
- **Timed grants only**: not `get`, `run`, a standing grant, `set` or `export`. The grant is the ordinary timed one:
  for the app that asked and what it runs, ended by `touchenv lock`.
- **Within the limits of setup.** A grant longer or with more uses than `--max-for` and `--max-uses` allowed is
  refused, and the code isn't used up.
- **A code works once**, for the 30 seconds the app shows it and the 30 after. Keep this Mac's clock set
  automatically.
- **Wrong codes** double the wait before the next try (1 s, 2 s, 4 s, 8 s); the fifth in a row locks codes until
  `touchenv totp unlock`, with Touch ID at the Mac.
- `touchenv totp status` shows whether codes are on, the limits, the last use and the wrong tries.
  `touchenv totp off` deletes the key (no Touch ID); `touchenv totp setup` again replaces it.

**A code doesn't say what it approves.** You read six digits; the agent chooses the secrets, the time and the uses,
up to the limits of setup and among all your synced secrets. An agent that a web page talked into something can ask
you for a code and spend it on a wider grant than you meant. So: set `--max-for` and `--max-uses` as low as your
work needs, sync only what you are willing to grant from afar, and look at `touchenv grant --list` or the access
log when something seems off. More: [security.md](security.md#codes-from-an-authenticator-app).
