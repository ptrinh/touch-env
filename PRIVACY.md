# touchenv privacy policy

Effective 31 December 2026. Applies to touchenv for macOS and for Windows, every version, however it
was installed (GitHub releases, Homebrew, winget, or built from this repository).

touchenv is published by Phil Trinh ("we") as open-source software (see [LICENSE](LICENSE)). Questions:
[open an issue](https://github.com/ptrinh/touch-env/issues), or for anything sensitive, follow
[SECURITY.md](SECURITY.md).

## In short

- touchenv **collects nothing about you and sends nothing to us or to anyone else.** It has no telemetry, analytics,
  crash reporting, advertising, accounts or sign-in, licence check or update check, and it contains no networking
  code. We never receive your secrets, their names, your logs or anything about how you use it.
- Everything touchenv keeps stays **on your own computer**, except secrets you choose to sync with iCloud Keychain
  on a Mac (Apple's service, below).
- What touchenv keeps: the secrets you save (API keys, tokens, passwords, SSH private keys), copies of some of them
  while a grant you approved is on, settings for codes from an authenticator app, and logs of access. All of it is
  described below, with where it is, how it is protected, how long it is kept and how to delete it.

## What touchenv stores, and where

### Your secrets

| | macOS | Windows |
|---|---|---|
| Where | The macOS Keychain, in a keychain access group that only the signed touchenv app can open | `%LOCALAPPDATA%\touchenv\store.json`, readable only by your Windows account |
| Protection | Local secrets: a Data Protection keychain item kept on this Mac only (`WhenUnlockedThisDeviceOnly`), which macOS itself unlocks only after Touch ID or your Mac password. Synced secrets: see [iCloud Keychain](#icloud-keychain-macos-only) | Each secret is encrypted to a store key, whose private half is encrypted to an RSA key held by Windows Hello (in the TPM when the PC has one). Reading one needs Windows Hello: fingerprint, face or PIN |
| Names | Stored with the secret | Stored in the store file, not encrypted |

Secrets are only ever read to give them to a command you approved (`touchenv get`, `touchenv run`) or to sign an
SSH request you approved. With `touchenv run NAME:file`, the command gets a private temporary file (readable only by
you), which touchenv deletes when the command ends.

### Copies held while a grant is on (including grants approved from afar)

To spare you a prompt on every read, you can approve access for a while. These keep a copy of the secrets you named,
and only those:

- **5-minute approvals and timed grants** (macOS and Windows): copies are held **in memory only**, by touchenv's
  background process on a Mac or by the touchenv service on Windows (it runs as its own account,
  `NT SERVICE\touchenv`). They are never written to disk and end at the time or number of uses you chose (24 hours
  at most), when the app you granted quits, when you log out, on `touchenv lock` or **Lock Now**, or when touchenv
  is updated.
- **Standing grants** (macOS only; `touchenv grant --always`): one Keychain item in touchenv's access group holds
  the grant and its copy of the secrets, on this Mac only. It lasts until you revoke it: `touchenv grant --revoke
  PROGRAM`, `touchenv grant --revoke-all` or `touchenv lock --all`.
- **Grants approved with a code from an authenticator app** ("from afar"; `touchenv grant --totp`):
  - The key behind the codes is 20 random bytes. On a Mac it is one Keychain item in touchenv's access group, on
    this Mac only, never synced. On Windows it is in
    `C:\Windows\ServiceProfiles\touchenv\AppData\Local\touchenv\codes.bin`, in the service account's own profile,
    encrypted to that account. Your authenticator app holds the other copy.
  - On Windows, each secret you allow for codes (`touchenv totp allow NAME`) also has a copy in that same file, so
    the service can hand it out with nobody at the PC. On a Mac, codes work only for synced secrets and no extra copy
    is made.
  - The grant a code approves is an ordinary timed grant, held in memory as above.
  - To remove them: `touchenv totp deny NAME` deletes one copy (Windows); `touchenv totp off` deletes the key and
    every copy; `touchenv service uninstall` removes the service and its file (Windows).

### Access history (audit log)

- **macOS:** every read attempt, grant, revocation, `set`, `rm`, `export`, `import` and change to codes is logged
  in monthly files, `~/Library/Logs/touchenv-access-YYYY-MM.log` (readable only by you). A line holds the time, the
  secret names, which app and program asked, the reason it gave and the outcome. **Never a secret's value, any part
  of one or its length, and never a password or a code.** Entries are kept for **two years** and then deleted
  automatically; all files together are capped at 64 MB. See [docs/access-log.md](docs/access-log.md).
- **SSH agent log** (macOS `~/Library/Logs/touchenv-ssh-agent.log`, Windows
  `%LOCALAPPDATA%\touchenv\ssh-agent.log`): refusals and the signatures made under a grant, with the time, the key's
  name and the program that asked. At about 256 KB the file is renamed to `.old` (replacing the previous one), so
  at most about 512 KB is kept.
- You can read the access log with `touchenv log` and delete any of these files at any time.

### Other settings

On a Mac, a count of wrong passwords or codes (no password or code itself) is kept in a Keychain item in touchenv's
access group, to slow down guessing.

## iCloud Keychain (macOS only)

Only if you choose it for a secret (`touchenv set --sync`, `touchenv ssh add --sync`), macOS syncs that secret through
**iCloud Keychain** to your other Apple devices signed in to your Apple Account. touchenv does not talk to iCloud
itself: macOS does, and Apple's [Privacy Policy](https://www.apple.com/legal/privacy/) and
[iCloud security overview](https://support.apple.com/102651) apply. Apple describes iCloud Keychain as end-to-end
encrypted. Synced secrets can't carry macOS's own Touch ID lock, so touchenv asks for Touch ID itself before every
read; see [docs/security.md](docs/security.md). Saving a synced secret again without `--sync` (`touchenv set NAME`) moves it back to
this Mac only; `touchenv rm NAME` deletes it everywhere. Windows has no syncing: secrets stay on the PC.

## Moving secrets to a new computer

`touchenv export` writes the secrets you choose to a file encrypted to a one-time key made by `touchenv import
--begin` on the new Mac; it opens only there, once, within an hour. touchenv does not send this file anywhere: you
move it yourself, and should delete it afterwards. See [docs/new-mac.md](docs/new-mac.md).

## Sharing and transmission

touchenv shares nothing with us or with third parties, and sends nothing over the network. What a command does with
a secret you give it (for example, a deploy tool sending an API key to its own service) is up to that command and
the service it talks to, not touchenv.

Downloading or updating touchenv goes through the service you choose (GitHub, Homebrew, winget), whose own privacy
policies apply. The optional sponsor link (Ko-fi) is a website outside touchenv.

## Deleting your data

- **One secret:** `touchenv rm NAME`.
- **Grants:** `touchenv lock` (5-minute approvals and timed grants), `touchenv lock --all` (standing ones too).
- **Codes from an authenticator app:** `touchenv totp off`.
- **Logs:** delete the files listed above.
- **Everything, macOS:** `touchenv rm` each secret (`touchenv ls` lists them), `touchenv totp off`, `touchenv lock
  --all`, delete the log files, then remove the app (`brew uninstall --cask touchenv`, or delete `touchenv.app`).
  Removing the app alone does not delete Keychain items.
- **Everything, Windows:** `touchenv service uninstall` if you installed the service, `touchenv ssh agent uninstall`
  if you installed the SSH agent, then delete `%LOCALAPPDATA%\touchenv` and the program
  (`winget uninstall ptrinh.touchenv`, or delete `touchenv.exe`).

## Children

touchenv is a developer tool. It is not directed at children and collects no personal information from anyone.

## Changes

Changes to this policy are made in this file, with its history in this repository, and the effective date above
is updated. If touchenv ever starts to send or collect any data, this policy will say so before that version is
released.
