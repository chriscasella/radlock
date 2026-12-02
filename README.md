<p align="center">
  <img src="assets/icon.png" width="96" alt="Radlock icon">
</p>

<h1 align="center">Radlock</h1>

<p align="center">
  <b>A padlock for your files.</b><br>
  Password-protect your files and folders on Windows, right from Explorer.<br>
  Local only. No accounts, no cloud, no telemetry.
</p>

<p align="center">
  <a href="https://github.com/chriscasella/radlock/releases/latest"><img src="https://img.shields.io/github/v/release/chriscasella/radlock?label=release&color=8b5cf6" alt="Latest release"></a>
  <a href="https://github.com/chriscasella/radlock/actions/workflows/ci.yml"><img src="https://github.com/chriscasella/radlock/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22d3ee" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6?logo=windows&logoColor=white" alt="Platform: Windows 10 and 11">
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/rust-1.85%2B-orange?logo=rust" alt="Rust 1.85 or newer"></a>
</p>

---

Radlock turns any file or folder into a single encrypted `.radlock` file that can only
be opened with your password. Right-click to encrypt, double-click to decrypt. It's
written in Rust and uses modern, well-reviewed cryptography (XChaCha20-Poly1305 and
Argon2id).

> **Why "Radlock"?** The name is **R**ust + p**adlock**. Rust isn't just an
> implementation detail here. It's a big part of why Radlock can be trusted with your
> files:
>
> - **Memory safety.** Rust prevents whole classes of bugs, like buffer overflows and
>   use-after-free, that have caused serious vulnerabilities in security tools written
>   in C and C++.
> - **Proven cryptography.** Encryption and key derivation come from the
>   [RustCrypto](https://github.com/RustCrypto) libraries, not home-grown code.
> - **Secrets don't linger.** Your password and the encryption key are wiped from memory
>   as soon as they're no longer needed ([`zeroize`](https://crates.io/crates/zeroize)).
> - **One small, fast program.** No runtime or garbage collector to install, so it
>   streams huge files with low, constant memory use.

<p align="center">
  <img src="assets/radlock-file-128.png" width="64" alt=".radlock icon for an encrypted file">
  &nbsp;&nbsp;
  <img src="assets/radlock-folder-128.png" width="64" alt=".radlock icon for an encrypted folder"><br>
  <sub>What encrypted files and folders look like in Explorer</sub>
</p>

## Contents

- [Features](#features)
- [Installation](#installation)
- [Using Radlock in Explorer](#using-radlock-in-explorer)
- [Using the command line](#using-the-command-line)
- [Use with AI assistants](#use-with-ai-assistants)
- [Security](#security)
- [Troubleshooting & FAQ](#troubleshooting--faq)
- [Uninstalling](#uninstalling)
- [For developers](#for-developers)
- [License](#license)

## Features

- **Encrypt files and whole folders.** A folder becomes one `.radlock` file, which hides
  the file names, sizes, and folder structure, not just the contents.
- **Explorer integration.** Right-click → *Encrypt with Radlock*. Double-click a
  `.radlock` file to decrypt it. On Windows 11 it's on the main right-click menu.
- **Several files at once.** Select a bunch of files and folders and encrypt them in
  one window, each separately or combined into a single `.radlock`.
- **Unlocked folder sessions.** Decrypt a folder, work on your files, then click
  **Close and Encrypt** to lock it back up with the same password and keyfile. Radlock warns
  you if any files are still open in another program first, and locks it again by itself
  when you lock your PC or it goes to sleep.
- **Optional keyfile.** Pair the password with any file (a photo, a document, a file
  on a USB stick) so that both are needed to decrypt: two-factor file encryption.
- **Optional recovery data.** About 6% extra lets Radlock repair small damage, like a
  few bad sectors on a USB stick or an old disc, and keeps a backup copy of the file's
  header. Repaired data is checked exactly like undamaged data.
- **Instant password changes.** Changing a password (or adding or removing a keyfile)
  rewrites only the file's small header, so it takes a moment even for a 20 GB file.
- **Optional "delete original".** The original is removed only after the encrypted
  copy has been written *and* verified to decrypt correctly, and it's overwritten
  before it's deleted.
- **Tamper detection.** If an encrypted file is modified, truncated, or corrupted in any
  way, decryption fails instead of handing you damaged data (unless it has recovery data
  and the damage is small enough to repair).
- **Safe with files from others.** Decrypting never writes outside the destination
  folder, and links or Windows device names hidden in an archive are refused.
- **Never leaves half-finished files.** Output is written to a temporary file and only
  put in place once everything succeeds.
- **Fast and memory-friendly.** Files are streamed in chunks, so a 50 GB file uses
  the same small amount of memory as a 5 KB one.
- **Smaller files, automatically.** Documents and text are compressed before they're
  encrypted, often to a fraction of their size. Photos, video and zip files, which
  don't shrink, are left as they are. There's nothing to set.
- **Command-line tool included** for scripting and power users.
- **Works with AI assistants.** Claude and other MCP clients can encrypt, decrypt and
  check files for you, while you type the password in Radlock's own window. The
  assistant never sees it.

## Installation

### Download (recommended)

1. Go to the [**latest release**](https://github.com/chriscasella/radlock/releases/latest)
   and download `radlock-vX.Y.Z-windows-x64.zip`.
2. Extract the zip.
3. Double-click **radlock-gui.exe** and click **Install**.

That's it. Radlock installs for your account only. You can delete the downloaded
files afterwards.

> **Windows 11:** during install, Windows asks once for administrator approval
> (a prompt for **CertUtil**, from Microsoft). Approve it and **Encrypt with Radlock**
> appears directly on the right-click menu. Decline it and everything still works, but
> the entries are under **Show more options** (or **Shift**+right-click). See
> [Why the approval prompt?](#troubleshooting--faq)

> **"Windows protected your PC"?** Click **More info** and then **Run anyway**.
> Radlock isn't code-signed yet, so Windows SmartScreen doesn't recognise it. Each
> release includes a `.sha256` file if you want to check that your download is intact.

### Build from source

Building it yourself takes a few minutes, and you need Rust installed.

#### 1. Install Rust

Download and run **rustup** from <https://rustup.rs>. On Windows it will offer to install
the Visual Studio C++ Build Tools if you don't have them. Accept that, as Rust needs
them. Rust **1.85 or newer** is required. If you already have Rust, run `rustup update`.

#### 2. Build Radlock

Download or clone this repository, open a terminal in its folder, and run:

```powershell
cargo build --release
```

This creates these in `target\release\`:

| File | What it is |
|------|------------|
| `radlock.exe` | Command-line tool |
| `radlock-gui.exe` | The password window used by Explorer |
| `radlock_shell.dll` | Windows 11 right-click menu entry (see below) |

#### 3. Add it to Explorer (Windows)

```powershell
.\target\release\radlock.exe install-menu
```

This:

- copies the programs to `%LOCALAPPDATA%\Programs\Radlock`
- adds **Encrypt with Radlock** to the right-click menu for files and folders
- adds **Decrypt with Radlock** for `.radlock` files and makes double-click open them
- gives `.radlock` files their own icon, with a folder version for encrypted folders

It only touches your own user account, apart from the one optional approval prompt on
Windows 11 [explained below](#troubleshooting--faq). It can
be fully undone with [`uninstall-menu`](#uninstalling).

> **Updating:** after pulling new changes, run `cargo build --release` and then
> `install-menu` again to copy the new version into place.

## Using Radlock in Explorer

> **Windows 11:** if you approved the prompt during install, Radlock's entries are on
> the main right-click menu. Otherwise choose **Show more options**, or hold **Shift**
> while right-clicking.

### Encrypt a file or folder

1. Right-click the file or folder → **Encrypt with Radlock**.
2. Enter a password twice. Click **Show** if you want to see what you're typing. The
   strength bar is a rough guide: longer is better. Or click **Suggest** for a random
   six-word passphrase (about 77 bits, e.g. `impart-stuffy-exit-petty-amaze-expiring`),
   and save it in your password manager before encrypting.
3. Optionally tick **Delete the original after encrypting**. Under **More options**:
   - tick **Also require a keyfile** and choose a file (see [Keyfiles](#keyfiles));
   - tick **Add recovery data** for files you're archiving on less reliable storage
     (see [Recovery data](#recovery-data)).

   When More options is closed, it lists whichever of these are switched on.
4. Click **Encrypt**.

You'll get `report.pdf.radlock` next to `report.pdf`, or `Photos.radlock` next to the
`Photos` folder.

> ⚠️ **There is no password recovery.** If you forget the password, the data cannot
> be recovered by anyone, including you. Use a password manager.

<p align="center">
  <img src="assets/screenshot-encrypt.png" width="462" alt="The Radlock Encrypt window">
</p>

### Decrypt

Double-click the `.radlock` file (or right-click → **Decrypt with Radlock**), enter
the password, and click **Decrypt**. The original file or folder reappears next to it.
If the file was encrypted with a keyfile, the window asks for that too.

- If a folder with the same name already exists (for example, the original you didn't
  delete), Radlock decrypts to `Photos (2)` instead and says so before you start. It
  never replaces an existing folder.
- If the file has recovery data and was damaged, Radlock repairs what it can and tells
  you. Consider encrypting it again onto healthy storage.
- To check a file without decrypting it, enter the password and click **Test file**. It
  confirms the password is right and every part of the file is intact, and writes
  nothing.

<p align="center">
  <img src="assets/screenshot-decrypt.png" width="462" alt="The Radlock Decrypt window">
</p>

### Several files at once

Select several files or folders in Explorer and choose **Encrypt with Radlock**: one
window opens for all of them (up to 100), and you choose:

- **Encrypt each item separately**, giving one `.radlock` per item with the same
  password, or
- **Combine into one .radlock**: name it, and it decrypts to a folder of that name
  holding everything.

Selecting several `.radlock` files and choosing **Decrypt with Radlock** decrypts them
all with one password. If some need a keyfile, the window asks for it and uses it only
on those.

Afterwards the window lists each item with its result. One failure (a wrong password,
a file in use) doesn't stop the others.

When decrypting several files, **Test all** checks every one instead of decrypting them,
which is a quick way to make sure a backup drive is still readable.

> This applies to Radlock's entry on the Windows 11 main menu. In the classic "Show
> more options" menu, Windows opens one window per item.

### Unlocked folder sessions

When you decrypt a **folder**, the window stays open and the folder opens in Explorer:

<p align="center">
  <img src="assets/screenshot-decrypted-folder.png" width="462" alt="The Radlock window for an unlocked folder, with Close and Encrypt and Open folder buttons">
</p>

Edit, add, or delete files as you like. When you're done, click **Close and Encrypt**:

- If any file is still open in another program (say, a document in Word), the window
  flashes an error listing those files. Close them and click again.
- Otherwise your changes are encrypted back into `Photos.radlock` with the same password
  (and keyfile),
  the new file is verified, and the decrypted folder is overwritten and deleted.

**It locks again when you lock your PC.** If you lock Windows (Win+L) or it goes to
sleep while the folder is unlocked, Radlock runs Close and Encrypt for you. If a file is
still open in another program, nothing is changed: Radlock tries again every 30 seconds
while the PC stays locked, and when you come back the window is on top, listing the files
to close. Windows gives programs only a moment before sleeping, so a big folder may finish
encrypting just after the PC wakes up.

If you close the window while the folder is unlocked, Radlock asks whether to
**Close and Encrypt**, **Leave decrypted**, or go **Back**. It won't silently leave your
files exposed.

> **Save your work first.** Some editors (Notepad, VS Code, most text editors) don't
> keep files open, so Radlock can't tell if you have unsaved changes in them.
> Only what's saved to disk gets encrypted.

### Keyfiles

A keyfile is any file you choose: a photo, a document, a random file on a USB stick.
When you tick **Also require a keyfile**, decrypting needs **both** the password and
that exact file. Someone who learns your password still can't open the file without the
keyfile, and the reverse is also true.

- Radlock reads the keyfile's contents. Its name and location don't matter, so you can
  move or rename it.
- **It must stay byte-for-byte identical.** If the keyfile is lost, edited, or
  re-saved (some photo apps rewrite files), the encrypted file can't be opened. Keep a
  backup copy of the keyfile somewhere safe.
- Choose it with **Browse…**, or drag it onto the window.

### Changing a password

Open a `.radlock` file and click **Change this file's password…**. Enter the current
password (and keyfile, if it has one), then the new password. You can also add a
keyfile, swap it for a different one, or stop using one.

Only the file's header is rewritten, so this is instant whatever the file's size. If
the computer crashes halfway, the old password keeps working.

> Files made with Radlock 0.1 or 0.2 can still be decrypted, but their password can't
> be changed this way. Decrypt them and encrypt them again first.

### Recovery data

Tick **Add recovery data** when encrypting (or use `--recovery`) and the file gets
about 6% extra: Reed-Solomon parity data plus a backup copy of its header.

- **What it repairs:** a few bad sectors on a USB stick or an old disc, or a flipped
  bit in a cloud copy. Up to 4 damaged 64 KB blocks in every 4 MB of data, and a damaged
  header, are repaired automatically when decrypting.
- **Repairs are checked:** repaired data goes through exactly the same authentication
  as undamaged data, so a repair can never give you wrong contents.
- **When to use it:** for long-term archives and removable media. It isn't a backup: a
  lost or heavily damaged file still can't be recovered. Keep copies of anything
  important.
- **Compatibility:** Radlock 0.3 and earlier can't open files with recovery data.
- **Close and Encrypt** keeps the setting the file already had.

The technical details are under [Recovery data layout](#recovery-data-layout).

### Window options

| Option | What it does |
|--------|--------------|
| Show / Hide | Reveals or hides what you've typed |
| Replace it | Shown only when the output already exists: replace that file. Existing *folders* are never replaced; a decrypted folder gets a free name like `Photos (2)` instead. |
| More options | (Encrypt window) Holds the keyfile and recovery data options. When closed, it lists the ones that are on. |
| Delete the original after encrypting | Remove the original after the encrypted copy is verified. It's overwritten first, then deleted, skipping the Recycle Bin. |
| Also require a keyfile | Decrypting will need this exact file as well as the password. See [Keyfiles](#keyfiles). |
| Add recovery data | About 6% larger; small damage can be repaired when decrypting. See [Recovery data](#recovery-data). |
| Change this file's password… | (Decrypt window) Change the password or keyfile without re-encrypting. |
| Test file | (Decrypt window) Check the password and that the file is intact, without writing anything. |

Keyboard: **Enter** moves to the next field or submits; **Esc** cancels.

## Using the command line

The command-line tool works the same way and always asks for the password at a hidden
prompt (it never accepts the password as an argument, which would leak it into your
shell history).

```text
radlock encrypt <file-or-folder> [-o <output>] [--force] [--delete-original] [--keyfile <file>] [--recovery]
radlock decrypt <file.radlock>       [-o <output>] [--force] [--keyfile <file>]
radlock change-password <file.radlock> [--keyfile <current>] [--new-keyfile <file> | --remove-keyfile]
radlock verify <file.radlock>        [--keyfile <file>]
radlock passphrase [--words N]       # print a random passphrase (default 6 words)
radlock mcp                      # MCP server for AI assistants (see below)
radlock install-menu             # Windows: add Explorer integration
radlock uninstall-menu           # Windows: remove it
```

Examples:

```powershell
# Encrypt a file -> taxes-2025.pdf.radlock
radlock encrypt taxes-2025.pdf

# Encrypt a folder and remove the original once verified
radlock encrypt .\Journal --delete-original

# Decrypt to a specific location
radlock decrypt Journal.radlock -o D:\Restore\Journal

# Require a keyfile on a USB stick as well as the password
radlock encrypt taxes-2025.pdf --keyfile E:\keys\photo.jpg
radlock decrypt taxes-2025.pdf.radlock --keyfile E:\keys\photo.jpg

# Change the password (the keyfile, if any, is kept unless you say otherwise)
radlock change-password taxes-2025.pdf.radlock --keyfile E:\keys\photo.jpg

# Check a file opens and is intact, without writing anything
radlock verify Journal.radlock

# Get a random passphrase to use as the password
radlock passphrase
```

| Flag | Meaning |
|------|---------|
| `-o`, `--output` | Where to write. Default: add `.radlock` when encrypting, remove it when decrypting. |
| `-f`, `--force` | Overwrite an existing output file. |
| `--delete-original` | Overwrite and delete the original after the encrypted copy is written and verified. |
| `--keyfile` | Also require this file (encrypt), or supply it (decrypt / change-password). |
| `--recovery` | Add recovery data when encrypting (about 6% larger). |
| `--no-compress` | Don't compress when encrypting (by default Radlock compresses when it helps). |
| `--new-keyfile`, `--remove-keyfile` | `change-password` only: switch to a different keyfile, or stop using one. |

Run `radlock --help` or `radlock <command> --help` for details.

> The examples assume `radlock` is on your `PATH`. `install-menu` puts it in
> `%LOCALAPPDATA%\Programs\Radlock`; add that folder to your `PATH`, or run
> `cargo install --path .` to install it into Cargo's bin folder, or use the full path.

## Use with AI assistants

Claude and other AI assistants that support MCP (the
[Model Context Protocol](https://modelcontextprotocol.io)) can encrypt, decrypt and check
files for you. Ask in plain words: "encrypt everything in my Taxes\2025 folder", "is my
backup of Photos.radlock still good?".

**Your password never goes through the assistant.** When one is needed, Radlock's own
window opens on your screen with the files filled in, and you type the password there.
The assistant is only told the result: where a file was saved, that it checks out, or
that you cancelled. Nothing is encrypted or decrypted until you click the button, and
choices like deleting the original stay with you in the window.

### What the assistant can do

| Ask for | What happens | Window? |
|---------|--------------|---------|
| What a `.radlock` file holds | Radlock reads the file's header: file or folder, size, whether it's compressed, has recovery data or needs a keyfile. No password needed. | No |
| A check that a file is intact | You type the password and click **Test**. Nothing is written to disk. Good for checking backups. | Yes |
| Encrypting files or folders | The usual encrypt window, with everything you named in it. | Yes |
| Decrypting a `.radlock` file | The usual decrypt window. A folder opens unlocked as usual, and the assistant carries on while you work in it. Click **Close and Encrypt** when you're done. | Yes |

### Set it up

**1. Install Radlock** the normal way (see [Installation](#installation)). The assistant
uses the installed copy in `%LOCALAPPDATA%\Programs\Radlock`.

**2. Connect your assistant.**

<details open>
<summary><b>Claude Desktop</b></summary>

1. In Claude Desktop, open **Settings → Developer** and click **Edit Config**. This takes
   you to `claude_desktop_config.json`; open it in Notepad if it isn't open already.
2. Add the `radlock` entry, with your Windows user name in place of `YOUR-NAME`. If the
   file already has an `"mcpServers"` section, put the `"radlock"` part inside it.

   ```json
   {
     "mcpServers": {
       "radlock": {
         "command": "C:\\Users\\YOUR-NAME\\AppData\\Local\\Programs\\Radlock\\radlock.exe",
         "args": ["mcp"]
       }
     }
   }
   ```

   Not sure of your user name? Paste `%LOCALAPPDATA%\Programs\Radlock` into Explorer's
   address bar; the path it opens shows it. Keep the double backslashes (`\\`).
3. Save the file, quit Claude Desktop completely (right-click its icon in the taskbar
   notification area and choose **Quit**), and open it again. Radlock should be listed
   under the tools button in a new chat.

</details>

<details open>
<summary><b>Claude Code</b></summary>

Run this once in PowerShell. It works in every project from then on:

```powershell
claude mcp add --scope user radlock -- "$env:LOCALAPPDATA\Programs\Radlock\radlock.exe" mcp
```

In a new Claude Code session, `/mcp` should list `radlock`. If PowerShell says `claude`
isn't recognized, the Claude Code command-line tool isn't on your `PATH`. With the
standard installer it's in `%USERPROFILE%\.local\bin`, so run
`& "$env:USERPROFILE\.local\bin\claude.exe" mcp add ...` with the rest as above.

</details>

<details>
<summary><b>Other MCP clients</b></summary>

Add a local (stdio) server that runs
`%LOCALAPPDATA%\Programs\Radlock\radlock.exe` with the single argument `mcp`. The server
offers the tools `inspect`, `verify`, `encrypt` and `decrypt`; none of them has a
password or keyfile field.

</details>

**3. Ask.** For example:

- "Encrypt everything in my Taxes\2025 folder."
- "Is D:\Backup\Photos.radlock still good?"
- "Decrypt Journal.radlock on my desktop."
- "Which of the .radlock files in Documents need a keyfile?"

### Good to know

- **The window might open behind your other apps.** If nothing seems to happen, look for
  Radlock flashing in the taskbar. The assistant waits until you finish or close the
  window.
- **Closing the window means no.** The assistant is told you cancelled, and nothing is
  changed.
- **A wrong password** can be retried in the window. If you give up and close it, the
  assistant is told why the last try failed (for example, "wrong password").
- **It only works on the PC you're sitting at,** because someone has to type the password
  in the window. It can't be used by an assistant running on a server.
- **To remove it:** delete the `radlock` entry from Claude Desktop's config, or run
  `claude mcp remove --scope user radlock`.

## Security

### What Radlock protects against

- **Someone getting your files**: a lost laptop, a stolen USB stick, a cloud folder,
  a shared computer. Without the password, a `.radlock` file reveals nothing but its
  approximate size.
- **Tampering and corruption**: any change to an encrypted file, including cutting off
  the end or rearranging pieces of it, is detected and decryption refuses to continue.
- **Password guessing**: passwords are processed with Argon2id (64 MiB of memory and
  3 passes per guess), which makes large-scale guessing slow and expensive,
  especially on GPUs. A [keyfile](#keyfiles) adds a second factor.
- **Small storage damage**, for files saved with [recovery data](#recovery-data).
- **Booby-trapped archives**: a `.radlock` you received from someone else can't write
  outside the folder it's decrypted into, or plant links or Windows device files.

### What it does *not* protect against

- **A weak password.** No encryption can save a guessable password. Use something long
  and unique; Radlock warns you below 12 characters.
- **Hiding how compressible the contents are.** A compressed file's encrypted size
  depends on its contents (that's what compression does). For files at rest that's
  harmless; if it matters to you, use `--no-compress`.
- **Malware or someone with access to your unlocked computer.** While a folder is
  decrypted, its files are ordinary files on disk. Locking your PC locks the folder
  again, but only while the Radlock window is still open.
- **Every leftover copy.** When Radlock deletes an original (or an unlocked folder), it
  overwrites each file with random data first. On hard drives and most USB sticks that
  erases it. But SSDs move data around internally, cloud folders (OneDrive, Dropbox)
  keep earlier versions, and backups and shadow copies have their own copies, so old
  data can survive there; the window tells you when you're on an SSD or in a cloud
  folder. Files with other hard links are deleted without being overwritten, so the
  other names keep their data. For the strongest protection, create sensitive files
  inside an encrypted folder session from the start, or use full-disk encryption
  (BitLocker) as well.
- **Forgetting your password.** There is no backdoor and no recovery.

### Under the hood

| | |
|---|---|
| Encryption | XChaCha20-Poly1305 (authenticated encryption) |
| Streaming | STREAM construction, 64 KiB chunks. Each chunk is individually authenticated, and its position and a "last chunk" flag are bound into the nonce, so reordering, dropping, or truncating chunks is detected. |
| Keys | Envelope encryption: a random 256-bit data key encrypts the contents; the password-derived key only wraps (encrypts) that data key in the header |
| Key derivation | Argon2id, 64 MiB memory, 3 iterations, 4 lanes, random 16-byte salt |
| Keyfile | Hashed with BLAKE3 and fed to Argon2id as its secret input, so the password and keyfile are both required and neither can be attacked alone |
| Header | Every byte is authenticated: the fixed part by every chunk, each key slot by its own wrapping. Parameters are range-checked before use, so a malicious file can't make the app allocate huge amounts of memory. |
| Randomness | Operating system CSPRNG |
| Compression | zstd level 3, before encrypting, when a sample of the first 1 MiB shrinks by at least 5%. Recorded in an authenticated header flag. The decoder accepts windows up to 8 MiB, so a crafted file can't make it allocate more. |
| Folders | Packed into a tar archive, then encrypted as one stream. Unpacking is strict, because a `.radlock` may come from someone else: only plain files and folders are extracted. Links, devices, `..` or absolute paths, and (on Windows) alternate data streams, reserved names like `CON` or `nul.txt`, and other names Windows treats specially are refused, and nothing is extracted. Folders containing symbolic links or junctions aren't encrypted. |
| Secrets in memory | Password and key are wiped from memory when no longer needed (best effort) |

### File format

A `.radlock` file is a header followed by encrypted chunks. This describes format
**version 2**, written by Radlock 0.3 and later. Version 1 files (Radlock 0.1–0.2) can
still be decrypted; see [Version 1](#version-1-read-only) below.

**Envelope encryption.** The contents are encrypted with a random 32-byte *data key*.
The header holds one or more *key slots*, each storing that data key encrypted
("wrapped") under a key derived from a password (and optional keyfile). Changing a
password rewrites one slot and nothing else. More slots can hold extra ways to unlock
the same file (a recovery key, say) without changing the format.

**Header** (all integers little-endian):

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| 0 | 4 | Magic | `RDLK` |
| 4 | 1 | Format version | `2` |
| 5 | 1 | Algorithm ID | `1` = XChaCha20-Poly1305, STREAM-BE32; `2` = the same plus [recovery data](#recovery-data-layout) |
| 6 | 1 | Payload kind | `0` = single file, `1` = tar archive of a folder |
| 7 | 1 | Feature flags | bit 0 = payload is zstd-compressed; any other set bit means a feature from a later version |
| 8 | 4 | Chunk size (plaintext bytes) | u32 |
| 12 | 19 | Nonce prefix | random; STREAM appends a 4-byte counter and a 1-byte "last" flag |
| 31 | 1 | Key slot count | 1–8 |
| 32 | 104 × count | Key slots | see below |

Bytes 0–30 are the **fixed part**. A file with one slot has a 136-byte header.

**Key slot** (104 bytes):

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| 0 | 1 | Slot type | `1` = password, `2` = password + keyfile; see below for other values |
| 1 | 3 | Reserved | must be `0` |
| 4 | 4 | Argon2 memory cost (KiB) | u32 |
| 8 | 4 | Argon2 iterations | u32 |
| 12 | 4 | Argon2 parallelism | u32 |
| 16 | 16 | Salt | random |
| 32 | 24 | Wrap nonce | random |
| 56 | 48 | Wrapped data key | 32-byte key + 16-byte Poly1305 tag |

The layout above is for slot types 1 and 2. Other slot types are reserved for later
versions: Radlock skips them when unlocking and keeps them unchanged when changing a
password, so a file still opens with any password slot it has. Type `0` is invalid.

**Unlocking a slot.**

```text
keyfile hash = BLAKE3 derive_key("radlock 2026 keyfile v1", keyfile contents)
KEK          = Argon2id(password, salt, secret = keyfile hash)   // secret only for type 2
data key     = XChaCha20-Poly1305-open(KEK, wrap nonce, wrapped data key,
                                       associated data = fixed part || slot bytes 0–55)
```

**What's authenticated.** Every body chunk uses the 31-byte fixed part as associated
data, so changing anything in it breaks every chunk. Each slot's wrapping covers the
fixed part and the slot's own bytes, so editing a slot (or copying one in from another
file) fails to unwrap. The slot count isn't covered by either, but changing it only
makes the header unreadable or shifts where the body starts, which breaks
authentication.

**Body.** A sequence of ciphertext chunks, each `chunk_size + 16` bytes (16 = Poly1305
tag), except the final chunk, which holds `0..=chunk_size` plaintext bytes + 16. The
final chunk is always present, even for an empty input, and is sealed with the STREAM
"last" flag. Nonces are derived, never stored.

**Compression.** If flag bit 0 is set, the plaintext (the file's contents, or the tar
archive of a folder) is a zstd stream, decompressed after decryption. The flag is in
the fixed part, so removing or adding it breaks authentication.

**Changing a password** rewrites only the matching slot, which is the same size, so
the header is overwritten in place. The old header is first saved to
`<file>.radlock-rekey`. If the change is interrupted, the next open restores it.

**Limits checked before running Argon2** (so a crafted file can't exhaust memory or
CPU):

| Parameter | Allowed range |
|-----------|---------------|
| Memory | 8 KiB – 2 GiB |
| Iterations | 1 – 64 |
| Parallelism | 1 – 64 |
| Chunk size | 1 KiB – 16 MiB |
| Key slots | 1 – 8 |
| Chunk size with recovery data | must be even |

Defaults when encrypting: 64 MiB memory, 3 iterations, 4 lanes, 64 KiB chunks.

#### Recovery data layout

Files with algorithm ID `2` add Reed-Solomon parity and a copy of the header:

```text
[header][group][group]...[last group][header copy][u32 header length]["RDLKCOPY"]
group = up to 64 data chunks, then 4 parity shards
```

- **Shards:** every shard is `chunk_size + 16` bytes. Parity is computed over the
  *encrypted* chunks with `reed-solomon-simd`, so it reveals nothing about the contents.
- **Padding:** parity is always computed as if a group had 64 chunks. The final chunk is
  zero-padded, and a short last group is completed with all-zero shards. None of that
  padding is stored.
- **Repairing:** damage identifies itself, because each chunk has its own
  authentication tag. An unreadable or failing chunk becomes a known "missing" shard,
  and up to 4 missing shards per group (data or parity) are rebuilt.
  - A rebuilt chunk must still authenticate at its own position, so a repair can never
    produce wrong data.
  - Parity shards carry no tag, so combinations of the available parity are tried until
    the rebuilt chunks authenticate.
- **Header copy:** if the header at the start can't be read or unlocked, the copy at the
  end is used. The copy's position comes from the header length, or from the length
  stored before the `RDLKCOPY` marker when the first header is unreadable. A password
  change rewrites both copies.
- **Limits:** about 6.3% extra size. It covers 4 bad chunks per 4 MB of data; more
  damage than that in one group can't be repaired. Truncation, appended data and
  reordered groups are still detected.

Radlock 0.3 reports "unsupported algorithm id 2" for these files rather than misreading
them.

#### Version 1 (read-only)

Radlock 0.1–0.2 wrote a 59-byte header and derived the body key straight from the
password, with no key slots. Version 1 files are decrypted as before but never
written. Their password can't be changed in place; decrypt and re-encrypt instead.

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | Magic `RDLK` |
| 4 | 1 | Format version `1` |
| 5 | 1 | Algorithm ID `1` |
| 6 | 1 | Payload kind |
| 7 | 1 | Reserved `0` |
| 8 | 12 | Argon2 memory / iterations / parallelism (u32 each) |
| 20 | 4 | Chunk size |
| 24 | 16 | Salt |
| 40 | 19 | Nonce prefix |

Body key = Argon2id(password, salt). Every chunk uses the full 59-byte header as
associated data.

**Versioning.** Any incompatible change bumps the format version byte, and a new cipher
gets a new algorithm ID. Decryptors reject unknown versions and IDs with a clear error.
New optional features use a feature flag (refused by older versions with "update
Radlock") or a new key slot type (skipped by older versions).

> **Honest disclaimer:** Radlock is built on well-established, audited Rust
> cryptography libraries ([RustCrypto](https://github.com/RustCrypto)), but
> Radlock itself has **not** been independently audited. For high-stakes use,
> consider an established tool such as [age](https://github.com/FiloSottile/age).
> Always keep backups of anything important.

## Troubleshooting & FAQ

**I don't see "Encrypt with Radlock" when I right-click.**
On Windows 11, choose **Show more options** or Shift+right-click. If it's still
missing, run `radlock install-menu` again. To move it onto the main menu, run
`install-menu` again and approve the prompt.

**Why does install ask for administrator approval?**
Windows 11 only puts an app's commands on the main right-click menu if they come from
a *signed* app package, and only trusts a package's certificate when it's trusted
for the whole PC. Radlock doesn't have a commercial code-signing certificate, so the
installer makes a single-use one on your PC, signs a tiny package with it (just a
manifest pointing at `radlock_shell.dll`), and **deletes the certificate's private key
straight away**. The prompt is Windows' own `certutil` adding that now-keyless
certificate to *Trusted People*. Because nobody holds the key, the certificate can't
be used to sign anything else.

Updates don't ask again unless the package itself changed. Uninstalling asks once more,
to remove the certificate; if you decline, it stays behind but can't be used for
anything. Declining at install is fine too: you just get the classic menu.

**`.radlock` files still have a blank or old icon.**
Windows caches icons. Close and reopen the Explorer window; if that doesn't help,
restart Explorer (Task Manager → Windows Explorer → Restart) or sign out and back in.

**Double-clicking a `.radlock` file opens a different program.**
You (or another app) chose a default with *Open with → Always*. Windows lets only you
change that: right-click the file → **Open with** → **Choose another app** →
*Radlock*, and tick *Always*.

**"Wrong password or keyfile, or the file is corrupted"**
Either the password (or keyfile) is wrong, or the file has been damaged or modified.
Radlock can't tell these apart by design (telling them apart would help attackers).
Nothing is written when this happens.

**"This file needs a keyfile" / "This file doesn't use a keyfile"**
The file was encrypted with a keyfile and you didn't give one, or the other way
round. Radlock checks this before trying the password, so it's quick.

**"The file is damaged beyond what its recovery data can repair"**
The file has recovery data, but more of it is damaged than the recovery data can
rebuild (over 4 blocks in one 4 MB stretch, or both copies of the header). If you have
another copy of the file, use that.

**"Unsupported algorithm id 2"**
The file was saved with recovery data by Radlock 0.4 or newer, and you're using an
older version. [Update Radlock](https://github.com/chriscasella/radlock/releases/latest).

**"Invalid header: reserved byte is not zero" or "update Radlock to open it"**
The file uses a feature from a newer version of Radlock, such as compression (added in
0.5). [Update Radlock](https://github.com/chriscasella/radlock/releases/latest).

**"Output already exists"**
There's already a file where Radlock wants to write, often the original sitting next
to the `.radlock`. Tick **Replace it** (shown under the password), move the existing
file, or pick a different output with `-o`. In the window, an existing *folder* is
never replaced: Radlock picks a free name like `Photos (2)` instead. On the command
line, choose another location with `-o`.

**"Close these files first" / "The folder is still in use"**
Another program has a file in that folder open, or a terminal's current directory is
inside it. Close it and try again. Nothing was changed.

**How do I check that a backup is still good?**
Select the `.radlock` files, choose **Decrypt with Radlock**, enter the password and
click **Test all** (or **Test file** for a single file). On the command line, use
`radlock verify`. Nothing is written. For files with recovery data, it also tells you
about damage that decrypting would repair.

**Can I open `.radlock` files on another computer?**
Yes. Install Radlock there (or just run the downloaded `radlock.exe`) and decrypt.
The file contains everything needed except your password and keyfile.

**Does it work on macOS or Linux?**
The command-line tool and the file format are cross-platform, but Radlock is
developed and tested on Windows. Explorer integration is Windows-only.

**Can I encrypt several files at once?**
Yes: select them all and choose **Encrypt with Radlock**. See
[Several files at once](#several-files-at-once). (In the classic "Show more options"
menu, Windows still opens one window per file.)

## Uninstalling

Double-click **radlock-gui.exe** (from the download, or from
`%LOCALAPPDATA%\Programs\Radlock`) and click **Uninstall**. Or, from a terminal:

```powershell
radlock uninstall-menu
```

This removes the right-click entries, the `.radlock` association and icon, and the
installed programs. If the Windows 11 menu was set up, it also asks for approval to
remove Radlock's signing certificate. If a `.radlock` file type existed before you
installed Radlock, it's restored. If Windows can't delete the program you're running the command from,
it tells you the path to remove by hand.

Your `.radlock` files are **not** touched. Decrypt anything you still need first, or keep a
copy of Radlock around to do so later.

## For developers

```powershell
cargo test --release                          # full test suite
cargo test --release -- --ignored             # + slow tests (100 MB, 1 GB timings)
cargo clippy --all-targets                    # lints
cargo build --release --no-default-features   # CLI only, without the GUI
```

The test suite covers:
- round trips of many sizes, wrong passwords and keyfiles;
- tampering with every part of the file, truncation, reordering and appended data;
- password changes, including crash recovery;
- recovery data repairing damage, and refusing damage that's too large;
- hostile archives;
- folder sessions, files in use, delete-original and combined multi-item archives;
- decrypting real version 1 files from `tests/fixtures`.

```
src/
├── main.rs       command-line entry point
├── cli.rs        argument definitions
├── lib.rs        library root
├── header.rs     file header encode / decode / validation
├── kdf.rs        Argon2id key derivation
├── keys.rs       credentials, keyfiles, key slots (envelope encryption)
├── stream.rs     chunked streaming encryption (STREAM)
├── recovery.rs   recovery data: Reed-Solomon parity, repairing reader
├── archive.rs    folder packing and hardened unpacking (tar)
├── ops.rs        encrypt / decrypt / verify / change password / relock / delete-original
├── passphrase.rs random passphrases (EFF large wordlist)
├── compress.rs   automatic zstd compression: sampling, encoder and decoder limits
├── wipe.rs       overwrite-then-delete for originals; SSD and cloud folder checks
├── shell.rs      Windows Explorer integration
├── shell/package.rs  Windows 11 menu: builds, signs and registers the sparse package
├── error.rs      error types
├── bin/gui.rs    password window (egui)
└── bin/gui/batch.rs  window for several items at once
shell-ext/        radlock_shell.dll: Windows 11 menu commands and the .radlock icon handler
assets/           icons, the script that generates them, and the passphrase wordlist
tests/            integration tests (tests/fixtures: version 1 sample files)
```

The on-disk format is described under [File format](#file-format).
The icons are generated by [`assets/make_icons.py`](assets/make_icons.py) (requires
Pillow); re-run it after editing, then rebuild.

### Making a release

Releases are built by [GitHub Actions](.github/workflows/release.yml). Bump `version`
in `Cargo.toml` (and `shell-ext/Cargo.toml`, so the DLL's version matches), commit,
then push a matching tag:

```powershell
git tag -a vX.Y.Z -m "Radlock X.Y.Z"
git push origin vX.Y.Z
```

The workflow runs the tests, builds on Windows, and publishes a release with the zip
and its SHA-256 checksum. To test a build without releasing, use **Actions → Release →
Run workflow**; the zip appears as a downloadable artifact on the run.

Contributions are welcome. Please run the tests and clippy before opening a pull
request, and describe security-relevant changes carefully.

## License

[MIT](LICENSE) © 2026 Chris Casella

The passphrase wordlist is the [EFF large wordlist](https://www.eff.org/dice) by the
Electronic Frontier Foundation, used under
[CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).

The window uses the [Geist](https://github.com/vercel/geist-font) and
[JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) fonts, under the
[SIL Open Font License 1.1](assets/fonts/Geist-OFL.txt) (licence files in
[assets/fonts](assets/fonts)).
