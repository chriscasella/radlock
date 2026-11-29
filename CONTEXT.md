# Radlock — Project Context & Plan

A local, password-based file and folder encryption CLI written in Rust. This file is the
single source of truth for the design. Keep it updated as the project evolves.

---

## 1. Goals & Scope

**In scope (v1):**
- Encrypt / decrypt a single file
- Encrypt / decrypt a folder (packed into one tar archive, then encrypted as one file)
- Password-based encryption (Argon2id KDF), password entered at a hidden prompt
- Streaming: constant memory use regardless of file size
- Authenticated encryption that detects tampering, truncation, and chunk reordering
- CLI, plus a Windows Explorer right-click menu with a small password window

**Out of scope (for now):**
- Full GUI app, key files, public-key recipients, remote sync, multi-user sharing
- Securely wiping the original (unreliable on SSDs); optional deletion is a normal delete

> If you need this for real-world, high-stakes use, `age` / `rage` already solve this
> problem well. Radlock is a self-built tool and learning project.

---

## 2. Core Design Decisions

| Concern | Choice | Why |
|---------|--------|-----|
| Cipher | **XChaCha20-Poly1305** | AEAD; fast without AES hardware; 24-byte nonce leaves room for a random prefix |
| Streaming | **STREAM construction** (`aead::stream`, BE32 variant) | Each chunk's nonce encodes its index and a "last chunk" flag, so truncation, reordering and chunk removal are all detected |
| KDF | **Argon2id** | Memory-hard password hashing |
| Header integrity | Full header bytes are passed as **AAD** to every chunk | Any header modification fails decryption |
| Randomness | OS RNG via `getrandom` | Salt and nonce prefix |
| Folders | **tar, then encrypt as one stream** | Hides file names, count, sizes and folder layout; one output file |
| Output safety | Write to a temp file / temp dir, rename only on success | A failed decrypt never leaves partial plaintext behind |
| Secrets in memory | `zeroize` on password and key | Cleared when dropped |

---

## 3. On-disk Format (version 1)

### Header (59 bytes, all integers little-endian)

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| 0 | 4 | Magic | `RDLK` |
| 4 | 1 | Format version | `1` |
| 5 | 1 | Algorithm ID | `1` = XChaCha20-Poly1305, STREAM-BE32 |
| 6 | 1 | Payload kind | `0` = single file, `1` = tar archive of a folder |
| 7 | 1 | Reserved | must be `0` |
| 8 | 4 | Argon2 memory cost (KiB) | u32 |
| 12 | 4 | Argon2 iterations | u32 |
| 16 | 4 | Argon2 parallelism | u32 |
| 20 | 4 | Chunk size (plaintext bytes) | u32 |
| 24 | 16 | Salt | random |
| 40 | 19 | Nonce prefix | random; STREAM appends 4-byte counter + 1-byte last flag |

### Body

A sequence of ciphertext chunks, each `chunk_size + 16` bytes (16 = Poly1305 tag),
except the final chunk, which is `0..=chunk_size` plaintext bytes + 16. The final chunk
is always present, even for an empty input, and is sealed with the STREAM "last" flag.
Nonces are derived, never stored. Every chunk uses the full 59-byte header as AAD.

### Limits checked before running Argon2 on decrypt (DoS protection)

| Parameter | Allowed range |
|-----------|---------------|
| Memory | 8 KiB – 2 GiB |
| Iterations | 1 – 64 |
| Parallelism | 1 – 64 |
| Chunk size | 1 KiB – 16 MiB |

Defaults when encrypting: 64 MiB memory, 3 iterations, 4 lanes, 64 KiB chunks.

### Versioning

Any incompatible change bumps the format version byte. A new cipher gets a new
algorithm ID. Decryptors reject unknown versions/IDs with a clear error.

---

## 4. Project Structure

```
Radlock/
├── Cargo.toml
├── src/
│   ├── main.rs     # CLI entry: password prompt, dispatch, error display
│   ├── bin/gui.rs  # egui password window launched from Explorer (feature `gui`)
│   ├── shell.rs    # Windows: install/uninstall Explorer menu entries (HKCU)
│   ├── shell/package.rs # Windows 11 top-level menu: sparse MSIX build/sign/register
│   ├── cli.rs      # clap definitions
│   ├── lib.rs      # library root (so tests can call it directly)
│   ├── header.rs   # header encode / decode / validation
│   ├── kdf.rs      # Argon2id key derivation
│   ├── stream.rs   # EncryptWriter / DecryptReader (STREAM over io::Write / io::Read)
│   ├── ops.rs      # encrypt_path / decrypt_path: tar, temp files, atomic rename
│   └── error.rs    # thiserror error types
├── assets/
│   ├── make_icons.py   # generates all icons (Pillow); re-run after editing
│   ├── app.ico         # program icon, embedded in the exes by build.rs (winresource)
│   ├── radlock-file.ico    # .radlock file icon, written to the install dir by install-menu
│   ├── app-128.rgba    # window title bar / taskbar icon (include_bytes!)
│   └── preview*.png    # contact sheets for eyeballing the icons
├── build.rs            # embeds assets/app.ico into the exes
├── shell-ext/          # radlock_shell.dll (cdylib): IExplorerCommand handler
└── tests/
    └── integration.rs
```

---

## 5. CLI

```
radlock encrypt <file|folder> [-o <output>] [--force] [--delete-original]
radlock decrypt <file.radlock>    [-o <output>] [--force]
```

- Default output: `<input>.radlock` on encrypt; strip `.radlock` on decrypt.
- Refuses to overwrite an existing output unless `--force`.
- `--delete-original` (GUI: "Delete original after encrypting" checkbox): refuses if
  anything is open elsewhere; encrypts to a temp file, verifies it decrypts, renames it
  into place, then deletes the original (normal delete, skips the Recycle Bin).
  Folders reuse the relock flow below. `ops::encrypt_and_delete`.
- Password is always read from a hidden prompt (asked twice on encrypt).
  No `--password` flag: it would leak into shell history and the process list.
- Warns (does not block) if the password is shorter than 12 characters.
- Wrong password and corrupted file produce the same error by design:
  "wrong password or file is corrupted".

---

### Explorer integration (Windows)

```
radlock install-menu     # copies exes to %LOCALAPPDATA%\Programs\Radlock, adds menu
radlock uninstall-menu   # removes menu entries and installed exes
```

- Per-user registry (HKCU\Software\Classes), no admin needed:
  `*\shell\Radlock.Encrypt`, `Directory\shell\Radlock.Encrypt`,
  `SystemFileAssociations\.radlock\shell\Radlock.Decrypt`.
- Double-click: `.radlock` -> ProgID `Radlock.EncryptedFile` (HKCU), whose `open` verb
  runs the decrypt window. A pre-existing per-user `.radlock` default is saved in
  `HKCU\Software\Radlock` and restored on uninstall. An "Open with > Always"
  choice (UserChoice, hash-protected) overrides it; Windows doesn't let apps reset that.
- `radlock-gui.exe <path>` with no verb decrypts `.radlock`, encrypts anything else
  (so "Open with" and drag-onto-exe work).
- Menu runs `radlock-gui.exe <encrypt|decrypt> "<path>"`, which shows a password
  (and confirm) field, an overwrite checkbox, and the result. Uses default output paths.
- After rebuilding, rerun `install-menu` to copy the new exes (and DLL).

### Windows 11 top-level menu (sparse package)

Windows 11 shows classic registry verbs only under "Show more options". The top-level
menu needs an `IExplorerCommand` COM server declared by an MSIX package.

- `shell-ext/` builds `radlock_shell.dll`: two CLSIDs (Encrypt, Decrypt). `GetState`
  hides Decrypt unless every item is a `.radlock` file, hides Encrypt if every item is
  one, and hides both for > 15 items or non-filesystem items. `Invoke` runs
  `radlock-gui.exe <verb> <path>` (next to the DLL) once per item. The manifest's
  `com:SurrogateServer` means it runs in a `dllhost.exe` surrogate, not Explorer.
- `src/shell/package.rs` builds a *sparse* package (manifest + logo only,
  `uap10:AllowExternalContent`, external location = install dir) at install time with
  in-box APIs: `IAppxPackageWriter` to pack, `CertCreateSelfSignCertificate` + CNG key
  to make a code-signing cert with subject = manifest Publisher, `SignerSignEx2` with
  `APPX_SIP_CLIENT_DATA` to sign, then **delete the private key**, then
  `PackageManager.AddPackageByUriAsync` with `ExternalLocationUri`.
- **Trust needs admin.** AppX deployment rejects certs trusted only in
  `CurrentUser\TrustedPeople` (0x800B0109, despite Microsoft's docs). So install runs
  `certutil -f -addstore TrustedPeople <cer>` elevated (one UAC prompt, Microsoft-signed
  binary). The cert has no private key left, so trusting it machine-wide adds no risk.
- Package version = FNV-1a hash of the manifest (`1.0.<hi>.<lo>`). If the registered
  version matches, install skips packing/signing/prompting and just replaces the DLL
  (moving a loaded copy to `%TEMP%`; cleaned up on later runs).
- **Never both menus:** packaged verbs also show in the classic menu, so on success the
  classic `*`/`Directory`/`.radlock` verbs are removed; on any failure (declined prompt,
  Windows 10, no DLL) the classic verbs are written and the package is removed.
  The `.radlock` ProgID / double-click association is always classic.
- Uninstall removes the package (no admin) and, if a Radlock cert is in
  `LocalMachine\TrustedPeople`, runs `certutil -delstore TrustedPeople "<CN>"` elevated.
- Gotcha: `PackageManager` async ops can "complete" with a failed `DeploymentResult`;
  always check `ExtendedErrorCode`.
- Alternative if a real code-signing cert is ever available (e.g. Azure Trusted
  Signing): sign a prebuilt package in CI instead; no prompt at all.

### Unlocked-folder sessions (GUI)

Decrypting a **folder** from the menu keeps the window open as a session, opens the
folder in Explorer, and offers **Close and Encrypt** (`ops::relock_folder`):

1. Every file is opened with no sharing allowed; any that fail with a sharing/lock
   violation are "in use" → the window flashes an error listing them. Nothing changes.
2. The folder is renamed to a hidden-style staging name (`.<name>.radlock-locking`).
   Windows refuses if something inside is still open (incl. a terminal's current dir),
   and the rename stops further edits during encryption. Files are re-checked after.
3. Encrypt to `.<file>.radlock.radlock-new`, verify it fully authenticates with the password,
   then rename it over the original `.radlock`.
4. Delete the staging folder (clearing read-only attributes if needed).

Any failure in 1–3 renames the folder back and leaves the old `.radlock` untouched.
Closing the window (X / Esc) while unlocked asks: Close and Encrypt / Leave decrypted /
Back. The password is kept in memory (zeroized on drop) for the session only.
Limitation: editors that don't hold files open (Notepad, VS Code) can't be detected —
save your work before clicking.

## 6. Milestones

1. [x] Plan (this document)
2. [x] Scaffold, dependencies, `--help`
3. [x] Header encode/decode + validation
4. [x] KDF
5. [x] Streaming encrypt/decrypt
6. [x] File encrypt/decrypt with atomic output
7. [x] Folder encrypt/decrypt via tar
8. [x] Tests (see checklist)
9. [ ] Polish: README (clippy is clean)
10. [x] Explorer right-click menu + password window
11. [x] Unlocked-folder session with Close and Encrypt
12. [x] Optional delete-original after encrypting
13. [x] Double-click .radlock opens the decrypt window
14. [x] Custom icons: .radlock files, program, window
15. [x] Renamed to Radlock (`.radlock`, magic `RDLK`)
16. [x] Setup window (double-click radlock-gui.exe) + GitHub Actions release workflow
17. [x] Windows 11 top-level context menu (IExplorerCommand + sparse MSIX package)

---

## 7. Testing Checklist

- [x] Roundtrip: small, empty, exactly one chunk, multi-chunk, chunk-size multiple
- [x] Wrong password → auth error
- [x] Flip a byte in body → auth error
- [x] Flip a byte in header (salt, params, nonce prefix) → error
- [x] Truncate the file (drop the last chunk / cut mid-chunk) → error
- [x] Append extra bytes → error
- [x] Out-of-range Argon2 params in header → rejected before KDF runs
- [x] Folder roundtrip with nested directories
- [x] Encrypting twice gives different output
- [x] Failed decrypt leaves no output file behind
- [x] Relock saves edits/additions/deletions and removes plaintext
- [x] Relock refused while a file is open; folder and .radlock unchanged
- [x] Relock handles read-only files

---

## 8. Open Questions

- [ ] Add `--password-stdin` for scripting?
- [ ] Add a `--key-file` mode later?
- [x] Toolchain updated to stable (1.100); `rust-version = "1.85"`
