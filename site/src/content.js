// Page copy, kept in sync with README.md by hand.

export const REPO = 'https://github.com/chriscasella/radlock'
export const LATEST = `${REPO}/releases/latest`
export const README = `${REPO}#readme`

// Version from Cargo.toml, injected at build time (see vite.config.js).
export const VERSION = __RADLOCK_VERSION__

export const features = [
  ['Files and folders', 'A folder becomes a single .radlock file, so file names, sizes and the folder layout are hidden too, not just the contents.'],
  ['In the right-click menu', 'Encrypt with Radlock on any file or folder. Double-click a .radlock file to open it. On Windows 11 it sits on the main menu, not under Show more options.'],
  ['Many items at once', 'Select up to 100 files and folders and encrypt them in one window, each on its own or combined into one file.'],
  ['Lock it back up', 'Decrypt a folder, work in it, then click Close and Encrypt. Radlock lists any files still open in other programs before it re-encrypts, and locks it again by itself when you lock your PC.'],
  ['Keyfile, if you want one', 'Require a second file (a photo on a USB stick, say) as well as the password. Neither works without the other.'],
  ['Recovery data', 'About 6% extra lets Radlock repair a few bad sectors and keeps a spare copy of the header. Repaired data is checked like any other.'],
  ['Password changes in a second', 'Only the header is rewritten, so changing the password on a 20 GB file is as quick as on a small one.'],
  ['Works with AI assistants', 'Claude and other MCP clients can encrypt, decrypt and check files for you. You type the password in Radlock\'s own window, so the assistant never sees it.'],
  ['Refuses damaged files', 'If a file has been edited, cut short or rearranged, decryption stops with an error instead of giving you corrupted data.'],
]

export const cliExamples = `# Encrypt a file -> taxes-2025.pdf.radlock
radlock encrypt taxes-2025.pdf

# Encrypt a folder, delete the original once the copy is verified
radlock encrypt .\\Journal --delete-original

# Decrypt somewhere else
radlock decrypt Journal.radlock -o D:\\Restore\\Journal

# Password + keyfile, with recovery data
radlock encrypt taxes-2025.pdf --keyfile E:\\keys\\photo.jpg --recovery

# Change the password in place
radlock change-password taxes-2025.pdf.radlock`

// "Use with AI assistants" (radlock mcp).
export const mcpTools = [
  ['inspect', 'Says what a .radlock file holds (file or folder, size, recovery data, keyfile) without a password.', false],
  ['verify', 'Checks a file opens with your password and is undamaged, without writing anything.', true],
  ['encrypt', 'Encrypts one or more files or folders.', true],
  ['decrypt', 'Decrypts a .radlock file next to it. A folder stays unlocked in the window as usual.', true],
]

export const mcpClaudeCode = `claude mcp add --scope user radlock -- "$env:LOCALAPPDATA\\Programs\\Radlock\\radlock.exe" mcp`

export const mcpDesktopConfig = `{
  "mcpServers": {
    "radlock": {
      "command": "C:\\\\Users\\\\YOUR-NAME\\\\AppData\\\\Local\\\\Programs\\\\Radlock\\\\radlock.exe",
      "args": ["mcp"]
    }
  }
}`

export const mcpPrompts = [
  'Encrypt everything in my Taxes\\2025 folder.',
  'Is D:\\Backup\\Photos.radlock still good?',
  'Decrypt Journal.radlock on my desktop.',
  'Which of the .radlock files in Documents need a keyfile?',
]

// Schematic of a .radlock file (format version 2); widths are illustrative, not to scale.
export const fileLayout = [
  { name: 'Header', detail: '31 B: magic, cipher, nonce', kind: 'head', grow: 1.2 },
  { name: 'Key slot', detail: '104 B: salt, Argon2id, wrapped key', kind: 'key', grow: 1.6 },
  { name: 'Chunk 1', detail: '64 KiB + tag', kind: 'chunk', grow: 1.3 },
  { name: 'Chunk 2', detail: '64 KiB + tag', kind: 'chunk', grow: 1.3 },
  { name: '…', detail: '', kind: 'gap', grow: 0.5 },
  { name: 'Last chunk', detail: 'sealed as final', kind: 'chunk', grow: 1.3 },
  { name: 'Recovery', detail: 'optional: parity per 64 chunks, header copy', kind: 'opt', grow: 1.6 },
]

export const protects = [
  'Someone getting hold of the file: a lost laptop, a stolen USB stick, a shared cloud folder.',
  'Changes to the file, including truncation and reordered chunks.',
  'Password guessing. Argon2id costs 64 MiB and 3 passes per guess.',
  'A few bad sectors, for files saved with recovery data.',
  'Malicious archives from someone else. Decrypting never writes outside its folder or creates links or device files.',
]

export const doesNot = [
  'A weak password. Radlock warns you under 12 characters.',
  'Malware, or someone using your computer while a folder is unlocked.',
  'Copies left on disk. Deleting the original is an ordinary delete, not a secure wipe.',
  'A forgotten password. There is no reset and no back door.',
]

export const internals = [
  ['Cipher', 'XChaCha20-Poly1305'],
  ['Streaming', 'STREAM construction, 64 KiB chunks, each authenticated with its position'],
  ['Keys', 'Random 256-bit data key, wrapped by a key derived from the password'],
  ['Key derivation', 'Argon2id: 64 MiB, 3 iterations, 4 lanes, 16-byte random salt'],
  ['Keyfile', 'BLAKE3 hash passed to Argon2id as its secret input'],
  ['Recovery data', 'Reed-Solomon over the encrypted chunks; 4 bad 64 KB blocks per 4 MB'],
  ['Folders', 'tar, unpacked strictly: links, devices, .. paths and reserved Windows names are refused'],
  ['Libraries', 'RustCrypto (chacha20poly1305, argon2), blake3, reed-solomon-simd, zeroize'],
]

export const faqs = [
  {
    q: '"Encrypt with Radlock" isn\'t in my right-click menu.',
    a: 'On Windows 11, choose Show more options or hold Shift while right-clicking. If it still isn\'t there, run radlock install-menu again. Approving the prompt during install puts it on the main menu.',
  },
  {
    q: 'Why does the installer ask for administrator approval?',
    a: "Windows 11 only adds commands to the main menu from a signed app package. Radlock makes a one-off certificate, signs a small package with it, and deletes the private key immediately. The prompt is Windows' certutil trusting that certificate. If you decline, you get the classic menu instead.",
  },
  {
    q: 'Windows says "Windows protected your PC".',
    a: "Click More info, then Run anyway. Radlock isn't code-signed, so SmartScreen doesn't recognise it. Each release has a .sha256 file you can check the download against.",
  },
  {
    q: '"Wrong password or keyfile, or the file is corrupted"',
    a: "Radlock can't tell these apart on purpose: telling an attacker which one it was would help them. Nothing is written to disk when this happens.",
  },
  {
    q: 'Can I open a .radlock file on another PC?',
    a: 'Yes. Install Radlock there, or just run radlock.exe from the download. The file holds everything except your password and keyfile.',
  },
  {
    q: 'macOS or Linux?',
    a: "The command-line tool and the file format are cross-platform, but Radlock is developed and tested on Windows. The Explorer integration is Windows-only.",
  },
  {
    q: 'How do I uninstall it?',
    a: "Open radlock-gui.exe and click Uninstall, or run radlock uninstall-menu. Your .radlock files aren't touched, so decrypt anything you still need first.",
  },
  {
    q: 'Can an AI assistant see my password?',
    a: "No. When Claude (or another assistant) encrypts, decrypts or checks a file through Radlock, Radlock's own window opens and you type the password there. The assistant is only told the result, such as where the file was saved or that you cancelled. Nothing is encrypted or decrypted unless you click the button yourself.",
  },
  {
    q: 'I asked my AI assistant to encrypt something, but no window appeared.',
    a: "Look for Radlock flashing in the taskbar: Windows sometimes opens it behind the app you're in. The assistant waits until you finish or close the window. If there's no Radlock window at all, check that Radlock is installed (run radlock-gui.exe and click Install) and that your assistant lists radlock among its tools.",
  },
]
