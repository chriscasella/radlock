// Page copy, kept in sync with README.md by hand.

export const REPO = 'https://github.com/chriscasella/radlock'
export const LATEST = `${REPO}/releases/latest`

export const rustReasons = [
  {
    title: 'Memory safety',
    body: 'Rust rules out buffer overflows and use-after-free, bugs that have caused serious holes in security tools written in C and C++.',
  },
  {
    title: 'Proven cryptography',
    body: 'Encryption and key derivation come from the audited RustCrypto libraries, not home-grown code.',
  },
  {
    title: "Secrets don't linger",
    body: 'Your password and the encryption key are wiped from memory as soon as they are no longer needed.',
  },
  {
    title: 'One small, fast program',
    body: 'No runtime to install. Huge files stream through with low, constant memory use.',
  },
]

export const features = [
  {
    icon: '📁',
    title: 'Files and whole folders',
    body: 'A folder becomes one .radlock file, hiding names, sizes and structure, not just the contents.',
  },
  {
    icon: '🖱️',
    title: 'Built into Explorer',
    body: 'Right-click → Encrypt with Radlock. Double-click to decrypt. On Windows 11 it sits on the main menu.',
  },
  {
    icon: '🗂️',
    title: 'Several at once',
    body: 'Select up to 100 items and encrypt them in one window, separately or combined into a single file.',
  },
  {
    icon: '🔓',
    title: 'Unlocked folder sessions',
    body: 'Decrypt a folder, work in it, then click Close and Encrypt to lock it back up with the same password.',
  },
  {
    icon: '🔑',
    title: 'Optional keyfile',
    body: 'Pair the password with any file, say a photo on a USB stick, so both are needed to decrypt.',
  },
  {
    icon: '🛟',
    title: 'Recovery data',
    body: 'About 6% extra lets Radlock repair bad sectors and keeps a backup header. Repairs are fully authenticated.',
  },
  {
    icon: '⚡',
    title: 'Instant password changes',
    body: 'Only the small header is rewritten, so changing the password of a 20 GB file takes a moment.',
  },
  {
    icon: '🛡️',
    title: 'Tamper detection',
    body: 'Any modification, truncation or reordering is detected. Decryption refuses instead of handing you bad data.',
  },
  {
    icon: '🧹',
    title: 'Safe by default',
    body: 'Originals are deleted only after the encrypted copy is verified. Output appears only once everything succeeds.',
  },
]

export const steps = [
  {
    title: 'Encrypt',
    body: 'Right-click a file or folder and choose Encrypt with Radlock. Enter a password twice, tick any options, and click Encrypt. report.pdf becomes report.pdf.radlock.',
    image: 'encrypt',
    alt: 'The Radlock Encrypt window',
  },
  {
    title: 'Decrypt',
    body: "Double-click the .radlock file and enter the password. The original reappears next to it. If a folder with that name already exists, Radlock picks a free name and never replaces it.",
    image: 'decrypt',
    alt: 'The Radlock Decrypt window',
  },
  {
    title: 'Work, then lock it again',
    body: 'Decrypted folders stay tracked. When you are done, click Close and Encrypt. Radlock warns you about files still open in other programs, re-encrypts, verifies, and removes the plain copy.',
    image: 'session',
    alt: 'The Radlock window for an unlocked folder, with Close and Encrypt and Open folder buttons',
  },
]

export const cliExamples = `# Encrypt a file -> taxes-2025.pdf.radlock
radlock encrypt taxes-2025.pdf

# Encrypt a folder and remove the original once verified
radlock encrypt .\\Journal --delete-original

# Decrypt to a specific location
radlock decrypt Journal.radlock -o D:\\Restore\\Journal

# Require a keyfile as well as the password, with recovery data
radlock encrypt taxes-2025.pdf --keyfile E:\\keys\\photo.jpg --recovery

# Change the password in place
radlock change-password taxes-2025.pdf.radlock`

export const protects = [
  'Someone getting your files: a lost laptop, a stolen USB stick, a cloud folder.',
  'Tampering and corruption, including truncation and reordered chunks.',
  'Password guessing: Argon2id with 64 MiB and 3 passes per guess, plus an optional keyfile.',
  'Small storage damage, for files saved with recovery data.',
  'Booby-trapped archives: decrypting never writes outside its folder or plants links and device files.',
]

export const doesNot = [
  'A weak password. Radlock warns you below 12 characters.',
  'Malware or someone using your unlocked computer.',
  'Leftover copies: deleting the original is a normal delete, not a secure wipe.',
  'A forgotten password. There is no backdoor and no recovery.',
]

export const internals = [
  ['Encryption', 'XChaCha20-Poly1305, authenticated'],
  ['Streaming', 'STREAM construction, 64 KiB chunks, each authenticated with its position bound in'],
  ['Keys', 'Envelope encryption: a random 256-bit data key, wrapped by the password-derived key'],
  ['Key derivation', 'Argon2id, 64 MiB memory, 3 iterations, 4 lanes, random salt'],
  ['Keyfile', 'Hashed with BLAKE3 and fed to Argon2id as its secret input'],
  ['Recovery', 'Reed-Solomon parity over encrypted chunks: 4 bad blocks per 4 MB repaired'],
  ['Folders', 'Packed as tar, unpacked strictly: links, devices and unsafe names are refused'],
]

export const faqs = [
  {
    q: 'I don\'t see "Encrypt with Radlock" when I right-click.',
    a: 'On Windows 11, choose Show more options or Shift+right-click. If it is still missing, run radlock install-menu again, and approve the prompt to move it onto the main menu.',
  },
  {
    q: 'Why does install ask for administrator approval?',
    a: "Windows 11 only puts commands on the main right-click menu from a signed app package. Radlock creates a single-use certificate, signs a tiny package, and deletes the private key straight away. The prompt is Windows' own certutil trusting that now-keyless certificate. Declining is fine: you just get the classic menu.",
  },
  {
    q: '"Windows protected your PC" appears when I run it.',
    a: 'Click More info, then Run anyway. Radlock is not code-signed yet, so SmartScreen does not recognise it. Each release ships a .sha256 file so you can check your download.',
  },
  {
    q: '"Wrong password or keyfile, or the file is corrupted"',
    a: 'Radlock deliberately cannot tell these apart, because doing so would help attackers. Nothing is written when this happens.',
  },
  {
    q: 'Can I open .radlock files on another computer?',
    a: 'Yes. Install Radlock there, or just run the downloaded radlock.exe. The file holds everything needed except your password and keyfile.',
  },
  {
    q: 'Does it work on macOS or Linux?',
    a: 'The command-line tool and file format are cross-platform, but Radlock is developed and tested on Windows. Explorer integration is Windows-only.',
  },
  {
    q: 'How do I uninstall?',
    a: 'Open radlock-gui.exe and click Uninstall, or run radlock uninstall-menu. Your .radlock files are not touched, so decrypt anything you still need first.',
  },
]
