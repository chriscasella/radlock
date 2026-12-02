mod cli;
mod mcp;

use clap::Parser;
use cli::{Cli, Command};
use radlock::{
    change_credentials, encrypt_and_delete, encrypt_path, keyfile_hash, Compression,
    Credentials, EncryptOptions, Error, Result,
};
use std::path::Path;
use std::process::ExitCode;
use zeroize::Zeroizing;

const MIN_RECOMMENDED_PASSWORD_LEN: usize = 12;

fn prompt(msg: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(msg)?))
}

fn new_password() -> Result<Zeroizing<String>> {
    new_password_as("Password: ", "Confirm password: ")
}

fn new_password_as(first: &str, again: &str) -> Result<Zeroizing<String>> {
    let pw = prompt(first)?;
    if pw.is_empty() {
        return Err(Error::Usage("password must not be empty".into()));
    }
    let confirm = prompt(again)?;
    if *pw != *confirm {
        return Err(Error::Usage("passwords do not match".into()));
    }
    if pw.chars().count() < MIN_RECOMMENDED_PASSWORD_LEN {
        eprintln!(
            "warning: password is shorter than {MIN_RECOMMENDED_PASSWORD_LEN} characters"
        );
    }
    Ok(pw)
}

/// Password plus the keyfile at `keyfile`, if one was given.
fn credentials(pw: &str, keyfile: Option<&Path>) -> Result<Credentials> {
    match keyfile {
        Some(k) => Credentials::with_keyfile(pw.as_bytes(), k),
        None => Ok(Credentials::password(pw.as_bytes())),
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Encrypt {
            input,
            output,
            force,
            delete_original,
            keyfile,
            recovery,
            no_compress,
        } => {
            // Hash the keyfile before prompting, so a bad path fails fast.
            let keyfile = keyfile.as_deref().map(keyfile_hash).transpose()?;
            let pw = new_password()?;
            let mut creds = Credentials::password(pw.as_bytes());
            if let Some(k) = keyfile {
                creds = creds.keyfile_hash(k);
            }
            let opts = EncryptOptions {
                force,
                recovery,
                compression: if no_compress {
                    Compression::Never
                } else {
                    Compression::Auto
                },
                ..Default::default()
            };
            eprintln!("Encrypting...");
            if delete_original {
                let out = encrypt_and_delete(&input, output.as_deref(), &creds, &opts)?;
                eprintln!("Wrote {} and deleted {}", out.display(), input.display());
            } else {
                let out = encrypt_path(&input, output.as_deref(), &creds, &opts)?;
                eprintln!("Wrote {}", out.display());
            }
        }
        Command::Decrypt {
            input,
            output,
            force,
            keyfile,
        } => {
            if keyfile.is_none() && radlock::needs_keyfile(&input)? {
                return Err(Error::KeyfileRequired);
            }
            let pw = prompt("Password: ")?;
            let creds = credentials(&pw, keyfile.as_deref())?;
            eprintln!("Decrypting...");
            let done = radlock::ops::decrypt(&input, output.as_deref(), &creds, force)?;
            eprintln!("Wrote {}", done.output.display());
            if done.repaired_chunks > 0 {
                eprintln!(
                    "Repaired {} damaged block(s) using the file's recovery data.",
                    done.repaired_chunks
                );
            }
            if done.used_header_copy {
                eprintln!("The file's header was damaged; its backup copy was used.");
            }
            if done.was_repaired() {
                eprintln!("Consider encrypting it again onto healthy storage.");
            }
        }
        Command::Verify { input, keyfile } => {
            if keyfile.is_none() && radlock::needs_keyfile(&input)? {
                return Err(Error::KeyfileRequired);
            }
            let pw = prompt("Password: ")?;
            let creds = credentials(&pw, keyfile.as_deref())?;
            eprintln!("Checking...");
            let v = radlock::verify(&input, &creds)?;
            if v.was_repaired() {
                if v.repaired_chunks > 0 {
                    eprintln!(
                        "{} damaged block(s) can be repaired with the file's recovery data.",
                        v.repaired_chunks
                    );
                }
                if v.used_header_copy {
                    eprintln!("The file's header is damaged; its backup copy works.");
                }
                eprintln!(
                    "OK: {} opens, but consider decrypting it and encrypting it again onto \
                     healthy storage.",
                    input.display()
                );
            } else {
                eprintln!("OK: {} opens and is intact.", input.display());
            }
        }
        Command::ChangePassword {
            input,
            keyfile,
            new_keyfile,
            remove_keyfile,
        } => {
            if keyfile.is_none() && radlock::needs_keyfile(&input)? {
                return Err(Error::KeyfileRequired);
            }
            let old_keyfile = keyfile.as_deref().map(keyfile_hash).transpose()?;
            let new_keyfile = match (&new_keyfile, remove_keyfile) {
                (Some(p), _) => Some(keyfile_hash(p)?),
                (None, true) => None,
                // Keep the current keyfile (if any) by default.
                (None, false) => old_keyfile.clone(),
            };
            let old_pw = prompt("Current password: ")?;
            let mut old = Credentials::password(old_pw.as_bytes());
            if let Some(k) = old_keyfile {
                old = old.keyfile_hash(k);
            }
            let new_pw = new_password_as("New password: ", "Confirm new password: ")?;
            let mut new = Credentials::password(new_pw.as_bytes());
            if let Some(k) = new_keyfile {
                new = new.keyfile_hash(k);
            }
            eprintln!("Changing password...");
            change_credentials(&input, &old, &new)?;
            eprintln!(
                "Password changed{}.",
                if new.has_keyfile() { " (keyfile required)" } else { "" }
            );
        }
        Command::Passphrase { words } => {
            let words = words as usize;
            let p = radlock::passphrase::generate(words)?;
            // The passphrase goes to stdout (so it can be piped); the note to stderr.
            println!("{}", p.as_str());
            eprintln!(
                "{words} words, about {:.0} bits. Save it in your password manager.",
                radlock::passphrase::entropy_bits(words).floor()
            );
        }
        Command::Mcp => mcp::serve()?,
        #[cfg(windows)]
        Command::InstallMenu => {
            use radlock::shell::Menu;
            let installed = radlock::shell::install()?;
            eprintln!("Installed to {}", installed.dir.display());
            eprintln!("Right-click a file or folder -> \"Encrypt with Radlock\".");
            match installed.menu {
                Menu::Modern => {}
                Menu::Classic { fallback_reason } => {
                    if let Some(why) = fallback_reason {
                        eprintln!("note: the Windows 11 top-level menu entry is unavailable: {why}");
                    }
                    eprintln!(
                        "On Windows 11 it is under \"Show more options\" (or Shift+right-click)."
                    );
                }
            }
        }
        #[cfg(windows)]
        Command::UninstallMenu => {
            let left = radlock::shell::uninstall()?;
            eprintln!("Removed Explorer menu entries.");
            for p in left {
                eprintln!("Could not delete {} (in use?); remove it manually.", p.display());
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
