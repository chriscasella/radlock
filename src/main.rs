mod cli;

use clap::Parser;
use cli::{Cli, Command};
use radlock::{
    decrypt_path, encrypt_and_delete, encrypt_path, EncryptOptions, Error, Result,
};
use std::process::ExitCode;
use zeroize::Zeroizing;

const MIN_RECOMMENDED_PASSWORD_LEN: usize = 12;

fn prompt(msg: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(msg)?))
}

fn new_password() -> Result<Zeroizing<String>> {
    let pw = prompt("Password: ")?;
    if pw.is_empty() {
        return Err(Error::Usage("password must not be empty".into()));
    }
    let confirm = prompt("Confirm password: ")?;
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

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Encrypt {
            input,
            output,
            force,
            delete_original,
        } => {
            let pw = new_password()?;
            let opts = EncryptOptions {
                force,
                ..Default::default()
            };
            eprintln!("Encrypting...");
            if delete_original {
                let out = encrypt_and_delete(&input, output.as_deref(), pw.as_bytes(), &opts)?;
                eprintln!("Wrote {} and deleted {}", out.display(), input.display());
            } else {
                let out = encrypt_path(&input, output.as_deref(), pw.as_bytes(), &opts)?;
                eprintln!("Wrote {}", out.display());
            }
        }
        Command::Decrypt {
            input,
            output,
            force,
        } => {
            let pw = prompt("Password: ")?;
            eprintln!("Decrypting...");
            let out = decrypt_path(&input, output.as_deref(), pw.as_bytes(), force)?;
            eprintln!("Wrote {}", out.display());
        }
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
