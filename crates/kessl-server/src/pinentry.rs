//! The prompt of a Linux machine: a pinentry program, which asks the owner for the PIN in a window
//! of its own. The server talks to it in the Assuan protocol, as `gpg-agent` does.

use std::env;
use std::future::Future;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;

use kessl_core::vault::Access;
use kessl_server::{Answer, Prompt, Reason};
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::runtime::Handle;
use zeroize::Zeroizing;

// @lat: [[architecture#Key abstractions#The prompt]]
/// A pinentry program, and the vault whose PIN it asks for.
pub struct Pinentry {
    program: PathBuf,
    vault: String,
}

/// A running pinentry program. Its drop stops the program and takes its end from the system, so
/// the window goes away with the prompt, and no dead process stays.
struct Running(Option<Child>);

impl Drop for Running {
    fn drop(&mut self) {
        let Some(mut program) = self.0.take() else {
            return;
        };

        // A program that ended already takes no kill.
        let _ = program.start_kill();
        if let Ok(runtime) = Handle::try_current() {
            runtime.spawn(async move { program.wait().await });
        }
    }
}

/// The two pipes of a running pinentry program.
struct Pipes {
    commands: ChildStdin,
    answers: Lines<BufReader<ChildStdout>>,
}

impl Pinentry {
    /// The pinentry program with this name, or `None` when the machine has no such program. A
    /// name with no folder is a program in a folder of `PATH`.
    pub fn find(program: &Path, vault: &str) -> Option<Self> {
        let is_program = |file: &PathBuf| {
            file.metadata()
                .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
        };
        let named_with_a_folder = program.components().count() > 1;

        let file = match named_with_a_folder {
            true => Some(program.to_owned()).filter(is_program),
            false => env::split_paths(&env::var_os("PATH")?)
                .map(|folder| folder.join(program))
                .find(is_program),
        };

        Some(Self {
            program: file?,
            vault: vault.to_owned(),
        })
    }

    /// Runs the program for one prompt with its reason, and gives the PIN that the owner typed.
    ///
    /// The program stops with the future, so the window goes away when the server drops the
    /// prompt.
    async fn pin(&self, reason: Reason<'_>, wrong_pin: bool) -> io::Result<Zeroizing<String>> {
        let mut program = Command::new(&self.program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let commands = program.stdin.take().expect("the standard input is a pipe");
        let answers = program
            .stdout
            .take()
            .expect("the standard output is a pipe");
        let _running = Running(Some(program));
        let mut pipes = Pipes {
            commands,
            answers: BufReader::new(answers).lines(),
        };

        // The program speaks first.
        pipes.answer().await?;
        let description = format!("SETDESC {}", for_assuan(&self.description(reason)));
        pipes.send("SETTITLE kessl").await?;
        pipes.send(&description).await?;
        pipes.send("SETPROMPT PIN:").await?;
        if wrong_pin {
            pipes.send("SETERROR The PIN is wrong. Try again.").await?;
        }

        let pin = pipes.send("GETPIN").await?;
        // The server has the PIN, so a program that fails to stop changes nothing.
        let _ = pipes.send("BYE").await;

        let pin = percent_decode_str(&pin)
            .decode_utf8()
            .map_err(io::Error::other)?;

        Ok(Zeroizing::new(pin.into_owned()))
    }

    /// What the prompt says to the owner for a reason. For a new service key, the access comes
    /// before the name, so the name that a client chose cannot change how the access reads.
    fn description(&self, reason: Reason<'_>) -> String {
        let vault = &self.vault;

        match reason {
            Reason::Unlock => {
                format!("Type the PIN of the vault \"{vault}\" to unlock the server of kessl.")
            }
            Reason::NewServiceKey { name, access } => {
                let access = match access {
                    Access::Read => "read",
                    Access::Write => "write",
                };

                format!(
                    "Type the PIN of the vault \"{vault}\" to give an agent a new service key \
                     with the access {access}, named \"{name}\"."
                )
            }
        }
    }
}

/// A text as a command of the Assuan protocol takes it: each control character as U+FFFD, so a
/// name cannot add a line to the prompt, and each `%` as `%25`.
fn for_assuan(text: &str) -> String {
    let shown: String = text
        .chars()
        .map(|character| match character.is_control() {
            true => char::REPLACEMENT_CHARACTER,
            false => character,
        })
        .collect();

    shown.replace('%', "%25")
}

impl Pipes {
    /// Sends one command, and gives the data of its answer.
    async fn send(&mut self, command: &str) -> io::Result<Zeroizing<String>> {
        let line = format!("{command}\n");
        self.commands.write_all(line.as_bytes()).await?;

        self.answer().await
    }

    /// Reads the lines of one answer up to its `OK` line, and gives the data of its `D` lines,
    /// still with each `%XX`. An `ERR` line is an error with the text of the program, such as for
    /// a prompt that the owner canceled.
    async fn answer(&mut self) -> io::Result<Zeroizing<String>> {
        let mut data = Zeroizing::new(String::new());

        loop {
            let Some(line) = self.answers.next_line().await? else {
                return Err(io::Error::other("the program stopped with no answer"));
            };
            let line = Zeroizing::new(line);

            if line.as_str() == "OK" || line.starts_with("OK ") {
                return Ok(data);
            }
            if let Some(reason) = line.strip_prefix("ERR ") {
                return Err(io::Error::other(reason.to_owned()));
            }
            // Every other line is a status line or a comment.
            if let Some(part) = line.strip_prefix("D ") {
                data.push_str(part);
            }
        }
    }
}

impl Prompt for Pinentry {
    fn ask<'a>(
        &'a self,
        reason: Reason<'a>,
        wrong_pin: bool,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>> {
        Box::pin(async move {
            match self.pin(reason, wrong_pin).await {
                Ok(pin) => Answer::Pin(pin),
                Err(error) => {
                    eprintln!("kessl-server: the prompt gave no PIN: {error}");

                    Answer::Nothing
                }
            }
        })
    }
}
