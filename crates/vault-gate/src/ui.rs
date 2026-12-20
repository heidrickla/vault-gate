//! Questions on the controlling terminal. The wizard and tighten ask through `Ui`, so tests
//! drive them with scripted answers and no terminal. No secret is accepted on the command line
//! or in the environment: secrets are typed hidden or read from a file the user names.

#[cfg(test)]
use std::collections::VecDeque;
use std::io::{self, BufRead, Write};

use gate_core::{Error, Result};
use zeroize::Zeroizing;

pub trait Ui {
    /// Print one block of text.
    fn say(&mut self, text: &str);
    /// Read one line; `None` when input ended.
    fn line(&mut self, prompt: &str) -> Result<Option<String>>;
    /// Read one line without echo.
    fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>>;

    /// Ask with a default shown in brackets; Enter takes the default.
    fn ask(&mut self, question: &str, default: &str) -> Result<String> {
        loop {
            let prompt = if default.is_empty() {
                format!("{question}: ")
            } else {
                format!("{question} [{default}]: ")
            };
            let Some(answer) = self.line(&prompt)? else {
                return Err(Error::Refused(
                    "input ended before the questions were answered; nothing changed".into(),
                ));
            };
            let answer = answer.trim();
            if answer.len() > 2048 || answer.chars().any(char::is_control) {
                self.say("Please enter one short line.");
            } else if answer.is_empty() && !default.is_empty() {
                return Ok(default.into());
            } else if !answer.is_empty() {
                return Ok(answer.into());
            }
        }
    }

    /// Ask, allowing an empty answer.
    fn ask_optional(&mut self, question: &str) -> Result<String> {
        let Some(answer) = self.line(&format!("{question} (Enter to skip): "))? else {
            return Err(Error::Refused(
                "input ended before the questions were answered; nothing changed".into(),
            ));
        };
        Ok(answer.trim().to_string())
    }

    fn confirm(&mut self, question: &str, default_yes: bool) -> Result<bool> {
        let default = if default_yes { "Y/n" } else { "y/N" };
        loop {
            match self.ask(question, default)?.to_ascii_lowercase().as_str() {
                "y" | "yes" | "y/n" => return Ok(true),
                "n" | "no" | "n/y" => return Ok(false),
                _ => self.say("Enter yes or no."),
            }
        }
    }

    /// Numbered choices; returns the 1-based number chosen. `recommended` is the default.
    fn choose(&mut self, question: &str, options: &[&str], recommended: usize) -> Result<usize> {
        for (i, o) in options.iter().enumerate() {
            let mark = if i + 1 == recommended {
                " (recommended)"
            } else {
                ""
            };
            self.say(&format!("  {}  {o}{mark}", i + 1));
        }
        loop {
            let answer = self.ask(question, &recommended.to_string())?;
            match answer.parse::<usize>() {
                Ok(n) if (1..=options.len()).contains(&n) => return Ok(n),
                _ => self.say(&format!("Choose a number from 1 to {}.", options.len())),
            }
        }
    }

    /// A new secret typed twice.
    fn new_secret(&mut self, prompt: &str, min_len: usize) -> Result<Zeroizing<String>> {
        loop {
            let first = self.secret(&format!("{prompt}: "))?;
            if first.chars().count() < min_len {
                self.say(&format!("Use at least {min_len} characters."));
                continue;
            }
            let again = self.secret("Repeat it: ")?;
            if *first == *again {
                return Ok(first);
            }
            self.say("The two entries did not match. Try again.");
        }
    }
}

/// The real terminal.
pub struct Terminal;

impl Ui for Terminal {
    fn say(&mut self, text: &str) {
        println!("{text}");
    }

    fn line(&mut self, prompt: &str) -> Result<Option<String>> {
        print!("{prompt}");
        io::stdout()
            .flush()
            .map_err(|e| Error::Io(format!("stdout: {e}")))?;
        let mut s = String::new();
        let n = io::stdin()
            .lock()
            .read_line(&mut s)
            .map_err(|e| Error::Io(format!("stdin: {e}")))?;
        Ok((n > 0).then_some(s))
    }

    fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(|_| Error::Refused("cannot read hidden input; run this in a terminal".into()))
    }
}

/// Scripted answers for tests: lines and secrets are taken in order from one queue.
#[cfg(test)]
pub struct Scripted {
    pub answers: VecDeque<String>,
    pub out: String,
}

#[cfg(test)]
impl Scripted {
    pub fn new(answers: &[&str]) -> Self {
        Self {
            answers: answers.iter().map(|s| s.to_string()).collect(),
            out: String::new(),
        }
    }
}

#[cfg(test)]
impl Ui for Scripted {
    fn say(&mut self, text: &str) {
        self.out.push_str(text);
        self.out.push('\n');
    }
    fn line(&mut self, prompt: &str) -> Result<Option<String>> {
        self.out.push_str(prompt);
        let a = self.answers.pop_front();
        if let Some(a) = &a {
            self.out.push_str(a);
        }
        self.out.push('\n');
        Ok(a)
    }
    fn secret(&mut self, prompt: &str) -> Result<Zeroizing<String>> {
        self.out.push_str(prompt);
        self.out.push_str("(hidden)\n");
        self.answers
            .pop_front()
            .map(Zeroizing::new)
            .ok_or_else(|| Error::Refused("input ended".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_choices_and_retries() {
        let mut ui = Scripted::new(&[
            "",
            "7",
            "2",
            "maybe",
            "y",
            "short",
            "long enough",
            "long enough",
        ]);
        assert_eq!(ui.ask("Port", "8443").unwrap(), "8443");
        assert_eq!(ui.choose("Certificate", &["a", "b", "c"], 1).unwrap(), 2);
        assert!(ui.confirm("Apply?", false).unwrap());
        assert_eq!(*ui.new_secret("Password", 8).unwrap(), "long enough");
        assert!(ui.out.contains("Choose a number from 1 to 3."));
        assert!(ui.out.contains("(recommended)"));
        assert!(ui.out.contains("Use at least 8 characters."));
        assert!(ui.ask("More", "").is_err());
    }
}
