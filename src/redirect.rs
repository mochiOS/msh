use crate::syntax::{Redirect, RedirectKind};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::process::Command;

fn open(redirect: &Redirect) -> io::Result<File> {
    use RedirectKind::*;
    if redirect.kind == Input {
        return File::open(&redirect.path);
    }
    let append = matches!(redirect.kind, Append | ErrorAppend);
    OpenOptions::new()
        .write(true)
        .create(true)
        .append(append)
        .truncate(!append)
        .open(&redirect.path)
}

pub(crate) fn apply_redirects(command: &mut Command, redirects: &[Redirect]) -> io::Result<()> {
    use RedirectKind::*;
    for redirect in redirects {
        let file = open(redirect)?;
        match redirect.kind {
            Input => command.stdin(file),
            Output | Append => command.stdout(file),
            ErrorOutput | ErrorAppend => command.stderr(file),
        };
    }
    Ok(())
}

pub(crate) fn builtin_output(redirects: &[Redirect]) -> io::Result<Box<dyn Write>> {
    let mut output: Box<dyn Write> = Box::new(io::stdout());
    for redirect in redirects {
        if matches!(redirect.kind, RedirectKind::Output | RedirectKind::Append) {
            output = Box::new(open(redirect)?);
        }
    }
    Ok(output)
}
