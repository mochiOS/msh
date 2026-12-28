//! Per-shell overrides. Do not mutate the process environment while other
//! threads may be reading it. Only ordinary CLI children inherit changes.
use std::{cell::RefCell, collections::BTreeMap, process::Command};

thread_local! {
    static OVERRIDES: RefCell<BTreeMap<String, Option<String>>> = const {
        RefCell::new(BTreeMap::new())
    };
}

pub(crate) fn value(name: &str) -> String {
    OVERRIDES.with_borrow(|vars| match vars.get(name) {
        Some(value) => value.clone().unwrap_or_default(),
        None => std::env::var(name).unwrap_or_default(),
    })
}

pub(crate) fn apply(command: &mut Command) {
    OVERRIDES.with_borrow(|vars| {
        for (name, value) in vars {
            if let Some(value) = value {
                command.env(name, value);
            } else {
                command.env_remove(name);
            }
        }
    });
}

pub(crate) fn builtin(command: &super::CommandSpec) -> std::io::Result<bool> {
    if !command.redirects.is_empty() {
        return Err(std::io::Error::other("environment changes do not support redirection"));
    }
    update(&command.argv).map_err(std::io::Error::other)?;
    Ok(true)
}

fn update(argv: &[String]) -> Result<(), String> {
    let export = argv[0] == "export";
    let usage = if export { "usage: export NAME=value ..." } else { "usage: unset NAME ..." };
    if argv.len() < 2 {
        return Err(usage.into());
    }
    // Validate the whole command before changing even the first variable.
    let mut changes = Vec::new();
    for arg in &argv[1..] {
        let (name, value) = if export {
            let (name, value) = arg.split_once('=').ok_or(usage)?;
            if value.contains('\0') {
                return Err("invalid environment value".into());
            }
            (name, Some(value.to_owned()))
        } else {
            (arg.as_str(), None)
        };
        super::validate_variable_name(name)?;
        if matches!(name, "MOCHI_SHELL_ENDPOINT" | "MOCHI_PROMPT_MODE" | "MOCHI_EXECUTABLE_PATH") {
            return Err(format!("{name} is managed by msh"));
        }
        changes.push((name.to_owned(), value));
    }
    OVERRIDES.with_borrow_mut(|vars| vars.extend(changes));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::parse_pipeline;

    #[test]
    fn expansion_and_command_environment_share_the_same_changes() {
        let run = |line: &str| update(&parse_pipeline(line).unwrap().commands[0].argv);
        run("export SDK='/a b' FLAGS=x=y EMPTY=").unwrap();
        run("export PATH=${SDK}/bin:$PATH").unwrap();
        assert!(value("PATH").starts_with("/a b/bin:"));
        assert!(run("export SDK=other 7bad=value").is_err());
        assert!(run("unset SDK MOCHI_SHELL_ENDPOINT").is_err());
        assert_eq!(parse_pipeline("echo $SDK ${FLAGS}").unwrap().commands[0].argv,
            ["echo", "/a b", "x=y"]);
        run("unset FLAGS").unwrap();
        let mut child = Command::new("cc");
        apply(&mut child);
        let vars: BTreeMap<_, _> = child.get_envs().collect();
        assert_eq!(vars[std::ffi::OsStr::new("FLAGS")], None);
        assert_eq!(vars[std::ffi::OsStr::new("EMPTY")], Some(std::ffi::OsStr::new("")));
    }
}
