#[path = "environment.rs"]
pub(crate) mod environment;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RedirectKind {
    Input,
    Output,
    Append,
    ErrorOutput,
    ErrorAppend,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Redirect {
    pub(crate) kind: RedirectKind,
    pub(crate) path: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CommandSpec {
    pub(crate) argv: Vec<String>,
    pub(crate) redirects: Vec<Redirect>,
    pub(crate) pipe_stderr: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pipeline {
    pub(crate) commands: Vec<CommandSpec>,
    pub(crate) background: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    Pipe,
    PipeBoth,
    Redirect(RedirectKind),
    Background,
}

pub(crate) fn parse_pipeline(source: &str) -> Result<Pipeline, String> {
    parse_with_status(source, &[])
}

pub(crate) fn parse_with_status(source: &str, status: &[i32]) -> Result<Pipeline, String> {
    let tokens = lex(source, status)?;
    let mut pipeline = Pipeline::default();
    let mut command = CommandSpec::default();
    let mut index = 0;
    while index < tokens.len() {
        match &tokens[index] {
            Token::Background => {
                if index + 1 != tokens.len() || command.argv.is_empty() {
                    return Err("'&' must terminate a command".into());
                }
                pipeline.background = true;
            }
            Token::Word(word) => command.argv.push(word.clone()),
            Token::Pipe | Token::PipeBoth => {
                command.pipe_stderr = tokens[index] == Token::PipeBoth;
                if command.pipe_stderr && command.redirects.iter().any(|r| r.kind != RedirectKind::Input) {
                    return Err("cannot combine |& with an output redirection".into());
                }
                if command.argv.is_empty() {
                    return Err("expected a command before '|'".into());
                }
                pipeline.commands.push(core::mem::take(&mut command));
            }
            Token::Redirect(kind) => {
                let Some(Token::Word(path)) = tokens.get(index + 1) else {
                    return Err("redirection requires a file path".into());
                };
                command.redirects.push(Redirect {
                    kind: kind.clone(),
                    path: path.clone(),
                });
                index += 1;
            }
        }
        index += 1;
    }
    if command.argv.is_empty() {
        if pipeline.commands.is_empty() {
            return Ok(pipeline);
        }
        return Err("expected a command after '|'".into());
    }
    if pipeline.commands.is_empty() && !pipeline.background
        && command.redirects.iter().any(|r| matches!(r.kind, RedirectKind::ErrorOutput | RedirectKind::ErrorAppend))
        && (matches!(command.argv[0].as_str(), "jobs" | "fg" | "bg" | "export" | "unset" |
            "echo" | "pwd" | "cd" | "exit" | "ps" | "kill") || command.argv[0].ends_with(".app"))
    {
        return Err("stderr redirection requires an external command".into());
    }
    pipeline.commands.push(command);
    Ok(pipeline)
}

fn lex(source: &str, status: &[i32]) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut index = 0;
    let mut single_quoted = false;
    let mut double_quoted = false;
    let mut word_started = false;

    while index < chars.len() {
        let character = chars[index];
        if single_quoted {
            if character == '\'' {
                single_quoted = false;
            } else {
                word.push(character);
            }
            index += 1;
            continue;
        }
        if double_quoted {
            match character {
                '"' => double_quoted = false,
                '\\' => {
                    index += 1;
                    let Some(escaped) = chars.get(index) else {
                        return Err("trailing escape in double-quoted string".into());
                    };
                    word.push(*escaped);
                }
                '$' => expand_variable(&chars, &mut index, &mut word, status)?,
                _ => word.push(character),
            }
            index += 1;
            continue;
        }

        match character {
            '\'' => {
                single_quoted = true;
                word_started = true;
            }
            '"' => {
                double_quoted = true;
                word_started = true;
            }
            '\\' => {
                index += 1;
                let Some(escaped) = chars.get(index) else {
                    return Err("trailing escape".into());
                };
                word.push(*escaped);
                word_started = true;
            }
            '$' => {
                expand_variable(&chars, &mut index, &mut word, status)?;
                word_started = true;
            }
            // An IO number must be literal, unquoted and immediately adjacent.
            '2' if !word_started && chars.get(index + 1) == Some(&'>') => {
                index += 1;
                let kind = if chars.get(index + 1) == Some(&'>') {
                    index += 1;
                    RedirectKind::ErrorAppend
                } else {
                    RedirectKind::ErrorOutput
                };
                tokens.push(Token::Redirect(kind));
            }
            '|' | '<' | '>' | '&' => {
                finish_word(&mut tokens, &mut word, &mut word_started);
                if character == '>' && chars.get(index + 1) == Some(&'>') {
                    tokens.push(Token::Redirect(RedirectKind::Append));
                    index += 1;
                } else {
                    tokens.push(match character {
                        '|' if chars.get(index + 1) == Some(&'&') => {
                            index += 1;
                            Token::PipeBoth
                        }
                        '|' => Token::Pipe,
                        '<' => Token::Redirect(RedirectKind::Input),
                        '>' => Token::Redirect(RedirectKind::Output),
                        '&' => Token::Background,
                        _ => unreachable!(),
                    });
                }
            }
            '#' if !word_started => break,
            value if value.is_whitespace() => {
                finish_word(&mut tokens, &mut word, &mut word_started);
            }
            _ => {
                word.push(character);
                word_started = true;
            }
        }
        index += 1;
    }
    if single_quoted || double_quoted {
        return Err("unterminated quoted string".into());
    }
    finish_word(&mut tokens, &mut word, &mut word_started);
    Ok(tokens)
}

fn finish_word(tokens: &mut Vec<Token>, word: &mut String, started: &mut bool) {
    if *started {
        tokens.push(Token::Word(core::mem::take(word)));
        *started = false;
    }
}

fn expand_variable(chars: &[char], index: &mut usize, output: &mut String, status: &[i32]) -> Result<(), String> {
    let start = *index + 1;
    if let Some(code) = status.last() {
        let width = if chars.get(start) == Some(&'?') {
            1
        } else if chars[start..].starts_with(&['{', '?', '}']) {
            3
        } else {
            0
        };
        if width > 0 {
            output.push_str(&code.to_string());
            *index += width;
            return Ok(());
        }
    }
    if chars.get(start) == Some(&'{') {
        let mut end = start + 1;
        while chars.get(end).is_some_and(|character| *character != '}') {
            end += 1;
        }
        if chars.get(end) != Some(&'}') {
            return Err("unterminated parameter expansion".into());
        }
        let name: String = chars[start + 1..end].iter().collect();
        if !status.is_empty() && name.starts_with("PIPESTATUS[") {
            let subscript = name["PIPESTATUS[".len()..].strip_suffix(']')
                .ok_or("expected closing bracket in PIPESTATUS")?;
            if subscript == "@" || subscript == "*" {
                for (position, value) in status.iter().enumerate() {
                    if position > 0 {
                        output.push(' ');
                    }
                    output.push_str(&value.to_string());
                }
            } else {
                let stage = subscript.parse::<usize>().map_err(|_| "invalid PIPESTATUS index")?;
                if let Some(value) = status.get(stage) {
                    output.push_str(&value.to_string());
                }
            }
            *index = end;
            return Ok(());
        }
        validate_variable_name(&name)?;
        output.push_str(&environment::value(&name));
        *index = end;
        return Ok(());
    }
    let mut end = start;
    while chars
        .get(end)
        .is_some_and(|character| character.is_ascii_alphanumeric() || *character == '_')
    {
        end += 1;
    }
    if end == start {
        output.push('$');
        return Ok(());
    }
    let name: String = chars[start..end].iter().collect();
    output.push_str(&environment::value(&name));
    *index = end - 1;
    Ok(())
}

pub(crate) fn validate_variable_name(name: &str) -> Result<(), String> {
    let mut characters = name.chars();
    if !characters
        .next()
        .is_some_and(|character| character.is_ascii_alphabetic() || character == '_')
        || !characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return Err(format!("invalid parameter name: {name}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_pipeline_status_by_stage() {
        let line = r#"echo "${PIPESTATUS[@]}" ${PIPESTATUS[1]} ${PIPESTATUS[3]} '${PIPESTATUS[0]}' $?"#;
        let parsed = parse_with_status(line, &[7, 9, 0]).unwrap();
        assert_eq!(parsed.commands[0].argv, ["echo", "7 9 0", "9", "", "${PIPESTATUS[0]}", "0"]);
        assert!(parse_with_status("echo ${PIPESTATUS[x]}", &[0]).is_err());
    }

    #[test]
    fn expands_foreground_status_only_in_expandable_words() {
        let parsed = parse_with_status(r#"echo $? "rc=${?}" '$?' \$? > file-$?"#, &[137]).unwrap();
        assert_eq!(parsed.commands[0].argv, ["echo", "137", "rc=137", "$?", "$?"]);
        assert_eq!(parsed.commands[0].redirects[0].path, "file-137");
        assert_eq!(parse_with_status("echo $?", &[0]).unwrap().commands[0].argv[1], "0");
        assert_eq!(parse_pipeline("echo $?").unwrap().commands[0].argv[1], "$?");
    }

    #[test]
    fn parses_quotes_pipeline_and_redirections() {
        let parsed = parse_pipeline("echo 'hello world' | cat > output.txt").unwrap();
        assert_eq!(parsed.commands.len(), 2);
        assert_eq!(parsed.commands[0].argv, ["echo", "hello world"]);
        assert_eq!(parsed.commands[1].argv, ["cat"]);
        assert_eq!(
            parsed.commands[1].redirects,
            [Redirect {
                kind: RedirectKind::Output,
                path: "output.txt".into()
            }]
        );
    }

    #[test]
    fn only_literal_adjacent_two_redirects_stderr() {
        let parsed = parse_pipeline("tool 2> 'err log' >out 2>>more").unwrap();
        let command = &parsed.commands[0];
        assert_eq!(command.argv, ["tool"]);
        assert_eq!(command.redirects[0].path, "err log");
        assert_eq!(command.redirects[0].kind, RedirectKind::ErrorOutput);
        assert_eq!(command.redirects[1].kind, RedirectKind::Output);
        assert_eq!(command.redirects[2].kind, RedirectKind::ErrorAppend);
        for input in ["tool 2 >out", "tool '2'>out", r"tool \2>out", "tool $?>out", "tool 12>out"] {
            let command = &parse_with_status(input, &[2]).unwrap().commands[0];
            assert_eq!(command.argv.len(), 2);
            assert_eq!(command.redirects[0].kind, RedirectKind::Output);
        }
        for input in ["tool 2>", "tool 2>>", "tool 2>&1", "exit 2>out"] {
            assert!(parse_pipeline(input).is_err());
        }
    }

    #[test]
    fn combined_pipe_only_binds_adjacent_unquoted_operators() {
        let parsed = parse_pipeline("tool '|&' <input |& cat | sink").unwrap();
        assert_eq!(parsed.commands[0].argv, ["tool", "|&"]);
        assert!(parsed.commands[0].pipe_stderr);
        assert!(!parsed.commands[1].pipe_stderr);
        assert!(!parsed.background);
        for input in ["tool |&", "tool | & cat", "tool 2>err |& cat", "tool >out |& cat"] {
            assert!(parse_pipeline(input).is_err(), "{input}");
        }
    }

    #[test]
    fn rejects_incomplete_syntax() {
        assert!(parse_pipeline("echo hello |").is_err());
        assert!(parse_pipeline("echo hello >").is_err());
        assert!(parse_pipeline("echo 'hello").is_err());
    }
}
