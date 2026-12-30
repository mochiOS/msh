#[cfg(mochios_verified_launch_probe_305)]
#[path = "../../../services/posix/tests/support/verified_launch_msh_305.rs"]
mod verified_launch_probe;
#[cfg(mochios_process_domain_probe_308)]
#[path = "../../../services/posix/tests/support/process_domain_msh_308.rs"]
mod process_domain_probe;
#[cfg(mochios_command_search_probe_309)]
#[path = "../../../services/posix/tests/support/command_search_msh_309.rs"]
mod command_search_probe;
#[cfg(mochios_pty_launch_probe_310)]
#[path = "../../../services/posix/tests/support/pty_launch_msh_310.rs"]
mod pty_launch_probe;

use std::env;
use std::ffi::CString;
use std::fs;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

mod command;
use syntax::environment;
mod job_state;
mod pty_shell;
mod syntax;

use mochi_user_platform as platform;
use mochi_user_syscall as syscall;
use mochios_capability_protocol::{
    CAPABILITY_DECISION_OPCODE, CapabilityClass, CapabilityDecision, CapabilityDecisionRequest,
    CapabilityPromptRequest,
};

const EVENT_KIND_KEY: u16 = 1;
const FLAG_PRESS: u16 = 1 << 0;
const INPUT_MOD_CONTROL: u32 = 1 << 1;
const EAGAIN: i32 = 11;

const KEY_BACKSPACE: u16 = 2;
const KEY_TAB: u16 = 3;
const KEY_ENTER: u16 = 4;
const KEY_ESCAPE: u16 = 1;
const KEY_A: u16 = 32;
const KEY_N: u16 = 45;
const KEY_S: u16 = 50;
const KEY_U: u16 = 52;
const KEY_Y: u16 = 56;
const SPAWN_APP_OPCODE: u32 = 0x4150_5053;
const CAPABILITY_SERVICE_NAME: &str = "capability.service";
const EXEC_MANIFEST_ENV_PREFIX: &str = "__MNU_EXEC_ENV=";
const SESSION_ENVIRONMENT_NAMES: [&str; 4] = ["HOME", "USER", "LOGNAME", "SHELL"];
const MAX_APP_METADATA_BYTES: usize = 64 * 1024;
const IPC_BUFFER_SIZE: usize = 2048;
const TTY_OUTPUT_MAGIC: &[u8; 4] = b"TOUT";
const STDIO_INPUT_ARG: &str = "--stdio-input";
const STDIN_FD: libc::c_int = 0;
const MAX_STDIO_EVENTS_PER_TICK: usize = 256;

static SHELL_ENDPOINT: AtomicU64 = AtomicU64::new(0);
static INPUT_ENDPOINT: AtomicU64 = AtomicU64::new(0);

enum InputMode {
    TtyEndpoint(u64),
    Stdio,
    Pty { login: bool },
}

struct StdioInput {
    bytes: [u8; core::mem::size_of::<InputEvent>()],
    length: usize,
}

impl StdioInput {
    fn new() -> io::Result<Self> {
        let flags = unsafe { libc::fcntl(STDIN_FD, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(STDIN_FD, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            bytes: [0; core::mem::size_of::<InputEvent>()],
            length: 0,
        })
    }

    fn poll(&mut self) -> io::Result<Option<InputEvent>> {
        self.poll_raw()
    }

    fn poll_interrupt(&mut self) -> io::Result<bool> {
        for _ in 0..MAX_STDIO_EVENTS_PER_TICK {
            let Some(event) = self.poll_raw()? else {
                break;
            };
            if is_interrupt_event(event) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn poll_raw(&mut self) -> io::Result<Option<InputEvent>> {
        let remaining = self.bytes.len() - self.length;
        let read = unsafe {
            libc::read(
                STDIN_FD,
                self.bytes[self.length..].as_mut_ptr().cast(),
                remaining,
            )
        };
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "terminal input closed",
            ));
        }
        if read < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(EAGAIN) || error.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(error);
        }

        self.length += read as usize;
        if self.length != self.bytes.len() {
            return Ok(None);
        }
        self.length = 0;
        Ok(Some(InputEvent::decode(&self.bytes)))
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputEvent {
    kind: u16,
    flags: u16,
    keycode: u16,
    detail: u16,
    codepoint: u32,
    value_x: i32,
    value_y: i32,
    value_z: i32,
    modifiers: u32,
    reserved: u32,
}

impl InputEvent {
    fn decode(bytes: &[u8; 32]) -> Self {
        Self {
            kind: u16::from_le_bytes([bytes[0], bytes[1]]),
            flags: u16::from_le_bytes([bytes[2], bytes[3]]),
            keycode: u16::from_le_bytes([bytes[4], bytes[5]]),
            detail: u16::from_le_bytes([bytes[6], bytes[7]]),
            codepoint: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            value_x: i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            value_y: i32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            value_z: i32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
            modifiers: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            reserved: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PromptDecision {
    AllowOnce,
    AllowForProcess,
    AllowPersistently,
    AllowAllUserGrantable,
    Deny,
}

#[derive(Clone, Copy)]
struct PendingPrompt {
    sender: u64,
    request: CapabilityPromptRequest,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SpawnAppRequestHeader {
    opcode: u32,
    shell_endpoint: u64,
    interactive: u8,
    reserved: [u8; 7],
}

#[derive(Clone, Debug, Default)]
struct ExecutionPromptPolicy {
    deny_prompts: bool,
    allow_all_user: bool,
    background: bool,
    allow_session: Vec<String>,
}

#[derive(Clone, Copy, Default)]
struct FontMetrics {
    width: usize,
    height: usize,
}

fn load_font_metrics(path: &str) -> io::Result<FontMetrics> {
    let text = fs::read_to_string(path)?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("FONTBOUNDINGBOX ") {
            let mut parts = rest.split_whitespace();
            let width = parts
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(8);
            let height = parts
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(8);
            return Ok(FontMetrics { width, height });
        }
    }
    Ok(FontMetrics {
        width: 8,
        height: 8,
    })
}

fn prompt_string() -> String {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    format!("{} $ ", cwd.display())
}

fn print_prompt() -> io::Result<()> {
    write!(io::stdout(), "{}", prompt_string())?;
    io::stdout().flush()
}

fn print_ipc_payload(bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    io::stdout().write_all(bytes)?;
    if !bytes.ends_with(b"\n") {
        io::stdout().write_all(b"\n")?;
    }
    io::stdout().flush()
}

fn print_tty_output(bytes: &[u8]) -> io::Result<bool> {
    if bytes.len() < TTY_OUTPUT_MAGIC.len() || &bytes[..TTY_OUTPUT_MAGIC.len()] != TTY_OUTPUT_MAGIC
    {
        return Ok(false);
    }
    print_ipc_payload(&bytes[TTY_OUTPUT_MAGIC.len()..])?;
    Ok(true)
}

fn print_capability_prompt(request: &CapabilityPromptRequest) -> io::Result<()> {
    let executable = request
        .executable_path()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let capability = request
        .capability()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let resource = request
        .resource_path()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
        .unwrap_or("(none)");
    println!();
    println!("{executable} is requesting an additional permission.");
    println!();
    println!("Permission:");
    println!("  {capability}");
    println!();
    println!("Resource:");
    println!("  {resource}");
    println!();
    println!("[y] Allow once");
    println!("[s] Allow for this process");
    println!("[a] Always allow this permission");
    println!("[u] Allow all user-grantable permissions without asking again");
    println!("[n] Deny");
    io::stdout().flush()
}

fn decision_from_key(ch: char) -> Option<PromptDecision> {
    match ch {
        'y' | 'Y' => Some(PromptDecision::AllowOnce),
        's' | 'S' => Some(PromptDecision::AllowForProcess),
        'a' | 'A' => Some(PromptDecision::AllowPersistently),
        'u' | 'U' => Some(PromptDecision::AllowAllUserGrantable),
        'n' | 'N' => Some(PromptDecision::Deny),
        _ => None,
    }
}

fn prompt_decision_value(decision: PromptDecision) -> u32 {
    match decision {
        PromptDecision::AllowOnce => CapabilityDecision::AllowOnce as u32,
        PromptDecision::AllowForProcess => CapabilityDecision::AllowForProcess as u32,
        PromptDecision::AllowPersistently => CapabilityDecision::AllowPersistently as u32,
        PromptDecision::AllowAllUserGrantable => CapabilityDecision::AllowAllUserGrantable as u32,
        PromptDecision::Deny => CapabilityDecision::Deny as u32,
    }
}

fn capability_decision(decision: PromptDecision) -> CapabilityDecision {
    match decision {
        PromptDecision::AllowOnce => CapabilityDecision::AllowOnce,
        PromptDecision::AllowForProcess => CapabilityDecision::AllowForProcess,
        PromptDecision::AllowPersistently => CapabilityDecision::AllowPersistently,
        PromptDecision::AllowAllUserGrantable => CapabilityDecision::AllowAllUserGrantable,
        PromptDecision::Deny => CapabilityDecision::Deny,
    }
}

fn erase_last_character() -> io::Result<()> {
    print!("\u{8} \u{8}");
    io::stdout().flush()
}

fn resolve_command_path(cmd: &str) -> io::Result<String> {
    let path = if cmd.contains('/') {
        let path = PathBuf::from(cmd);
        if cmd.ends_with(".app") {
            resolve_app_entry(&path)?
        } else {
            path
        }
    } else if cmd.ends_with(".app") {
        resolve_app_entry(&PathBuf::from("/applications").join(cmd))?
    } else {
        // Leave PATH search to the shared POSIX exec/spawn implementation.
        return Ok(cmd.to_owned());
    };

    Ok(path.to_string_lossy().into_owned())
}

fn resolve_app_entry(app_root: &Path) -> io::Result<PathBuf> {
    let manifest_path = app_root.join("manifest.toml");
    let manifest =
        read_text_file_bounded(&manifest_path, MAX_APP_METADATA_BYTES).map_err(|_| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{}: app manifest.toml not found", app_root.display()),
            )
        })?;

    let entry = parse_toml_string_field(&manifest, "entry")
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: app entry not found", app_root.display()),
            )
        })?;

    let entry_path = PathBuf::from(entry);
    if entry_path.is_absolute() {
        Ok(entry_path)
    } else {
        Ok(app_root.join(entry_path))
    }
}

fn read_text_file_bounded(path: &Path, max_bytes: usize) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: app metadata too large", path.display()),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: invalid utf-8", path.display()),
        )
    })
}

fn parse_toml_string_field(content: &str, key: &str) -> Option<String> {
    for line in content.lines() {
        let Some((field, value)) = line.trim().split_once('=') else {
            continue;
        };
        if field.trim() != key {
            continue;
        }
        return parse_toml_string_literal(value);
    }
    None
}

fn parse_toml_string_literal(value: &str) -> Option<String> {
    let value = value.trim();
    if !value.starts_with('"') {
        return None;
    }
    let mut output = String::new();
    let mut chars = value[1..].chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(output),
            '\\' => match chars.next()? {
                '"' => output.push('"'),
                '\\' => output.push('\\'),
                'n' => output.push('\n'),
                'r' => output.push('\r'),
                't' => output.push('\t'),
                other => output.push(other),
            },
            other => output.push(other),
        }
    }
    None
}

fn change_dir(target: &str) -> io::Result<()> {
    let c_target = CString::new(target)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let rc = unsafe { libc::chdir(c_target.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn parse_external_options(argv: &[String]) -> io::Result<(ExecutionPromptPolicy, &[String])> {
    let mut policy = ExecutionPromptPolicy::default();
    let mut index = 0;
    while index < argv.len() {
        match argv[index].as_str() {
            "--deny-prompts" => {
                policy.deny_prompts = true;
                index += 1;
            }
            "--allow-all-user" => {
                policy.allow_all_user = true;
                index += 1;
            }
            "--background" => {
                policy.background = true;
                index += 1;
            }
            "--allow-session" => {
                let Some(capability) = argv.get(index + 1) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--allow-session requires capability",
                    ));
                };
                policy.allow_session.push(capability.clone());
                index += 2;
            }
            "--" => {
                index += 1;
                break;
            }
            _ => break,
        }
    }
    Ok((policy, &argv[index..]))
}

fn prompt_policy_decision(
    policy: &ExecutionPromptPolicy,
    request: &CapabilityPromptRequest,
) -> Option<PromptDecision> {
    if policy.deny_prompts {
        return Some(PromptDecision::Deny);
    }
    if policy.allow_all_user && request.capability_class == CapabilityClass::UserGrantable {
        return Some(PromptDecision::AllowAllUserGrantable);
    }
    let capability = match request.capability() {
        Ok(capability) => capability,
        Err(_) => return None,
    };
    if policy
        .allow_session
        .iter()
        .any(|allowed| allowed.as_str() == capability)
    {
        return Some(PromptDecision::AllowForProcess);
    }
    None
}

fn spawn_external(
    argv: &[String],
    policy: &ExecutionPromptPolicy,
    foreground_input: Option<&mut StdioInput>,
    redirects: &[syntax::Redirect],
) -> io::Result<()> {
    if argv.is_empty() {
        return Ok(());
    }
    if policy.background && policy.allow_session.is_empty() && !policy.allow_all_user {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "--background requires --allow-session or --allow-all-user",
        ));
    }

    let is_app_bundle = argv[0].ends_with(".app");
    let path = resolve_command_path(&argv[0])?;
    let shell_endpoint = SHELL_ENDPOINT.load(Ordering::Relaxed);
    let shell_endpoint_str = shell_endpoint.to_string();
    let prompt_mode = if policy.deny_prompts {
        String::from("deny")
    } else {
        String::from("interactive")
    };

    if policy.background {
        eprintln!("msh: background launch path for {}", argv[0]);
        let mut command = command::create(&path, &argv[1..], &shell_endpoint_str, &prompt_mode);
        if !is_app_bundle {
            environment::apply(&mut command);
        }
        apply_redirects(&mut command, redirects)?;
        let mut child = command.spawn()?;
        return wait_foreground_child(&mut child, policy, None);
    }

    if is_app_bundle {
        let pid = spawn_app_bundle_with_prompt(
            &path,
            &argv[1..],
            &shell_endpoint_str,
            prompt_mode.as_str(),
            policy,
        )?;
        eprintln!("msh: launched app pid={pid}");
        return Ok(());
    }

    let mut command = command::create(&path, &argv[1..], &shell_endpoint_str, &prompt_mode);
    environment::apply(&mut command);
    apply_redirects(&mut command, redirects)?;
    let mut child = command.spawn()?;
    wait_foreground_child(&mut child, policy, foreground_input)
}

fn apply_redirects(command: &mut Command, redirects: &[syntax::Redirect]) -> io::Result<()> {
    for redirect in redirects {
        match redirect.kind {
            syntax::RedirectKind::Input => {
                command.stdin(Stdio::from(File::open(&redirect.path)?));
            }
            syntax::RedirectKind::Output => {
                command.stdout(Stdio::from(
                    OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(&redirect.path)?,
                ));
            }
            syntax::RedirectKind::Append => {
                command.stdout(Stdio::from(
                    OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&redirect.path)?,
                ));
            }
        }
    }
    Ok(())
}

fn builtin_output(redirects: &[syntax::Redirect]) -> io::Result<Box<dyn Write>> {
    let mut output: Box<dyn Write> = Box::new(io::stdout());
    for redirect in redirects {
        match redirect.kind {
            syntax::RedirectKind::Input => {}
            syntax::RedirectKind::Output => {
                output = Box::new(
                    OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(&redirect.path)?,
                );
            }
            syntax::RedirectKind::Append => {
                output = Box::new(
                    OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&redirect.path)?,
                );
            }
        }
    }
    Ok(output)
}

fn execute_pipeline(
    pipeline: &syntax::Pipeline,
    foreground_input: Option<&mut StdioInput>,
) -> io::Result<()> {
    let mut children: Vec<(Child, ExecutionPromptPolicy)> = Vec::new();
    let mut previous_stdout = None;

    for (index, command_spec) in pipeline.commands.iter().enumerate() {
        let (policy, parsed_argv) = parse_external_options(&command_spec.argv)?;
        if parsed_argv.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty pipeline command"));
        }
        let mut argv = parsed_argv.to_vec();
        argv[0] = match argv[0].as_str() {
            "cd" | "exit" | "export" | "unset" => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} cannot be used in a pipeline", argv[0]),
                ));
            }
            program if program.ends_with(".app") => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "applications cannot be used in a pipeline",
                ));
            }
            program => resolve_command_path(program)?,
        };
        let shell_endpoint = SHELL_ENDPOINT.load(Ordering::Relaxed).to_string();
        let prompt_mode = if policy.deny_prompts { "deny" } else { "interactive" };
        let mut command = command::create(&argv[0], &argv[1..], &shell_endpoint, prompt_mode);
        if let Some(stdout) = previous_stdout.take() {
            command.stdin(Stdio::from(stdout));
        } else if index != 0 {
            command.stdin(Stdio::null());
        }
        let last = index + 1 == pipeline.commands.len();
        if !last {
            command.stdout(Stdio::piped());
        }
        environment::apply(&mut command);
        apply_redirects(&mut command, &command_spec.redirects)?;
        let mut child = command.spawn()?;
        previous_stdout = if last { None } else { child.stdout.take() };
        children.push((child, policy));
    }

    let Some((mut last, last_policy)) = children.pop() else {
        return Ok(());
    };
    wait_foreground_child(&mut last, &last_policy, foreground_input)?;
    for (mut child, _) in children {
        let _ = child.wait();
    }
    Ok(())
}

fn encode_nul_list(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(item.as_bytes());
        out.push(0);
    }
    out
}

fn spawn_app_bundle_manifest(
    path: &str,
    args: &[String],
    shell_endpoint: &str,
    prompt_mode: &str,
) -> io::Result<i32> {
    let endpoint = syscall::call2(
        syscall::SyscallNumber::FindProcessByName,
        CAPABILITY_SERVICE_NAME.as_ptr() as u64,
        CAPABILITY_SERVICE_NAME.len() as u64,
    )
    .map_err(sys_error_to_io)?;
    if endpoint == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "capability.service not found",
        ));
    }

    let mut exec_args = Vec::with_capacity(args.len() + SESSION_ENVIRONMENT_NAMES.len() + 1);
    exec_args.push(path.to_string());
    for name in SESSION_ENVIRONMENT_NAMES {
        if let Ok(value) = env::var(name) {
            exec_args.push(format!("{EXEC_MANIFEST_ENV_PREFIX}{name}={value}"));
        }
    }
    exec_args.extend(args.iter().cloned());
    let args_nul = encode_nul_list(&exec_args);

    let interactive = if prompt_mode == "interactive" {
        1u8
    } else {
        0u8
    };
    let shell_endpoint = shell_endpoint
        .parse::<u64>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid shell endpoint"))?;
    let header = SpawnAppRequestHeader {
        opcode: SPAWN_APP_OPCODE,
        shell_endpoint,
        interactive,
        reserved: [0; 7],
    };
    let mut request =
        Vec::with_capacity(core::mem::size_of::<SpawnAppRequestHeader>() + args_nul.len());
    request.extend_from_slice(unsafe {
        core::slice::from_raw_parts(
            (&header as *const SpawnAppRequestHeader).cast::<u8>(),
            core::mem::size_of::<SpawnAppRequestHeader>(),
        )
    });
    request.extend_from_slice(&args_nul);

    let mut reply = [0u8; 16];
    let msg = syscall::call5(
        syscall::SyscallNumber::IpcCall,
        endpoint,
        request.as_ptr() as u64,
        request.len() as u64,
        reply.as_mut_ptr() as u64,
        reply.len() as u64,
    )
    .map_err(sys_error_to_io)?;
    let len = (msg & 0xffff_ffff) as usize;
    if len < 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid capability.service reply",
        ));
    }
    let status = u64::from_le_bytes(
        reply[..8]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid status"))?,
    );
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }

    let pid = u64::from_le_bytes(
        reply[8..16]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid pid"))?,
    );
    if pid == 0 || pid > i32::MAX as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "capability.service returned invalid pid",
        ));
    }
    Ok(pid as i32)
}

fn run_command(line: &str, foreground_input: Option<&mut StdioInput>) -> io::Result<bool> {
    let pipeline = match syntax::parse_pipeline(line) {
        Ok(pipeline) => pipeline,
        Err(error) => {
            eprintln!("msh: syntax error: {error}");
            return Ok(true);
        }
    };
    run_parsed(&pipeline, foreground_input)
}

fn run_parsed(pipeline: &syntax::Pipeline, foreground_input: Option<&mut StdioInput>) -> io::Result<bool> {
    if pipeline.background {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "background jobs require a POSIX terminal",
        ));
    }
    if pipeline.commands.len() > 1 {
        if let Err(error) = execute_pipeline(pipeline, foreground_input) {
            eprintln!("msh: {error}");
        }
        return Ok(true);
    }
    let Some(command) = pipeline.commands.first() else {
        return Ok(true);
    };
    let argv = &command.argv;
    if argv.is_empty() {
        return Ok(true);
    }

    match argv[0].as_str() {
        "exit" => Ok(false),
        "export" | "unset" => environment::builtin(command),
        "ps" => {
            let mut output = builtin_output(&command.redirects)?;
            let mut records = vec![0; syscall::PROCESS_INFO_RECORD_SIZE * 256];
            let count = syscall::call2(syscall::SyscallNumber::ListProcesses,
                records.as_mut_ptr() as u64, records.len() as u64)
                .map_err(|_| io::Error::other("process list unavailable"))?;
            writeln!(output, "PID     MiB  NAME")?;
            for row in records.chunks_exact(syscall::PROCESS_INFO_RECORD_SIZE).take(count as usize) {
                let field = |i: usize| u64::from_ne_bytes(row[i..i+8].try_into().unwrap());
                let name = String::from_utf8_lossy(row[48..].split(|b| *b == 0).next().unwrap());
                if field(0) == 0 || field(16) == 4 || !name.to_lowercase().contains(
                    &argv.get(1).map(|v| v.to_lowercase()).unwrap_or_default()) { continue; }
                let name: String = name.chars().filter(|c| !c.is_control()).collect();
                writeln!(output, "{:<6} {:>4}  {}", field(0), field(32) >> 20, name)?;
            }
            Ok(true)
        }
        "kill" => {
            let (signal, pid) = match &argv[1..] {
                [pid] => (15, pid),
                [flag, pid] => (flag.strip_prefix('-').and_then(|n| n.parse::<i32>().ok())
                    .filter(|n| (0..=64).contains(n)).ok_or_else(|| io::Error::other("invalid signal"))?, pid),
                _ => return Err(io::Error::other("usage: kill [-signal] pid")),
            };
            let pid = pid.parse::<i32>().ok().filter(|p| *p > 1)
                .ok_or_else(|| io::Error::other("expected a single positive pid above 1"))?;
            // POSIX checks the calling session and signal permission.
            if unsafe { libc::kill(pid, signal) } != 0 { return Err(io::Error::last_os_error()); }
            Ok(true)
        }
        "echo" => {
            let mut output = builtin_output(&command.redirects)?;
            writeln!(output, "{}", argv[1..].join(" "))?;
            Ok(true)
        }
        "pwd" => {
            let mut output = builtin_output(&command.redirects)?;
            writeln!(output, "{}", env::current_dir()?.display())?;
            Ok(true)
        }
        "cd" => {
            let target = argv.get(1).map(String::as_str).unwrap_or("/");
            let path = std::path::Path::new(target);

            change_dir(target)?;
            Ok(true)
        }
        _ => {
            let (policy, external_argv) = parse_external_options(&argv)?;
            if external_argv.is_empty() {
                println!(
                    "usage: [--deny-prompts] [--allow-session capability] [--allow-all-user] [--background] command [args...]"
                );
                return Ok(true);
            }
            if let Err(error) = spawn_external(
                external_argv,
                &policy,
                foreground_input,
                &command.redirects,
            ) {
                eprintln!("{}: {error}", external_argv[0]);
            }
            Ok(true)
        }
    }
}

fn handle_key_event(line: &mut String, event: InputEvent) -> io::Result<Option<String>> {
    if event.kind != EVENT_KIND_KEY || (event.flags & FLAG_PRESS) == 0 {
        return Ok(None);
    }

    if is_interrupt_event(event) {
        line.clear();
        println!("^C");
        return Ok(Some(String::new()));
    }

    if event.codepoint != 0 {
        if let Some(ch) = char::from_u32(event.codepoint) {
            line.push(ch);
            print!("{ch}");
            io::stdout().flush()?;
        }
        return Ok(None);
    }

    match event.keycode {
        KEY_BACKSPACE => {
            if line.pop().is_some() {
                erase_last_character()?;
            }
            Ok(None)
        }
        KEY_ENTER => {
            println!();
            let completed = line.clone();
            line.clear();
            Ok(Some(completed))
        }
        KEY_TAB => {
            for _ in 0..4 {
                line.push(' ');
            }
            print!("    ");
            io::stdout().flush()?;
            Ok(None)
        }
        _ => Ok(None),
    }
}

fn handle_prompt_key_event(
    prompt: &PendingPrompt,
    event: InputEvent,
) -> io::Result<Option<PromptDecision>> {
    if event.kind != EVENT_KIND_KEY || (event.flags & FLAG_PRESS) == 0 {
        return Ok(None);
    }

    if let Some(ch) = char::from_u32(event.codepoint) {
        if let Some(decision) = decision_from_key(ch) {
            return Ok(Some(decision));
        }
    }

    match event.keycode {
        KEY_Y => Ok(Some(PromptDecision::AllowOnce)),
        KEY_S => Ok(Some(PromptDecision::AllowForProcess)),
        KEY_A => Ok(Some(PromptDecision::AllowPersistently)),
        KEY_U => Ok(Some(PromptDecision::AllowAllUserGrantable)),
        KEY_N => Ok(Some(PromptDecision::Deny)),
        KEY_ENTER | KEY_ESCAPE => Ok(Some(PromptDecision::Deny)),
        _ => {
            let _ = prompt;
            Ok(None)
        }
    }
}

fn handle_terminal_input(
    line: &mut String,
    prompt: &mut Option<PendingPrompt>,
    event: InputEvent,
    foreground_input: Option<&mut StdioInput>,
) -> io::Result<bool> {
    if let Some(current) = prompt.as_ref().copied() {
        if let Some(decision) = handle_prompt_key_event(&current, event)? {
            *prompt = None;
            reply_prompt(&current, decision);
            print_prompt()?;
        }
        return Ok(true);
    }

    let Some(command) = handle_key_event(line, event)? else {
        return Ok(true);
    };
    match run_command(&command, foreground_input) {
        Ok(false) => return Ok(false),
        Ok(true) => {}
        Err(error) => eprintln!("msh: {error}"),
    }
    print_prompt()?;
    Ok(true)
}

fn reply_prompt(prompt: &PendingPrompt, decision: PromptDecision) {
    let decision = authorize_prompt_decision(prompt, decision).unwrap_or(PromptDecision::Deny);
    let mut reply = [0u8; 8];
    reply[..4].copy_from_slice(&prompt_decision_value(decision).to_le_bytes());
    let _ = syscall::call3(
        syscall::SyscallNumber::IpcReply,
        prompt.sender,
        reply.as_ptr() as u64,
        reply.len() as u64,
    );
}

fn authorize_prompt_decision(
    prompt: &PendingPrompt,
    decision: PromptDecision,
) -> io::Result<PromptDecision> {
    if matches!(decision, PromptDecision::Deny) {
        return Ok(PromptDecision::Deny);
    }

    let endpoint = syscall::call2(
        syscall::SyscallNumber::FindProcessByName,
        CAPABILITY_SERVICE_NAME.as_ptr() as u64,
        CAPABILITY_SERVICE_NAME.len() as u64,
    )
    .map_err(sys_error_to_io)?;
    let request = CapabilityDecisionRequest {
        opcode: CAPABILITY_DECISION_OPCODE,
        decision: capability_decision(decision),
        // The capability service resolves this unforgeable IPC endpoint back
        // to the process that made the original prompt request.
        reserved: prompt.sender,
        request: prompt.request,
    };
    let mut reply = [0u8; 8];
    let msg = syscall::call5(
        syscall::SyscallNumber::IpcCall,
        endpoint,
        (&request as *const CapabilityDecisionRequest) as u64,
        core::mem::size_of::<CapabilityDecisionRequest>() as u64,
        reply.as_mut_ptr() as u64,
        reply.len() as u64,
    )
    .map_err(sys_error_to_io)?;
    let len = (msg & 0xffff_ffff) as usize;
    if len < 8 {
        return Ok(PromptDecision::Deny);
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&reply[..8]);
    if u64::from_le_bytes(raw) == 0 {
        Ok(decision)
    } else {
        Ok(PromptDecision::Deny)
    }
}

fn sys_error_to_io(err: syscall::SysError) -> io::Error {
    io::Error::from_raw_os_error(err.errno().unwrap_or(syscall::EIO) as i32)
}

fn ipc_create() -> io::Result<u64> {
    syscall::call2(syscall::SyscallNumber::IpcCreate, 0, 0).map_err(sys_error_to_io)
}

fn current_thread_id() -> io::Result<u64> {
    platform::process::current_thread_id().map_err(sys_error_to_io)
}

fn ipc_send(endpoint: u64, bytes: &[u8]) -> io::Result<()> {
    syscall::call3(
        syscall::SyscallNumber::IpcSend,
        endpoint,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
    )
    .map(|_| ())
    .map_err(sys_error_to_io)
}

fn ipc_wait(endpoint: u64, buf: &mut [u8]) -> io::Result<u64> {
    syscall::call3(
        syscall::SyscallNumber::IpcWait,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        endpoint,
    )
    .map_err(sys_error_to_io)
}

fn ipc_try_wait(buf: &mut [u8]) -> io::Result<Option<u64>> {
    match syscall::call3(
        syscall::SyscallNumber::IpcWait,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
    ) {
        Ok(msg) => {
            if msg as u32 as usize == core::mem::size_of::<InputEvent>() {
                let input = INPUT_ENDPOINT.load(Ordering::Relaxed);
                if input == 0 || msg >> 32 != input {
                    return Ok(None);
                }
            }
            Ok(Some(msg))
        }
        Err(err) if err.native_error() == Some(syscall::NativeError::NotReady) => Ok(None),
        Err(err) => Err(sys_error_to_io(err)),
    }
}

// The POSIX terminal path never treats stdin or an arbitrary key packet as
// consent. New grants require the broker's protected presenter/input route.
fn drain_terminal_feedback() -> io::Result<()> {
    let mut buffer = [0; IPC_BUFFER_SIZE];
    for _ in 0..16 {
        let Some(message) = ipc_try_wait(&mut buffer)? else {
            break;
        };
        let length = (message as u32 as usize).min(buffer.len());
        let payload = &buffer[..length];
        if let Some(request) = parse_capability_request(payload) {
            reply_prompt(
                &PendingPrompt { sender: message >> 32, request },
                PromptDecision::Deny,
            );
        } else if !print_tty_output(payload)? && length != core::mem::size_of::<InputEvent>() {
            print_ipc_payload(payload)?;
        }
    }
    Ok(())
}

fn wait_foreground_child(
    child: &mut Child,
    policy: &ExecutionPromptPolicy,
    mut foreground_input: Option<&mut StdioInput>,
) -> io::Result<()> {
    let mut buf = [0u8; IPC_BUFFER_SIZE];
    let mut prompt: Option<PendingPrompt> = None;

    loop {
        if let Some(input) = foreground_input.as_deref_mut()
            && input.poll_interrupt()?
        {
            interrupt_foreground(child.id() as i32)?;
        }
        if let Some(msg) = ipc_try_wait(&mut buf)? {
            let len = (msg & 0xffff_ffff) as usize;
            let sender = msg >> 32;
            let payload = &buf[..len.min(buf.len())];
            if print_tty_output(payload)? {
                continue;
            }
            if len == core::mem::size_of::<InputEvent>() {
                let event = unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<InputEvent>()) };
                if is_interrupt_event(event) {
                    interrupt_foreground(child.id() as i32)?;
                    continue;
                }
                if let Some(current) = prompt.as_ref().copied() {
                    if let Some(decision) = handle_prompt_key_event(&current, event)? {
                        prompt = None;
                        reply_prompt(&current, decision);
                    }
                    continue;
                }
            }

            if let Some(request) = parse_capability_request(payload) {
                let current = PendingPrompt {
                    sender: msg >> 32,
                    request,
                };
                if let Some(decision) = prompt_policy_decision(policy, &current.request) {
                    reply_prompt(&current, decision);
                    if policy.background {
                        return Ok(());
                    }
                } else {
                    print_capability_prompt(&current.request)?;
                    prompt = Some(current);
                }
            } else {
                print_ipc_payload(payload)?;
            }
        }

        match child.try_wait() {
            Ok(Some(_status)) => {
                if prompt.is_some() {
                    println!();
                }
                return Ok(());
            }
            Ok(None) => {
                let _ = syscall::call0(syscall::SyscallNumber::ThreadYield);
            }
            Err(error)
                if policy.background
                    || error.raw_os_error() == Some(EAGAIN)
                    || error.kind() == io::ErrorKind::WouldBlock =>
            {
                let _ = syscall::call0(syscall::SyscallNumber::ThreadYield);
            }
            Err(error) => return Err(error),
        }
    }
}

fn wait_foreground_pid(pid: i32, policy: &ExecutionPromptPolicy) -> io::Result<()> {
    let mut buf = [0u8; IPC_BUFFER_SIZE];
    let mut prompt: Option<PendingPrompt> = None;

    loop {
        if let Some(msg) = ipc_try_wait(&mut buf)? {
            let len = (msg & 0xffff_ffff) as usize;
            let sender = msg >> 32;
            let payload = &buf[..len.min(buf.len())];
            if print_tty_output(payload)? {
                continue;
            }
            if let Some(current) = prompt.as_ref().copied() {
                if len == core::mem::size_of::<InputEvent>() {
                    let event =
                        unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<InputEvent>()) };
                    if let Some(decision) = handle_prompt_key_event(&current, event)? {
                        prompt = None;
                        reply_prompt(&current, decision);
                    }
                    continue;
                }
            }

            if let Some(request) = parse_capability_request(payload) {
                let current = PendingPrompt {
                    sender: msg >> 32,
                    request,
                };
                if let Some(decision) = prompt_policy_decision(policy, &current.request) {
                    reply_prompt(&current, decision);
                    if policy.background {
                        return Ok(());
                    }
                } else {
                    print_capability_prompt(&current.request)?;
                    prompt = Some(current);
                }
            } else {
                print_ipc_payload(payload)?;
            }
        }

        let mut status = 0;
        let wait_result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if wait_result == pid {
            if prompt.is_some() {
                println!();
            }
            return Ok(());
        }
        if wait_result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(EAGAIN) || error.kind() == io::ErrorKind::WouldBlock {
                let _ = syscall::call0(syscall::SyscallNumber::ThreadYield);
            } else {
                return Err(error);
            }
        } else {
            let _ = syscall::call0(syscall::SyscallNumber::ThreadYield);
        }
    }
}

fn is_interrupt_event(event: InputEvent) -> bool {
    event.kind == EVENT_KIND_KEY
        && (event.flags & FLAG_PRESS) != 0
        && (event.modifiers & INPUT_MOD_CONTROL) != 0
        && matches!(char::from_u32(event.codepoint), Some('c' | 'C'))
}

fn interrupt_foreground(pid: i32) -> io::Result<()> {
    println!("^C");
    if unsafe { libc::kill(pid, libc::SIGINT) } == 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(error)
        }
    }
}

fn spawn_app_bundle_with_prompt(
    path: &str,
    args: &[String],
    shell_endpoint: &str,
    prompt_mode: &str,
    policy: &ExecutionPromptPolicy,
) -> io::Result<i32> {
    let mut pipe_fds = [0; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let read_fd = pipe_fds[0];
    let write_fd = pipe_fds[1];
    if unsafe { libc::fcntl(read_fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        return Err(error);
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        return Err(error);
    }
    if pid == 0 {
        unsafe {
            libc::close(read_fd);
        }
        let result = spawn_app_bundle_manifest(path, args, shell_endpoint, prompt_mode);
        let value = match result {
            Ok(child_pid) => child_pid as i64,
            Err(error) => -(error.raw_os_error().unwrap_or(1) as i64),
        };
        let bytes = value.to_le_bytes();
        let _ = unsafe { libc::write(write_fd, bytes.as_ptr().cast(), bytes.len()) };
        unsafe {
            libc::close(write_fd);
            libc::_exit(0);
        }
    }
    unsafe {
        libc::close(write_fd);
    }
    let result = wait_app_bundle_launch_result(pid, read_fd, policy);
    unsafe {
        libc::close(read_fd);
    }
    result
}

fn wait_app_bundle_launch_result(
    child_pid: libc::pid_t,
    read_fd: i32,
    policy: &ExecutionPromptPolicy,
) -> io::Result<i32> {
    let mut buf = [0u8; IPC_BUFFER_SIZE];
    let mut prompt: Option<PendingPrompt> = None;
    let mut launch_result = [0u8; 8];
    let mut launch_len = 0usize;

    loop {
        if launch_len < launch_result.len() {
            let remaining = launch_result.len() - launch_len;
            let n = unsafe {
                libc::read(
                    read_fd,
                    launch_result[launch_len..].as_mut_ptr().cast(),
                    remaining,
                )
            };
            if n > 0 {
                launch_len += n as usize;
            } else if n == 0 {
                if launch_len == launch_result.len() {
                    let value = i64::from_le_bytes(launch_result);
                    if value >= 0 {
                        return Ok(value as i32);
                    }
                    return Err(io::Error::from_raw_os_error((-value) as i32));
                }
            } else {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(EAGAIN) {
                    return Err(error);
                }
            }
        }

        if let Some(msg) = ipc_try_wait(&mut buf)? {
            let len = (msg & 0xffff_ffff) as usize;
            let sender = msg >> 32;
            let payload = &buf[..len.min(buf.len())];
            if print_tty_output(payload)? {
                continue;
            }
            if let Some(current) = prompt.as_ref().copied() {
                if len == core::mem::size_of::<InputEvent>() {
                    let event =
                        unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<InputEvent>()) };
                    if let Some(decision) = handle_prompt_key_event(&current, event)? {
                        prompt = None;
                        reply_prompt(&current, decision);
                    }
                    continue;
                }
            }

            if let Some(request) = parse_capability_request(payload) {
                let current = PendingPrompt { sender, request };
                if let Some(decision) = prompt_policy_decision(policy, &current.request) {
                    reply_prompt(&current, decision);
                } else {
                    print_capability_prompt(&current.request)?;
                    prompt = Some(current);
                }
            } else {
                print_ipc_payload(payload)?;
            }
        }

        let mut status = 0;
        let wait_result = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
        if wait_result == child_pid && launch_len == launch_result.len() {
            let value = i64::from_le_bytes(launch_result);
            if value >= 0 {
                return Ok(value as i32);
            }
            return Err(io::Error::from_raw_os_error((-value) as i32));
        }
        if wait_result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(EAGAIN) && error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
        }

        let _ = syscall::call0(syscall::SyscallNumber::ThreadYield);
    }
}

fn parse_input_mode() -> io::Result<InputMode> {
    let mut args = env::args();
    let _program = args.next();
    let argument = args.next();
    if argument.as_deref() == Some("--login-tty") {
        return Ok(InputMode::Pty { login: true });
    }
    if argument.is_none() && unsafe { libc::isatty(0) } == 1 {
        return Ok(InputMode::Pty { login: false });
    }
    let argument = argument
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing endpoint arg"))?;
    if argument == STDIO_INPUT_ARG {
        return Ok(InputMode::Stdio);
    }
    argument
        .parse::<u64>()
        .map(InputMode::TtyEndpoint)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid endpoint arg"))
}

fn parse_capability_request(buf: &[u8]) -> Option<CapabilityPromptRequest> {
    mochios_capability_protocol::decode_request(buf).ok()
}

fn main() -> io::Result<()> {
    let _font = load_font_metrics("/system/resources/msh/ter-u12b.bdf").unwrap_or(FontMetrics {
        width: 8,
        height: 8,
    });
    let input_mode = parse_input_mode()?;
    let endpoint = ipc_create()?;
    SHELL_ENDPOINT.store(endpoint, Ordering::Relaxed);
    if let InputMode::Pty { login } = input_mode {
        return pty_shell::run(login);
    }
    #[cfg(mochios_pty_launch_probe_310)]
    if env::args().any(|argument| argument == "--pty-launch-child-310") {
        pty_launch_probe::run();
    }
    #[cfg(mochios_command_search_probe_309)]
    command_search_probe::run();
    #[cfg(mochios_process_domain_probe_308)]
    process_domain_probe::run();
    #[cfg(mochios_verified_launch_probe_305)]
    verified_launch_probe::run(endpoint);
    let mut stdio_input = match input_mode {
        InputMode::TtyEndpoint(tty_endpoint) => {
            let peer = platform::execution_peer::capture(tty_endpoint).map_err(sys_error_to_io)?;
            let context = &peer.context;
            if context.provenance != 1
                || context.subject_key_id != [0; 32]
                || context.package_id.get(..context.package_id_len as usize)
                    != Some(b"org.mochios.tty")
                || context.developer_id.get(..context.developer_id_len as usize)
                    != Some(b"org.mochios.system")
            {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            INPUT_ENDPOINT.store(tty_endpoint, Ordering::Relaxed);
            let thread_id = current_thread_id()?;
            let mut shell_targets = [0u8; 16];
            shell_targets[..8].copy_from_slice(&endpoint.to_le_bytes());
            shell_targets[8..].copy_from_slice(&thread_id.to_le_bytes());
            ipc_send(tty_endpoint, &shell_targets)?;
            None
        }
        InputMode::Stdio => Some(StdioInput::new()?),
        InputMode::Pty { .. } => unreachable!(),
    };
    let mut line = String::new();
    let mut buf = [0u8; IPC_BUFFER_SIZE];
    let mut prompt: Option<PendingPrompt> = None;

    print_prompt()?;
    loop {
        let mut handled_stdio_input = false;
        if let Some(input) = stdio_input.as_mut() {
            for _ in 0..MAX_STDIO_EVENTS_PER_TICK {
                let Some(event) = input.poll()? else {
                    break;
                };
                handled_stdio_input = true;
                if !handle_terminal_input(&mut line, &mut prompt, event, Some(input))? {
                    return Ok(());
                }
            }
        }
        if handled_stdio_input {
            continue;
        }
        let Some(msg) = ipc_try_wait(&mut buf)? else {
            let _ = syscall::call0(syscall::SyscallNumber::ThreadYield);
            continue;
        };
        let len = (msg & 0xffff_ffff) as usize;
        let sender = msg >> 32;
        let payload = &buf[..len.min(buf.len())];
        if print_tty_output(payload)? {
            continue;
        }
        if prompt.is_none() {
            if len == core::mem::size_of::<InputEvent>() {
                let event = unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<InputEvent>()) };
                if !handle_terminal_input(&mut line, &mut prompt, event, None)? {
                    break;
                }
                continue;
            }
            if let Some(request) = parse_capability_request(payload) {
                let current = PendingPrompt { sender, request };
                print_capability_prompt(&current.request)?;
                prompt = Some(current);
                continue;
            }
            print_ipc_payload(payload)?;
            continue;
        }

        if prompt.is_some() {
            if len == core::mem::size_of::<InputEvent>() {
                let event = unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<InputEvent>()) };
                let _ = handle_terminal_input(&mut line, &mut prompt, event, None)?;
                continue;
            }
            if let Some(request) = parse_capability_request(payload) {
                let current = PendingPrompt { sender, request };
                print_capability_prompt(&current.request)?;
                prompt = Some(current);
            } else {
                print_ipc_payload(payload)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{EVENT_KIND_KEY, FLAG_PRESS, INPUT_MOD_CONTROL, InputEvent, is_interrupt_event};

    #[test]
    fn decodes_stdio_input_wire_as_little_endian() {
        let mut bytes = [0u8; 32];
        bytes[0..2].copy_from_slice(&EVENT_KIND_KEY.to_le_bytes());
        bytes[2..4].copy_from_slice(&FLAG_PRESS.to_le_bytes());
        bytes[4..6].copy_from_slice(&4u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&('x' as u32).to_le_bytes());
        bytes[24..28].copy_from_slice(&7u32.to_le_bytes());

        let event = InputEvent::decode(&bytes);

        assert_eq!(event.kind, EVENT_KIND_KEY);
        assert_eq!(event.flags, FLAG_PRESS);
        assert_eq!(event.keycode, 4);
        assert_eq!(event.codepoint, 'x' as u32);
        assert_eq!(event.modifiers, 7);
        assert_eq!(event.reserved, 0);
    }

    #[test]
    fn only_control_c_is_a_terminal_interrupt() {
        let interrupt = InputEvent {
            kind: EVENT_KIND_KEY,
            flags: FLAG_PRESS,
            codepoint: 'c' as u32,
            modifiers: INPUT_MOD_CONTROL,
            ..InputEvent::default()
        };
        assert!(is_interrupt_event(interrupt));
        assert!(!is_interrupt_event(InputEvent {
            modifiers: 0,
            ..interrupt
        }));
        assert!(!is_interrupt_event(InputEvent {
            codepoint: 'x' as u32,
            ..interrupt
        }));
    }
}
