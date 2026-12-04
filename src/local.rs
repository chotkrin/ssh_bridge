//! bssh: launch untouched system OpenSSH + a separate loopback transfer listener.
mod common;
#[cfg(windows)]
mod dialog;
#[cfg(target_os = "android")]
#[path = "dialog_android.rs"]
mod dialog;
#[cfg(not(any(windows, target_os = "android")))]
mod dialog {
    use crate::common::{err, Result};
    use std::path::PathBuf;
    pub fn pick(_: &str, _: bool, _: bool) -> Result<Vec<PathBuf>> {
        Err(err("native picker is implemented on Windows and Android"))
    }
}
use common::*;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::Duration;

const REMOTE_SOURCE: &str = include_str!("remote.rs");
const COMMON_SOURCE: &str = include_str!("common.rs");
const MAX_JOBS: usize = 8;

#[cfg(windows)]
fn random(n: usize) -> Result<String> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut std::ffi::c_void,
            buffer: *mut u8,
            len: u32,
            flags: u32,
        ) -> i32;
    }
    let mut b = vec![0u8; n];
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), n as u32, 2) };
    if status != 0 {
        return Err(err("Windows BCryptGenRandom failed"));
    }
    Ok(hex(&b))
}
#[cfg(not(windows))]
fn random(n: usize) -> Result<String> {
    use std::io::Read;
    let mut b = vec![0; n];
    fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(hex(&b))
}
fn root() -> Result<PathBuf> {
    let p = env::var_os("LOCALAPPDATA")
        .or_else(|| env::var_os("HOME"))
        .ok_or_else(|| err("LOCALAPPDATA/HOME is unavailable"))?;
    let p = PathBuf::from(p).join("RustSSHBridge");
    fs::create_dir_all(p.join("hosts"))?;
    Ok(p)
}
fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 200
        && !h.starts_with('-')
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@-:[]".contains(&b))
}
fn host_path(host: &str) -> Result<PathBuf> {
    // Filename is ASCII; identity is checked again when reading the record.
    let mut v = 0xcbf29ce484222325u64;
    for b in host.bytes() {
        v = (v ^ b as u64).wrapping_mul(0x100000001b3);
    }
    Ok(root()?.join("hosts").join(format!("{v:016x}.txt")))
}
#[derive(Clone)]
struct Host {
    name: String,
    client: String,
    token: String,
    socket_dir: String,
}
fn socket_dir_ok(s: &str) -> bool {
    s.starts_with('/')
        && s.ends_with("/.local/state/bssh/s")
        && s.len() + 1 + 32 + 5 < 108
        && !s.chars().any(|c| c.is_control() || c == ':' || c == '%')
}
fn load(host: &str) -> Result<Option<Host>> {
    let path = host_path(host)?;
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let lines: Vec<_> = raw.lines().collect();
    if lines.len() != 4
        || lines[0] != host
        || !is_hex(lines[1], 32)
        || !is_hex(lines[2], 64)
        || !socket_dir_ok(lines[3])
    {
        return Err(err("invalid local host registration; run bssh setup HOST after removing the invalid record"));
    }
    Ok(Some(Host {
        name: host.into(),
        client: lines[1].into(),
        token: lines[2].into(),
        socket_dir: lines[3].into(),
    }))
}
fn ssh() -> Command {
    // Explicit Windows system OpenSSH if installed; otherwise use PATH.
    #[cfg(windows)]
    if let Some(w) = env::var_os("SystemRoot") {
        let p = PathBuf::from(w).join("System32/OpenSSH/ssh.exe");
        if p.is_file() {
            return Command::new(p);
        }
    }
    Command::new("ssh")
}
fn ssh_options(cmd: &mut Command) -> &mut Command {
    cmd.args([
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
    ])
}
fn heredoc(script: &mut String, path: &str, contents: &str, delimiter: &str) -> Result<()> {
    if contents.lines().any(|l| l == delimiter) {
        return Err(err("embedded installer delimiter collision"));
    }
    script.push_str(&format!(
        "cat > {path} <<'{delimiter}'\n{contents}\n{delimiter}\n"
    ));
    Ok(())
}
fn base64(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4 + data.len() / 57);
    let mut col = 0;
    for b in data.chunks(3) {
        let x = b[0] as usize;
        let y = *b.get(1).unwrap_or(&0) as usize;
        let z = *b.get(2).unwrap_or(&0) as usize;
        for c in [
            A[x >> 2],
            A[((x & 3) << 4) | (y >> 4)],
            if b.len() > 1 {
                A[((y & 15) << 2) | (z >> 6)]
            } else {
                b'='
            },
            if b.len() > 2 { A[z & 63] } else { b'=' },
        ] {
            out.push(c as char);
            col += 1;
            if col == 76 {
                out.push('\n');
                col = 0;
            }
        }
    }
    out
}
fn setup(host: &str, binary: Option<&Path>) -> Result<Host> {
    let old = load(host)?;
    let (client, token) = match old {
        Some(ref h) => (h.client.clone(), h.token.clone()),
        None => (random(16)?, random(32)?),
    };
    let mut script = String::from(
        r#"set -eu
umask 077
state="$HOME/.local/state/bssh"
app="$HOME/.local/share/bssh"
mkdir -p "$HOME/.local/state" "$HOME/.local/share" "$HOME/.local/bin"
for d in "$state" "$state/clients" "$state/s" "$state/sessions" "$app"; do
    if [ -L "$d" ]; then echo "Refusing symlink: $d" >&2; exit 1; fi
    mkdir -p "$d"
    [ "$(stat -c %u "$d")" = "$(id -u)" ] || { echo "Not owned: $d" >&2; exit 1; }
    chmod 700 "$d"
done
case "$state/s" in *:*|*%*) echo 'Unsupported socket path' >&2; exit 1;; esac
[ "${#state}" -lt 68 ] || { echo 'HOME is too long for Unix socket forwarding' >&2; exit 1; }
tmp=$(mktemp -d "$app/build.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
"#,
    );
    // A new Android client can register against an already installed helper.
    // Do not rebuild or replace the shared remote binary just to add a phone.
    let reuse = cfg!(target_os = "android") && binary.is_none();
    if reuse {
        script.push_str(r#"if [ -x "$app/bridge" ] && [ "$("$app/bridge" --version 2>/dev/null)" = "bridge 0.1.0" ]; then
    echo 'Reusing installed bridge' >&2
else
"#);
    }
    if let Some(p) = binary {
        let m = fs::metadata(p)?;
        if m.len() > 40 * 1024 * 1024 {
            return Err(err("prebuilt binary too large"));
        }
        let bytes = fs::read(p)?;
        if !bytes.starts_with(b"\x7fELF") {
            return Err(err("prebuilt binary must be Linux ELF"));
        }
        let encoded = base64(&bytes);
        heredoc(
            &mut script,
            "\"$tmp/bridge.b64\"",
            &encoded,
            "BSSH_BINARY_END_7F",
        )?;
        script.push_str(
            "base64 -d \"$tmp/bridge.b64\" > \"$tmp/bridge\"\nchmod 700 \"$tmp/bridge\"\n",
        );
    } else {
        heredoc(
            &mut script,
            "\"$tmp/common.rs\"",
            COMMON_SOURCE,
            "BSSH_COMMON_END_7F",
        )?;
        heredoc(
            &mut script,
            "\"$tmp/remote.rs\"",
            REMOTE_SOURCE,
            "BSSH_REMOTE_END_7F",
        )?;
        script.push_str(r#"if command -v rustc >/dev/null 2>&1; then rc=rustc; elif [ -x "$HOME/.cargo/bin/rustc" ]; then rc="$HOME/.cargo/bin/rustc"; else
    echo 'Rust compiler missing on server. Install user-level Rust or use bssh setup HOST --binary PATH.' >&2; exit 1
fi
"$rc" --edition=2021 -C opt-level=2 "$tmp/remote.rs" -o "$tmp/bridge"
"#);
    }
    script.push_str(r#"[ "$("$tmp/bridge" --version)" = "bridge 0.1.0" ] || { echo "Incompatible bridge binary" >&2; exit 1; }
chmod 700 "$tmp/bridge"
mv -f "$tmp/bridge" "$app/bridge"
"#);
    if reuse {
        script.push_str("fi\n");
    }
    // Secrets are sent only in SSH stdin, never in process arguments or output.
    script.push_str(&format!("printf '%s\\n' '{token}' > \"$tmp/token\"\nchmod 600 \"$tmp/token\"\nmv -f \"$tmp/token\" \"$state/clients/{client}\"\n"));
    script.push_str(r#"for n in bridge upload download btrz btsz; do
    target="$HOME/.local/bin/$n"
    if [ -L "$target" ] && [ "$(readlink "$target")" = "$app/bridge" ]; then continue; fi
    if [ -e "$target" ] || [ -L "$target" ]; then echo "Preserving existing command: $target" >&2; continue; fi
    ln -s "$app/bridge" "$target"
done
printf 'BSSH_SOCKET_DIR=%s\n' "$state/s"
"#);
    eprintln!(
        "[bssh] First-time setup on {host}; this SSH login registers the client and prepares the remote helper."
    );
    let mut c = ssh();
    ssh_options(&mut c);
    c.args(["-T", host, "sh -s"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = c.spawn()?;
    let write_result = child
        .stdin
        .take()
        .ok_or_else(|| err("missing SSH stdin"))?
        .write_all(script.as_bytes());
    let result = child.wait_with_output()?;
    if !result.status.success() {
        return Err(err(format!("remote setup failed: {}", result.status)));
    }
    write_result?;
    let output = String::from_utf8_lossy(&result.stdout);
    let dir = output
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("BSSH_SOCKET_DIR="))
        .ok_or_else(|| err("remote setup did not return its socket directory"))?
        .to_owned();
    if !socket_dir_ok(&dir) {
        return Err(err("remote socket directory is invalid or too long"));
    }
    let h = Host {
        name: host.into(),
        client,
        token,
        socket_dir: dir,
    };
    let path = host_path(host)?;
    let tmp = path.with_extension(format!("{}.tmp", random(8)?));
    {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        write!(
            f,
            "{}\n{}\n{}\n{}\n",
            h.name, h.client, h.token, h.socket_dir
        )?;
        f.sync_all()?;
    }
    // Windows rename replaces existing regular files; no null backup-path calls.
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    eprintln!("[bssh] Installed. Existing trz/tsz commands were not modified.");
    Ok(h)
}
fn debug_enabled() -> bool {
    matches!(env::var("BSSH_DEBUG").as_deref(), Ok("1"))
}
fn log(s: &str) {
    if debug_enabled() {
        eprintln!("[bssh] {}", safe_text(s, 900));
    }
    if let Ok(p) = root() {
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(p.join("transfer.log"))
        {
            let _ = writeln!(
                f,
                "{} {}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                safe_text(s, 900)
            );
        }
    }
}
struct Service {
    host: Host,
    sid: String,
    picker: Mutex<()>,
    active: AtomicUsize,
    stop: AtomicBool,
}
struct Active(Arc<Service>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}
fn choose(service: &Service, title: &str, folders: bool, multi: bool) -> Result<Vec<PathBuf>> {
    // No queue of unwanted dialogs. A different pane can transfer once its picker closes.
    let _guard = service
        .picker
        .try_lock()
        .map_err(|_| err("another file dialog is already open"))?;
    if service.stop.load(Ordering::Acquire) {
        return Err(err("SSH session ended"));
    }
    let paths = dialog::pick(title, folders, multi)?;
    if paths.is_empty() {
        Err(err("file selection cancelled"))
    } else {
        Ok(paths)
    }
}
fn handle(mut s: TcpStream, service: &Service) -> Result<()> {
    // Winsock accept may inherit the listener's nonblocking mode.
    // read_exact/write_all require a blocking stream with timeouts here.
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_secs(4)))?;
    s.set_write_timeout(Some(Duration::from_secs(4)))?;
    s.set_nodelay(true)?;
    let op = authenticate(&mut s, &service.host.token, &service.sid)?;
    if debug_enabled() {
        eprintln!("[bssh] Handshake authenticated (operation {op})");
    }
    reply(&mut s, Ok(()))?;
    if op == PING {
        return Ok(());
    }
    s.set_read_timeout(Some(Duration::from_secs(900)))?;
    s.set_write_timeout(Some(Duration::from_secs(60)))?;
    let cwd = safe_text(&read_str(&mut s)?, 200);
    if op == UPLOAD {
        let folders = match read_u8(&mut s)? {
            0 => false,
            1 => true,
            _ => return Err(err("invalid upload mode")),
        };
        let title = format!(
            "Upload {} to {}:{}",
            if folders { "folder(s)" } else { "files" },
            service.host.name,
            cwd
        );
        let plan = match choose(service, &title, folders, true).and_then(|p| make_plan(&p)) {
            Ok(p) => p,
            Err(e) => {
                reply(&mut s, Err(e))?;
                return Ok(());
            }
        };
        reply(&mut s, Ok(()))?;
        send_manifest(&mut s, &manifest(&plan))?;
        check_reply(&mut s)?;
        send_body(&mut s, &plan, |_| {})?;
    } else {
        let entries = recv_manifest(&mut s)?;
        let bytes = validate_manifest(&entries)?;
        let sample = safe_text(&entries[0].rel, 70);
        let title = format!(
            "Save {} entries ({:.1} MiB) from {}:{} — {}",
            entries.len(),
            bytes as f64 / 1048576.0,
            service.host.name,
            cwd,
            sample
        );
        let dest = match choose(service, &title, true, false).and_then(|p| {
            let d = p.into_iter().next().ok_or_else(|| err("no folder"))?;
            preflight(&d, &entries)?;
            Ok(d)
        }) {
            Ok(d) => d,
            Err(e) => {
                reply(&mut s, Err(e))?;
                return Ok(());
            }
        };
        reply(&mut s, Ok(()))?;
        receive_body(&mut s, &dest, &entries, |_| {})?;
    }
    Ok(())
}
fn serve(l: TcpListener, service: Arc<Service>) {
    while !service.stop.load(Ordering::Acquire) {
        match l.accept() {
            Ok((s, _)) => {
                if debug_enabled() {
                    eprintln!("[bssh] Accepted reverse-forward TCP connection");
                }
                if service
                    .active
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        if n < MAX_JOBS {
                            Some(n + 1)
                        } else {
                            None
                        }
                    })
                    .is_err()
                {
                    log("connection rejected: transfer worker limit reached");
                    drop(s);
                    continue;
                }
                let service = service.clone();
                thread::spawn(move || {
                    let _guard = Active(service.clone());
                    if let Err(e) = handle(s, &service) {
                        log(&format!("transfer ended: {e}"));
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25))
            }
            Err(e) => {
                log(&format!("listener: {e}"));
                break;
            }
        }
    }
}
fn connect(h: Host) -> Result<i32> {
    let sid = random(16)?;
    let socket = format!("{}/{}.sock", h.socket_dir, sid);
    if socket.len() >= 108 {
        return Err(err("remote Unix socket path exceeds Linux limit"));
    }
    let l = TcpListener::bind("127.0.0.1:0")?;
    let port = l.local_addr()?.port();
    l.set_nonblocking(true)?;
    #[cfg(target_os = "android")]
    let computer = env::var("BSSH_CLIENT_LABEL").unwrap_or_else(|_| {
        Command::new("/system/bin/getprop")
            .arg("ro.product.model")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Android".into())
    });
    #[cfg(not(target_os = "android"))]
    let computer = env::var("COMPUTERNAME").unwrap_or_else(|_| "client".into());
    let label: String = computer
        .chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let service = Arc::new(Service {
        host: h.clone(),
        sid: sid.clone(),
        picker: Mutex::new(()),
        active: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
    });
    let listener = service.clone();
    let t = thread::spawn(move || serve(l, listener));
    // sid/client/label are constrained ASCII. The credential itself never enters argv.
    let remote = format!(
        "exec \"$HOME/.local/share/bssh/bridge\" session {sid} {} {label}",
        h.client
    );
    let mut c = ssh();
    ssh_options(&mut c);
    let forward = format!("{socket}:127.0.0.1:{port}");
    if debug_enabled() {
        eprintln!("[bssh] Debug: reverse forwarding {forward}");
        c.arg("-vv");
    }
    c.args([
        "-t",
        "-o",
        "ExitOnForwardFailure=yes",
        "-R",
        &forward,
        &h.name,
        &remote,
    ]);
    // All three terminal handles are inherited. No PTY parser or byte filtering.
    let status = c.status();
    service.stop.store(true, Ordering::Release);
    let _ = t.join();
    for _ in 0..40 {
        if service.active.load(Ordering::Acquire) == 0 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let status = status?;
    if !status.success() {
        eprintln!("[bssh] SSH exited ({status}). If forwarding was refused, ask the administrator about AllowStreamLocalForwarding; plain ssh is unchanged.");
    }
    Ok(status.code().unwrap_or(1))
}
fn run() -> Result<i32> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("bssh HOST\nbssh setup HOST [--binary LINUX_ELF]\nbssh --version\nReuses system OpenSSH config. First setup needs remote rustc (or --binary).\nRemote: upload, upload -d, download FILE..., download, bridge list");
        return Ok(0);
    }
    if args[0] == "--version" {
        println!("bssh 0.1.0");
        return Ok(0);
    }
    if args[0] == "setup" {
        if !(args.len() == 2 || (args.len() == 4 && args[2] == "--binary")) || !host_ok(&args[1]) {
            return Err(err("usage: bssh setup HOST [--binary LINUX_ELF]"));
        }
        setup(&args[1], args.get(3).map(Path::new))?;
        return Ok(0);
    }
    if args.len() != 1 || !host_ok(&args[0]) {
        return Err(err(
            "usage: bssh HOST (put custom SSH options in ~/.ssh/config)",
        ));
    }
    let h = match load(&args[0])? {
        Some(h) => h,
        None => setup(&args[0], None)?,
    };
    connect(h)
}
fn main() {
    match run() {
        Ok(n) => std::process::exit(n),
        Err(e) => {
            eprintln!("bssh: {}", safe_text(&e.to_string(), 900));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delayed_ping_on_nonblocking_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let token = "a".repeat(64);
        let sid = "b".repeat(32);
        let service = Service {
            host: Host {
                name: "test".into(),
                client: "c".repeat(32),
                token: token.clone(),
                socket_dir: String::new(),
            },
            sid: sid.clone(),
            picker: Mutex::new(()),
            active: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
        };
        let mut peer = TcpStream::connect(addr).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(6)))
            .unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(6)))
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let accepted = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline, "accept timed out");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        // Reproduce inherited nonblocking state even on platforms where accept
        // does not normally inherit it. Deliver the header in two pieces.
        accepted.set_nonblocking(true).unwrap();
        let worker = thread::spawn(move || handle(accepted, &service));
        let mut frame = Vec::new();
        hello(&mut frame, &token, &sid, PING).unwrap();
        peer.write_all(&frame[..3]).unwrap();
        thread::sleep(Duration::from_millis(200));
        peer.write_all(&frame[3..]).unwrap();
        check_reply(&mut peer).unwrap();
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn input_validation() {
        assert!(host_ok("user@cpusv06"));
        assert!(!host_ok("-oProxyCommand=x"));
        assert!(!host_ok("host;echo"));
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
    }
}
