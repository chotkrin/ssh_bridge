//! bridge: Linux helper. Its only network connection is a private Unix socket
//! forwarded by the currently attached bssh/OpenSSH session.
mod common;
#[cfg(target_os = "linux")]
mod linux {
    use crate::common::*;
    use std::env;
    use std::fs::{self, OpenOptions};
    use std::io::{self, IsTerminal, Read, Write};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    static CANCEL: AtomicBool = AtomicBool::new(false);
    extern "C" {
        fn geteuid() -> u32;
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }
    extern "C" fn on_sigint(_: i32) {
        CANCEL.store(true, Ordering::Relaxed);
    }
    fn interrupted() -> Result<()> {
        if CANCEL.load(Ordering::Relaxed) {
            Err(err("cancelled by Ctrl-C"))
        } else {
            Ok(())
        }
    }
    fn home() -> Result<PathBuf> {
        env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| err("HOME not set"))
    }
    fn private_dir(p: &Path, create: bool) -> Result<()> {
        if create {
            let mut b = fs::DirBuilder::new();
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
            match b.create(p) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e),
            }
        }
        let m = fs::symlink_metadata(p)?;
        if !m.is_dir()
            || m.file_type().is_symlink()
            || m.uid() != unsafe { geteuid() }
            || m.mode() & 0o077 != 0
        {
            return Err(err(format!(
                "unsafe bridge state directory (must be user-owned, mode 0700): {}",
                p.display()
            )));
        }
        Ok(())
    }
    fn state() -> Result<PathBuf> {
        let p = home()?.join(".local/state/bssh");
        private_dir(&p, false)?;
        Ok(p)
    }
    fn session_dir() -> Result<PathBuf> {
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        let boot = boot.trim();
        if boot.len() != 36 || !boot.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(err("invalid Linux boot ID"));
        }
        let dir = state()?.join("sessions");
        private_dir(&dir, false)?;
        let dir = dir.join(boot);
        private_dir(&dir, true)?;
        Ok(dir)
    }
    fn token(client: &str) -> Result<String> {
        if !is_hex(client, 32) {
            return Err(err("invalid client ID"));
        }
        let p = state()?.join("clients");
        private_dir(&p, false)?;
        let p = p.join(client);
        let m = fs::symlink_metadata(&p)?;
        if !m.is_file()
            || m.file_type().is_symlink()
            || m.uid() != unsafe { geteuid() }
            || m.mode() & 0o077 != 0
            || m.len() > 128
        {
            return Err(err("unsafe client credential"));
        }
        let t = fs::read_to_string(p)?.trim().to_owned();
        if !is_hex(&t, 64) {
            return Err(err("invalid client credential"));
        }
        Ok(t)
    }
    fn socket_path(sid: &str) -> Result<PathBuf> {
        if !is_hex(sid, 32) {
            return Err(err("invalid session ID"));
        }
        let d = state()?.join("s");
        private_dir(&d, false)?;
        Ok(d.join(format!("{sid}.sock")))
    }
    #[derive(Clone, Debug)]
    struct Session {
        sid: String,
        client: String,
        tty: String,
        label: String,
    }
    fn open(s: &Session, op: u8) -> Result<UnixStream> {
        let path = socket_path(&s.sid)?;
        let m = fs::symlink_metadata(&path)?;
        if !m.file_type().is_socket() || m.uid() != unsafe { geteuid() } {
            return Err(err("invalid private forwarding socket"));
        }
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        hello(&mut stream, &token(&s.client)?, &s.sid, op)?;
        check_reply(&mut stream)?;
        Ok(stream)
    }
    struct Registration {
        record: PathBuf,
        socket: PathBuf,
    }
    impl Drop for Registration {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.record);
            let _ = fs::remove_file(&self.socket);
        }
    }
    fn session(args: &[String]) -> Result<i32> {
        if args.len() != 3
            || !is_hex(&args[0], 32)
            || !is_hex(&args[1], 32)
            || args[2].is_empty()
            || args[2].len() > 48
            || !args[2]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(err("invalid session registration"));
        }
        let tty = env::var("SSH_TTY")
            .map_err(|_| err("No SSH_TTY; bssh requires an interactive terminal"))?;
        if tty.contains('\n') || tty.contains('\r') {
            return Err(err("invalid SSH_TTY"));
        }
        let s = Session {
            sid: args[0].clone(),
            client: args[1].clone(),
            tty,
            label: args[2].clone(),
        };
        // Prove that the reverse forward really reaches this session before registering it.
        let mut ready = false;
        let mut last = String::new();
        for _ in 0..3 {
            match open(&s, PING) {
                Ok(_) => {
                    ready = true;
                    break;
                }
                Err(e) => last = e.to_string(),
            }
            thread::sleep(Duration::from_millis(150));
        }
        if !ready {
            return Err(err(format!("SSH reverse socket unavailable: {last}. Check server StreamLocal forwarding support and HOME socket filesystem.")));
        }
        let record = session_dir()?.join(format!("{}.session", s.sid));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&record)?;
        let _reg = Registration {
            record,
            socket: socket_path(&s.sid)?,
        };
        writeln!(f, "{}\n{}\n{}", s.client, s.tty, s.label)?;
        f.sync_all()?;
        drop(f);
        let shell = env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into());
        let mut paths = vec![home()?.join(".local/bin")];
        if let Some(p) = env::var_os("PATH") {
            paths.extend(env::split_paths(&p));
        }
        let path = env::join_paths(paths).map_err(|_| err("invalid PATH"))?;
        eprintln!("[bssh] Bridge ready: upload | upload -d | download FILE... | bridge list");
        // Keep the parent alive to clean the registration. Interactive child owns its shell job control.
        let status = Command::new(shell).arg("-l").env("PATH", path).status()?;
        Ok(status.code().unwrap_or(1))
    }
    fn records() -> Result<Vec<Session>> {
        let mut files = Vec::new();
        for item in fs::read_dir(session_dir()?)? {
            let item = item?;
            let m = fs::symlink_metadata(item.path())?;
            if !m.is_file()
                || m.file_type().is_symlink()
                || m.uid() != unsafe { geteuid() }
                || m.mode() & 0o077 != 0
                || m.len() > 512
            {
                continue;
            }
            files.push((m.modified().unwrap_or(std::time::UNIX_EPOCH), item.path()));
        }
        files.sort_by(|a, b| b.0.cmp(&a.0));
        let mut out = Vec::new();
        for (_, p) in files.into_iter().take(128) {
            if p.extension().and_then(|x| x.to_str()) != Some("session") {
                continue;
            }
            let sid = match p.file_stem().and_then(|x| x.to_str()) {
                Some(v) if is_hex(v, 32) => v.to_owned(),
                _ => continue,
            };
            let raw = match fs::read_to_string(&p) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let v: Vec<_> = raw.lines().collect();
            if v.len() != 3 || !is_hex(v[0], 32) {
                continue;
            }
            out.push(Session {
                sid,
                client: v[0].into(),
                tty: v[1].into(),
                label: v[2].into(),
            });
        }
        Ok(out)
    }
    fn live() -> Result<Vec<Session>> {
        let records = records()?;
        let mut out = Vec::new();
        // Ping registrations in bounded parallel groups. Never trust saved records without a live handshake.
        for group in records.chunks(16) {
            let mut workers = Vec::new();
            for s in group.iter().cloned() {
                workers.push(thread::spawn(move || {
                    if open(&s, PING).is_ok() {
                        Some(s)
                    } else {
                        None
                    }
                }));
            }
            for w in workers {
                if let Ok(Some(s)) = w.join() {
                    out.push(s);
                }
            }
        }
        Ok(out)
    }
    fn attached_ttys() -> Vec<String> {
        if let Ok(pane) = env::var("TMUX_PANE") {
            // SSH_TTY inside an old tmux pane may be stale. Query attached clients instead.
            if let Ok(output) = Command::new("tmux")
                .args(["display-message", "-p", "-t", &pane, "#{session_id}"])
                .output()
            {
                if output.status.success() {
                    let id = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                    if !id.is_empty() {
                        if let Ok(o) = Command::new("tmux")
                            .args(["list-clients", "-t", &id, "-F", "#{client_tty}"])
                            .output()
                        {
                            if o.status.success() {
                                return String::from_utf8_lossy(&o.stdout)
                                    .lines()
                                    .map(str::to_owned)
                                    .collect();
                            }
                        }
                    }
                }
            }
            return Vec::new();
        }
        // Do not fall back to SSH_TTY when TMUX is present but TMUX_PANE is absent.
        if env::var_os("TMUX").is_some() {
            return Vec::new();
        }
        env::var("SSH_TTY").ok().into_iter().collect()
    }
    fn print_sessions(s: &[Session]) {
        for (i, s) in s.iter().enumerate() {
            eprintln!(
                "  {}. {} / {} / {}",
                i + 1,
                safe_text(&s.label, 60),
                safe_text(&s.tty, 80),
                &s.sid[..8]
            );
        }
    }
    fn unique_match(live: &[Session], ttys: &[String]) -> Option<Session> {
        if ttys.len() != 1 {
            return None;
        }
        let mut matching = live.iter().filter(|s| ttys.contains(&s.tty));
        let first = matching.next()?;
        if matching.next().is_none() {
            Some(first.clone())
        } else {
            None
        }
    }
    fn choose_session() -> Result<Session> {
        let live = live()?;
        if live.is_empty() {
            return Err(err(
                "No live bridge on this node. Connect with bssh HOST, then reattach tmux.",
            ));
        }
        let ttys = attached_ttys();
        // If more than one tmux client is attached, never infer which client typed the command,
        // even if only one of the attached clients has a bridge.
        if let Some(s) = unique_match(&live, &ttys) {
            return Ok(s);
        }
        if !io::stdin().is_terminal() {
            return Err(err(
                "Cannot safely choose client without an interactive terminal",
            ));
        }
        eprintln!("Choose the PC/session that should receive the file dialog (Enter cancels):");
        print_sessions(&live);
        eprint!("Client number: ");
        io::stderr().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let n = line
            .trim()
            .parse::<usize>()
            .map_err(|_| err("cancelled or invalid client number"))?;
        live.get(
            n.checked_sub(1)
                .ok_or_else(|| err("invalid client number"))?,
        )
        .cloned()
        .ok_or_else(|| err("invalid client number"))
    }
    fn select_files() -> Result<Vec<PathBuf>> {
        if !io::stdin().is_terminal() {
            return Err(err("download without arguments requires a terminal"));
        }
        // Interactive, in-shell selector. Users can always give shell-expanded glob arguments.
        let mut dir = env::current_dir()?;
        loop {
            eprintln!(
                "\nRemote directory: {}",
                safe_text(&dir.to_string_lossy(), 300)
            );
            let mut list = Vec::new();
            for e in fs::read_dir(&dir)? {
                let e = e?;
                let m = fs::symlink_metadata(e.path())?;
                if !linklike(&m) && (m.is_file() || m.is_dir()) {
                    list.push((e.path(), m.is_dir()));
                }
            }
            list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            if list.len() > 500 {
                eprintln!(
                    "Showing first 500 entries; use download PATTERN for larger directories."
                );
                list.truncate(500);
            }
            for (i, (p, d)) in list.iter().enumerate() {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                eprintln!(
                    "  {:>3}  {}{}",
                    i + 1,
                    safe_text(&name, 180),
                    if *d { "/" } else { "" }
                );
            }
            eprintln!("Numbers to download (e.g. 1,3), cd NUMBER, .., or Enter to cancel:");
            eprint!("> ");
            io::stderr().flush()?;
            let mut input = String::new();
            io::stdin().read_line(&mut input)?;
            let input = input.trim();
            if input.is_empty() {
                return Err(err("cancelled"));
            }
            if input == ".." {
                if let Some(parent) = dir.parent() {
                    dir = parent.to_owned();
                }
                continue;
            }
            if let Some(n) = input.strip_prefix("cd ") {
                if let Ok(i) = n.trim().parse::<usize>() {
                    if let Some((p, true)) = i.checked_sub(1).and_then(|j| list.get(j)) {
                        dir = p.clone();
                        continue;
                    }
                }
                eprintln!("Choose a directory number.");
                continue;
            }
            let mut paths = Vec::new();
            let mut valid = true;
            for s in input
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|s| !s.is_empty())
            {
                if let Some((p, _)) = s
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| i.checked_sub(1))
                    .and_then(|i| list.get(i))
                {
                    if !paths.contains(p) {
                        paths.push(p.clone());
                    }
                } else {
                    valid = false;
                    break;
                }
            }
            if valid && !paths.is_empty() {
                return Ok(paths);
            }
            eprintln!("Invalid selection.");
        }
    }
    // The short socket timeout makes Ctrl-C responsive even when the Windows file dialog is open.
    // Timeouts are per blocked operation, not total file size/duration.
    struct Interruptible(UnixStream);
    impl Read for Interruptible {
        fn read(&mut self, b: &mut [u8]) -> Result<usize> {
            let start = Instant::now();
            loop {
                interrupted()?;
                match self.0.read(b) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) && start.elapsed() < Duration::from_secs(900) =>
                    {
                        continue
                    }
                    r => return r,
                }
            }
        }
    }
    impl Write for Interruptible {
        fn write(&mut self, b: &[u8]) -> Result<usize> {
            let start = Instant::now();
            loop {
                interrupted()?;
                match self.0.write(b) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) && start.elapsed() < Duration::from_secs(60) =>
                    {
                        continue
                    }
                    r => return r,
                }
            }
        }
        fn flush(&mut self) -> Result<()> {
            interrupted()?;
            self.0.flush()
        }
    }
    fn transfer_stream(s: &Session, op: u8) -> Result<Interruptible> {
        let stream = open(s, op)?;
        stream.set_read_timeout(Some(Duration::from_millis(250)))?;
        stream.set_write_timeout(Some(Duration::from_millis(250)))?;
        Ok(Interruptible(stream))
    }
    struct Progress {
        total: u64,
        done: u64,
        start: Instant,
        last: Instant,
    }
    impl Progress {
        fn new(total: u64) -> Self {
            let now = Instant::now();
            Self {
                total,
                done: 0,
                start: now,
                last: now,
            }
        }
        fn update(&mut self, n: u64) {
            self.done = self.done.saturating_add(n);
            if self.last.elapsed() >= Duration::from_millis(700) {
                self.show();
                self.last = Instant::now();
            }
        }
        fn show(&self) {
            let secs = self.start.elapsed().as_secs_f64().max(0.001);
            let percent = if self.total == 0 {
                100.0
            } else {
                self.done as f64 / self.total as f64 * 100.0
            };
            eprint!(
                "\r[bssh] {:5.1}%  {:.1}/{:.1} MiB  {:.1} MiB/s   ",
                percent,
                self.done as f64 / 1048576.0,
                self.total as f64 / 1048576.0,
                self.done as f64 / 1048576.0 / secs
            );
            let _ = io::stderr().flush();
        }
        fn finish(&self, ok: bool) {
            self.show();
            eprintln!(
                "\n[bssh] {}",
                if ok {
                    "completed"
                } else {
                    "interrupted; earlier completed files remain"
                }
            );
        }
    }
    fn do_upload(args: &[String]) -> Result<()> {
        let folders = match args {
            [] => false,
            [a] if a == "-d" || a == "--dir" => true,
            _ => return Err(err("usage: upload [-d]")),
        };
        let session = choose_session()?;
        unsafe {
            signal(2, on_sigint);
        }
        let mut s = transfer_stream(&session, UPLOAD)?;
        let cwd = env::current_dir()?;
        write_str(&mut s, &cwd.to_string_lossy())?;
        write_u8(&mut s, if folders { 1 } else { 0 })?;
        s.flush()?;
        eprintln!(
            "[bssh] Select {} on {} (Ctrl-C cancels this request).",
            if folders { "folders" } else { "files" },
            safe_text(&session.label, 60)
        );
        check_reply(&mut s)?;
        let entries = recv_manifest(&mut s)?;
        if let Err(e) = preflight(&cwd, &entries) {
            let msg = e.to_string();
            reply(&mut s, Err(e))?;
            return Err(err(msg));
        }
        let mut p = Progress::new(validate_manifest(&entries)?);
        reply(&mut s, Ok(()))?;
        let result = receive_body(&mut s, &cwd, &entries, |n| p.update(n));
        p.finish(result.is_ok());
        result
    }
    fn do_download(args: &[String]) -> Result<()> {
        let mut paths = Vec::new();
        let mut flags = true;
        for a in args {
            if flags && a == "--" {
                flags = false;
                continue;
            }
            if flags && (a == "-r" || a == "--recursive") {
                continue;
            }
            if flags && a.starts_with('-') {
                return Err(err(
                    "unknown download flag; use download -- FILENAME for names beginning with '-'",
                ));
            }
            paths.push(PathBuf::from(a));
        }
        if paths.is_empty() {
            paths = select_files()?;
        }
        let plan = make_plan(&paths)?;
        let entries = manifest(&plan);
        let total = validate_manifest(&entries)?;
        let session = choose_session()?;
        unsafe {
            signal(2, on_sigint);
        }
        let mut s = transfer_stream(&session, DOWNLOAD)?;
        write_str(&mut s, &env::current_dir()?.to_string_lossy())?;
        send_manifest(&mut s, &entries)?;
        eprintln!(
            "[bssh] Select save directory on {} (Ctrl-C cancels this request).",
            safe_text(&session.label, 60)
        );
        check_reply(&mut s)?;
        let mut p = Progress::new(total);
        let result = send_body(&mut s, &plan, |n| p.update(n));
        p.finish(result.is_ok());
        result
    }
    #[cfg(test)]
    mod routing_tests {
        use super::*;
        fn s(tty: &str) -> Session {
            Session {
                sid: String::from("0"),
                client: String::from("0"),
                tty: tty.into(),
                label: "PC".into(),
            }
        }
        #[test]
        fn selects_only_unique_attached_tty() {
            let sessions = vec![s("/dev/pts/1"), s("/dev/pts/2")];
            assert_eq!(
                unique_match(&sessions, &["/dev/pts/2".into()]).unwrap().tty,
                "/dev/pts/2"
            );
            assert!(unique_match(&sessions, &["/dev/pts/9".into()]).is_none());
            assert!(unique_match(&sessions, &["/dev/pts/1".into(), "/dev/pts/2".into()]).is_none());
            assert!(
                unique_match(&[s("/dev/pts/1"), s("/dev/pts/1")], &["/dev/pts/1".into()]).is_none()
            );
        }
    }
    pub fn run() -> Result<i32> {
        let mut args = env::args();
        let name = args.next().unwrap_or_else(|| "bridge".into());
        let exe = Path::new(&name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("bridge");
        let mut a: Vec<_> = args.collect();
        let cmd = match exe {
            "upload" | "btrz" => "upload".to_owned(),
            "download" | "btsz" => "download".to_owned(),
            _ => {
                if a.is_empty() {
                    "--help".into()
                } else {
                    a.remove(0)
                }
            }
        };
        if cmd == "--version" {
            println!("bridge 0.1.0");
            return Ok(0);
        }
        match cmd.as_str(){
            "session"=>return session(&a),
            "upload"|"btrz"=>do_upload(&a)?,
            "download"|"btsz"=>do_download(&a)?,
            "list"|"status"=>{let s=live()?;if s.is_empty(){println!("No live bridge sessions on this node.");}else{print_sessions(&s);}},
            "--help"|"-h"=>println!("bridge 0.1.0\n  upload [-d]         Select local files/folders, upload to cwd\n  download [PATH...]  Select remote files (if omitted), choose local destination\n  bridge list        Live authenticated client sessions on this Linux node\n  btrz/btsz          Non-conflicting aliases\nNo overwrites; symlinks and nonportable names rejected."),
            _=>return Err(err("unknown command; bridge --help")),
        }
        Ok(0)
    }
}
#[cfg(target_os = "linux")]
fn main() {
    match linux::run() {
        Ok(n) => std::process::exit(n),
        Err(e) => {
            eprintln!("bridge: {}", common::safe_text(&e.to_string(), 900));
            std::process::exit(1);
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("bridge is the Linux-side helper. Run bssh on Windows.");
    std::process::exit(1);
}
