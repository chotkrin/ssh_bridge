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
            let m = match fs::symlink_metadata(item.path()) {
                Ok(m) => m,
                // Another SSH session can disconnect during the scan.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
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
        for (_, p) in files {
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
    fn probe(records: &[Session]) -> Vec<Session> {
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
        out
    }
    fn live() -> Result<Vec<Session>> {
        Ok(probe(&records()?))
    }
    // Include clients of every session containing the pane (linked windows).
    // An empty/unknown tty must not be discarded: it prevents auto-routing.
    fn pane_client_ttys(pane: &str, panes: &str, clients: &str) -> Vec<String> {
        let mut sessions = Vec::new();
        for line in panes.lines() {
            let Some((id, session)) = line.split_once('\t') else {
                return Vec::new();
            };
            if id == pane {
                if session.is_empty() {
                    return Vec::new();
                }
                sessions.push(session);
            }
        }
        let mut ttys = Vec::new();
        for line in clients.lines() {
            let Some((session, tty)) = line.split_once('\t') else {
                return Vec::new();
            };
            if sessions.contains(&session) && !ttys.iter().any(|t| t == tty) {
                ttys.push(tty.to_owned());
            }
        }
        ttys
    }
    fn attached_ttys() -> Vec<String> {
        if env::var_os("TMUX").is_some() || env::var_os("TMUX_PANE").is_some() {
            let (Ok(tmux), Ok(pane)) = (env::var("TMUX"), env::var("TMUX_PANE")) else {
                return Vec::new();
            };
            // TMUX = socket path, server pid, session index. Honor -L/-S servers.
            let Some(socket) = tmux.rsplitn(3, ',').nth(2) else {
                return Vec::new();
            };
            let query = |args: &[&str]| -> Option<String> {
                let output = Command::new("tmux")
                    .args(["-S", socket])
                    .args(args)
                    .output()
                    .ok()?;
                if !output.status.success() {
                    return None;
                }
                String::from_utf8(output.stdout).ok()
            };
            let Some(panes) = query(&["list-panes", "-a", "-F", "#{pane_id}\t#{session_id}"]) else {
                return Vec::new();
            };
            let Some(clients) = query(&["list-clients", "-F", "#{session_id}\t#{client_tty}"]) else {
                return Vec::new();
            };
            return pane_client_ttys(&pane, &panes, &clients);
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
    // Records are newest-first. Every attached tty must be accounted for,
    // and all matching registrations must have the same authenticated client ID.
    // Hostname/label and tmux activity time are NOT device identities.
    fn auto_candidates<'a>(records: &'a [Session], ttys: &[String]) -> Option<Vec<&'a Session>> {
        if ttys.is_empty() || ttys.iter().any(|tty| tty.is_empty()) {
            return None;
        }
        let matching: Vec<_> = records.iter().filter(|s| ttys.contains(&s.tty)).collect();
        let first = matching.first()?;
        if !matching.iter().all(|s| s.client == first.client)
            || !ttys.iter().all(|tty| matching.iter().any(|s| &s.tty == tty))
        {
            return None;
        }
        Some(matching)
    }
    // Directly authenticate the real transfer stream. The peer cannot open a
    // file dialog until we send the request body, so trying another socket of
    // the SAME client after a failed handshake cannot duplicate a dialog.
    fn connect_candidates(candidates: &[&Session], op: u8) -> Result<(Session, Interruptible)> {
        let mut last = err("no matching session");
        for s in candidates {
            match transfer_stream(s, op) {
                Ok(stream) => return Ok(((**s).clone(), stream)),
                Err(e) => last = e,
            }
        }
        Err(err(format!(
            "Current PC bridge unavailable: {last}. Reconnect with bssh HOST."
        )))
    }
    // A unique registered client ID is enough for the single-PC fallback.
    // Never group different client IDs merely because their labels match.
    fn single_client_candidates(records: &[Session]) -> Option<Vec<&Session>> {
        let first = records.first()?;
        if records.iter().all(|s| s.client == first.client) {
            Some(records.iter().collect())
        } else {
            None
        }
    }
    fn choose_transfer(op: u8) -> Result<(Session, Interruptible)> {
        let ttys = attached_ttys();
        let records = records()?;
        if let Some(candidates) = auto_candidates(&records, &ttys) {
            // No PING, no unrelated sockets, no selection menu on the fast path.
            return connect_candidates(&candidates, op);
        }
        // No TTY match, but only one registered PC: authenticate the actual
        // transfer directly instead of probing and asking the user to pick it.
        if let Some(candidates) = single_client_candidates(&records) {
            return connect_candidates(&candidates, op);
        }
        // Multiple registered clients: probe attached candidates first.
        let (attached, others): (Vec<_>, Vec<_>) =
            records.into_iter().partition(|s| ttys.contains(&s.tty));
        let mut live = probe(&attached);
        // Unmatched/detached panes can fall back to a live PC. Only ask
        // when more than one distinct client ID remains in the candidate set.
        if live.is_empty() {
            live = probe(&others);
        }
        if live.is_empty() {
            return Err(err(
                "No live bridge on this node. Connect with bssh HOST, then reattach tmux.",
            ));
        }
        if let Some(candidates) = single_client_candidates(&live) {
            return connect_candidates(&candidates, op);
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
        let chosen = live.get(
            n.checked_sub(1)
                .ok_or_else(|| err("invalid client number"))?,
        )
        .ok_or_else(|| err("invalid client number"))?;
        let stream = transfer_stream(chosen, op)?;
        Ok((chosen.clone(), stream))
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
        let (session, mut s) = choose_transfer(UPLOAD)?;
        unsafe {
            signal(2, on_sigint);
        }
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
        let (session, mut s) = choose_transfer(DOWNLOAD)?;
        unsafe {
            signal(2, on_sigint);
        }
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
        fn s(tty: &str, client: &str) -> Session {
            Session {
                sid: String::from("0"),
                client: client.into(),
                tty: tty.into(),
                label: "same-PC-name".into(),
            }
        }
        fn ttys(values: &[&str]) -> Vec<String> {
            values.iter().map(|v| (*v).to_owned()).collect()
        }
        #[test]
        fn unique_tty_ignores_unrelated_pc() {
            let sessions = vec![s("/dev/pts/1", "A"), s("/dev/pts/2", "B")];
            let selected = auto_candidates(&sessions, &ttys(&["/dev/pts/2"])).unwrap();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].client, "B");
        }
        #[test]
        fn same_client_multiple_ttys_preserves_newest_first() {
            let sessions = vec![s("/dev/pts/2", "A"), s("/dev/pts/1", "A"), s("/dev/pts/3", "B")];
            let selected = auto_candidates(&sessions, &ttys(&["/dev/pts/1", "/dev/pts/2"])).unwrap();
            assert_eq!(selected.len(), 2);
            assert_eq!(selected[0].tty, "/dev/pts/2");
        }
        #[test]
        fn same_tty_same_client_can_retry() {
            let sessions = vec![s("/dev/pts/1", "A"), s("/dev/pts/1", "A")];
            assert_eq!(auto_candidates(&sessions, &ttys(&["/dev/pts/1"])).unwrap().len(), 2);
        }
        #[test]
        fn different_clients_never_auto_route_even_with_same_label() {
            let sessions = vec![s("/dev/pts/1", "A"), s("/dev/pts/2", "B")];
            assert!(auto_candidates(&sessions, &ttys(&["/dev/pts/1", "/dev/pts/2"])).is_none());
            let sessions = vec![s("/dev/pts/1", "A"), s("/dev/pts/1", "B")];
            assert!(auto_candidates(&sessions, &ttys(&["/dev/pts/1"])).is_none());
        }
        #[test]
        fn single_pc_fallback_without_tty_match() {
            let sessions = vec![s("/dev/pts/5", "A")];
            assert!(auto_candidates(&sessions, &[]).is_none());
            let selected = single_client_candidates(&sessions).unwrap();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].tty, "/dev/pts/5");
        }
        #[test]
        fn fallback_groups_same_client_but_not_same_label() {
            let same = vec![s("/dev/pts/5", "A"), s("/dev/pts/6", "A")];
            assert_eq!(single_client_candidates(&same).unwrap().len(), 2);
            let different = vec![s("/dev/pts/5", "A"), s("/dev/pts/6", "B")];
            assert!(single_client_candidates(&different).is_none());
            assert!(single_client_candidates(&[]).is_none());
        }
        #[test]
        fn unknown_or_detached_tty_has_no_exact_match() {
            let sessions = vec![s("/dev/pts/1", "A")];
            for unknown in [vec![], ttys(&["/dev/pts/9"]), ttys(&["/dev/pts/1", "/dev/pts/9"]), ttys(&["/dev/pts/1", ""])] {
                assert!(auto_candidates(&sessions, &unknown).is_none());
            }
        }
        #[test]
        fn linked_pane_includes_all_attached_sessions_and_deduplicates_ttys() {
            let panes = "%1\t$1\n%1\t$2\n%2\t$3\n";
            let clients = "$1\t/dev/pts/1\n$2\t/dev/pts/2\n$2\t/dev/pts/2\n$3\t/dev/pts/3\n";
            assert_eq!(pane_client_ttys("%1", panes, clients), ttys(&["/dev/pts/1", "/dev/pts/2"]));
            assert!(pane_client_ttys("%9", panes, clients).is_empty());
            assert!(pane_client_ttys("%1", panes, "malformed").is_empty());
            assert!(pane_client_ttys("%1", "malformed", clients).is_empty());
        }
        #[test]
        fn control_client_without_tty_blocks_auto_route() {
            let clients = "$1\t/dev/pts/1\n$1\t\n";
            let attached = pane_client_ttys("%1", "%1\t$1\n", clients);
            assert_eq!(attached, ttys(&["/dev/pts/1", ""]));
            assert!(auto_candidates(&[s("/dev/pts/1", "A")], &attached).is_none());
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
