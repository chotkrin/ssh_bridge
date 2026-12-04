//! Wire format, manifest validation and streamed file transfers.
#![allow(dead_code)]
use std::collections::HashMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub type Result<T> = io::Result<T>;
pub const MAGIC: &[u8; 8] = b"BSSH001\n";
pub const PING: u8 = 0;
pub const UPLOAD: u8 = 1;
pub const DOWNLOAD: u8 = 2;
const MAX_STRING: usize = 4096;
const MAX_ENTRIES: usize = 10_000;
const CHUNK: usize = 256 * 1024;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn err(s: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, s.into())
}
pub fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "cancelled")
}
pub fn write_u8(w: &mut impl Write, n: u8) -> Result<()> {
    w.write_all(&[n])
}
pub fn read_u8(r: &mut impl Read) -> Result<u8> {
    let mut b = [0];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
fn write_u32(w: &mut impl Write, n: u32) -> Result<()> {
    w.write_all(&n.to_be_bytes())
}
fn read_u32(r: &mut impl Read) -> Result<u32> {
    let mut b = [0; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}
fn write_u64(w: &mut impl Write, n: u64) -> Result<()> {
    w.write_all(&n.to_be_bytes())
}
fn read_u64(r: &mut impl Read) -> Result<u64> {
    let mut b = [0; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_be_bytes(b))
}
pub fn write_str(w: &mut impl Write, s: &str) -> Result<()> {
    if s.len() > MAX_STRING {
        return Err(err("protocol string too long"));
    }
    write_u32(w, s.len() as u32)?;
    w.write_all(s.as_bytes())
}
pub fn read_str(r: &mut impl Read) -> Result<String> {
    let n = read_u32(r)? as usize;
    if n > MAX_STRING {
        return Err(err("invalid protocol string length"));
    }
    let mut b = vec![0; n];
    r.read_exact(&mut b)?;
    String::from_utf8(b).map_err(|_| err("protocol string is not UTF-8"))
}
pub fn reply(w: &mut impl Write, result: Result<()>) -> Result<()> {
    match result {
        Ok(()) => {
            write_u8(w, 0)?;
            write_str(w, "")?;
        }
        Err(e) => {
            write_u8(w, 1)?;
            write_str(w, &safe_text(&e.to_string(), 900))?;
        }
    }
    w.flush()
}
pub fn check_reply(r: &mut impl Read) -> Result<()> {
    let status = read_u8(r)?;
    let message = read_str(r)?;
    if status == 0 {
        Ok(())
    } else {
        Err(err(format!("peer: {}", safe_text(&message, 900))))
    }
}
pub fn safe_text(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
pub fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit())
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
pub fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |v, (&x, &y)| v | (x ^ y)) == 0
}
pub fn hello(w: &mut impl Write, token: &str, session: &str, op: u8) -> Result<()> {
    w.write_all(MAGIC)?;
    write_str(w, token)?;
    write_str(w, session)?;
    write_u8(w, op)?;
    w.flush()
}
pub fn authenticate(r: &mut impl Read, token: &str, session: &str) -> Result<u8> {
    let mut m = [0; 8];
    r.read_exact(&mut m)?;
    if &m != MAGIC {
        return Err(err("protocol version mismatch"));
    }
    let t = read_str(r)?;
    let s = read_str(r)?;
    let op = read_u8(r)?;
    if !constant_eq(t.as_bytes(), token.as_bytes())
        || s != session
        || !matches!(op, PING | UPLOAD | DOWNLOAD)
    {
        return Err(err("authentication failed"));
    }
    Ok(op)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub rel: String,
    pub size: u64,
    pub dir: bool,
}
#[derive(Clone, Debug)]
pub struct Item {
    pub entry: Entry,
    pub source: PathBuf,
}

// A deliberately portable path subset: no absolute paths, alternate data streams,
// device names, control characters, or Windows trailing-dot/space aliases.
pub fn validate_rel(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.len() > MAX_STRING || rel.split('/').count() > 64 {
        return Err(err("invalid relative path length/depth"));
    }
    for p in rel.split('/') {
        if p.is_empty()
            || p == "."
            || p == ".."
            || p.len() > 255
            || p.ends_with('.')
            || p.ends_with(' ')
            || p.chars().any(|c| {
                c.is_control() || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            })
        {
            return Err(err(format!(
                "unsafe or nonportable filename: {}",
                safe_text(rel, 160)
            )));
        }
        let stem = p
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        let device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(*prefix)
                .map(|s| {
                    matches!(
                        s,
                        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                })
                .unwrap_or(false)
        });
        if device {
            return Err(err(format!("Windows reserved filename: {p}")));
        }
    }
    Ok(())
}
pub fn validate_manifest(entries: &[Entry]) -> Result<u64> {
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(err("empty or oversized file manifest"));
    }
    let mut seen = HashMap::new();
    let mut total = 0u64;
    for e in entries {
        validate_rel(&e.rel)?;
        if e.dir && e.size != 0 {
            return Err(err("directory has nonzero size"));
        }
        let k = e.rel.to_lowercase();
        if seen.insert(k, e.dir).is_some() {
            return Err(err(format!("duplicate filename: {}", e.rel)));
        }
        total = total
            .checked_add(e.size)
            .ok_or_else(|| err("size overflow"))?;
    }
    for e in entries {
        let lower = e.rel.to_lowercase();
        let mut rest = lower.as_str();
        while let Some((parent, _)) = rest.rsplit_once('/') {
            if seen.get(parent) == Some(&false) {
                return Err(err("file is also a directory"));
            }
            rest = parent;
        }
    }
    Ok(total)
}
pub fn send_manifest(w: &mut impl Write, entries: &[Entry]) -> Result<()> {
    validate_manifest(entries)?;
    write_u32(w, entries.len() as u32)?;
    for e in entries {
        write_u8(w, if e.dir { 1 } else { 0 })?;
        write_str(w, &e.rel)?;
        write_u64(w, e.size)?;
    }
    w.flush()
}
pub fn recv_manifest(r: &mut impl Read) -> Result<Vec<Entry>> {
    let n = read_u32(r)? as usize;
    if n == 0 || n > MAX_ENTRIES {
        return Err(err("manifest count exceeds limit"));
    }
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        let dir = match read_u8(r)? {
            0 => false,
            1 => true,
            _ => return Err(err("invalid entry type")),
        };
        entries.push(Entry {
            dir,
            rel: read_str(r)?,
            size: read_u64(r)?,
        });
    }
    validate_manifest(&entries)?;
    Ok(entries)
}
pub fn linklike(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    false
}
fn collect(path: &Path, rel: String, out: &mut Vec<Item>) -> Result<()> {
    validate_rel(&rel)?;
    if out.len() >= MAX_ENTRIES {
        return Err(err("too many entries; select a smaller subtree"));
    }
    let m = fs::symlink_metadata(path)?;
    if linklike(&m) {
        return Err(err(format!(
            "symlink/reparse point not transferred: {}",
            path.display()
        )));
    }
    if !m.is_dir() && !m.is_file() {
        return Err(err(format!(
            "not a regular file/directory: {}",
            path.display()
        )));
    }
    out.push(Item {
        entry: Entry {
            rel: rel.clone(),
            dir: m.is_dir(),
            size: if m.is_dir() { 0 } else { m.len() },
        },
        source: path.to_owned(),
    });
    if m.is_dir() {
        let mut children = Vec::new();
        for item in fs::read_dir(path)? {
            if children.len() + out.len() >= MAX_ENTRIES {
                return Err(err("too many entries; select a smaller subtree"));
            }
            children.push(item?);
        }
        children.sort_by_key(|e| e.file_name());
        for child in children {
            let name = child
                .file_name()
                .into_string()
                .map_err(|_| err("non-UTF-8 filename"))?;
            collect(&child.path(), format!("{rel}/{name}"), out)?;
        }
    }
    Ok(())
}
pub fn make_plan(paths: &[PathBuf]) -> Result<Vec<Item>> {
    let mut out = Vec::new();
    for p in paths {
        if linklike(&fs::symlink_metadata(p)?) {
            return Err(err(format!("symlink not transferred: {}", p.display())));
        }
        let real = fs::canonicalize(p)?;
        let name = real
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| err("select a named, UTF-8 file or folder (not a filesystem root)"))?
            .to_owned();
        collect(&real, name, &mut out)?;
    }
    validate_manifest(&manifest(&out))?;
    Ok(out)
}
pub fn manifest(plan: &[Item]) -> Vec<Entry> {
    plan.iter().map(|x| x.entry.clone()).collect()
}

fn safe_dir(path: &Path, create: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() && !linklike(&m) => Ok(()),
        Ok(_) => Err(err(format!("unsafe directory: {}", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if create {
                match fs::create_dir(path) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e),
                }
                let m = fs::symlink_metadata(path)?;
                if !m.is_dir() || linklike(&m) {
                    return Err(err("unsafe directory after creation"));
                }
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}
fn target(root: &Path, e: &Entry, create: bool) -> Result<PathBuf> {
    validate_rel(&e.rel)?;
    let rootmeta = fs::symlink_metadata(root)?;
    if !rootmeta.is_dir() || linklike(&rootmeta) {
        return Err(err("destination root must be a real directory"));
    }
    let mut p = root.to_owned();
    let mut parts = e.rel.split('/').peekable();
    while let Some(c) = parts.next() {
        p.push(c);
        if parts.peek().is_some() || e.dir {
            safe_dir(&p, create)?;
        } else {
            match fs::symlink_metadata(&p) {
                Ok(_) => {
                    return Err(err(format!(
                        "destination exists (no overwrite): {}",
                        p.display()
                    )))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
    }
    Ok(p)
}
pub fn preflight(root: &Path, entries: &[Entry]) -> Result<()> {
    validate_manifest(entries)?;
    for e in entries {
        target(root, e, false)?;
    }
    Ok(())
}
struct TempFile {
    path: PathBuf,
}
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
fn temporary(parent: &Path) -> Result<(TempFile, File)> {
    for _ in 0..100 {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = parent.join(format!(".bssh-part-{}-{n}", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&p) {
            Ok(f) => return Ok((TempFile { path: p }, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(err("cannot allocate temporary file"))
}
fn copy_exact(
    r: &mut impl Read,
    w: &mut impl Write,
    size: u64,
    progress: &mut impl FnMut(u64),
) -> Result<()> {
    let mut buf = vec![0u8; CHUNK];
    let mut left = size;
    while left != 0 {
        let n = left.min(buf.len() as u64) as usize;
        r.read_exact(&mut buf[..n])?;
        w.write_all(&buf[..n])?;
        left -= n as u64;
        progress(n as u64);
    }
    w.flush()
}
// Each file has an acknowledgement after atomic no-clobber publication.
// A failed batch may have earlier completed files. Android shared storage may
// need a non-atomic exclusive copy if both hard links and no-replace rename fail.
pub fn send_body<S: Read + Write>(
    s: &mut S,
    plan: &[Item],
    mut progress: impl FnMut(u64),
) -> Result<()> {
    for item in plan.iter().filter(|i| !i.entry.dir) {
        let m = fs::symlink_metadata(&item.source)?;
        if linklike(&m) || !m.is_file() || m.len() != item.entry.size {
            return Err(err("source changed since selection"));
        }
        let mut f = File::open(&item.source)?;
        if f.metadata()?.len() != item.entry.size {
            return Err(err("source size changed"));
        }
        copy_exact(&mut f, s, item.entry.size, &mut progress)?;
        check_reply(s)?;
    }
    check_reply(s)
}
// Android emulated shared storage normally rejects hard links. Prefer the
// kernel's atomic no-replace rename; only fall back to an exclusive copy if
// that operation is unsupported. The wire protocol is unchanged.
#[cfg(all(target_os = "android", any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64", target_arch = "x86")))]
fn android_rename_noreplace(src: &Path, dest: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::raw::{c_int, c_long, c_uint};
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }
    // Linux UAPI __NR_renameat2 for the four Android ABIs.
    #[cfg(target_arch = "aarch64")]
    const NR: c_long = 276;
    #[cfg(target_arch = "arm")]
    const NR: c_long = 382;
    #[cfg(target_arch = "x86_64")]
    const NR: c_long = 316;
    #[cfg(target_arch = "x86")]
    const NR: c_long = 353;
    let src = CString::new(src.as_os_str().as_bytes()).map_err(|_| err("invalid source path"))?;
    let dest = CString::new(dest.as_os_str().as_bytes()).map_err(|_| err("invalid destination path"))?;
    let result = unsafe { syscall(NR, -100 as c_int, src.as_ptr(), -100 as c_int, dest.as_ptr(), 1 as c_uint) };
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(any(target_os = "android", test))]
fn exclusive_copy(src: &Path, dest: &Path) -> Result<()> {
    let mut input = File::open(src)?;
    let size = input.metadata()?.len();
    // Never truncate an existing file, even if it appeared after preflight.
    let mut output = OpenOptions::new().write(true).create_new(true).open(dest)?;
    let result = (|| -> Result<()> {
        if io::copy(&mut input, &mut output)? != size {
            return Err(err("temporary file size changed"));
        }
        output.sync_all()
    })();
    drop(output);
    if result.is_err() {
        let _ = fs::remove_file(dest);
    }
    result
}

#[cfg(not(target_os = "android"))]
fn publish_file(src: &Path, dest: &Path) -> Result<()> {
    fs::hard_link(src, dest)
}

#[cfg(target_os = "android")]
fn publish_file(src: &Path, dest: &Path) -> Result<()> {
    match fs::hard_link(src, dest) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(e),
        Err(_) => (),
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64", target_arch = "x86"))]
    match android_rename_noreplace(src, dest) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(e),
        // If the filesystem rejects atomic publication, create_new still
        // enforces no overwrite. A process kill may leave a partial copy.
        Err(_) => (),
    }
    exclusive_copy(src, dest)
}

pub fn receive_body<S: Read + Write>(
    s: &mut S,
    root: &Path,
    entries: &[Entry],
    mut progress: impl FnMut(u64),
) -> Result<()> {
    for e in entries.iter().filter(|e| e.dir) {
        target(root, e, true)?;
    }
    for e in entries.iter().filter(|e| !e.dir) {
        let dest = target(root, e, true)?;
        let (tmp, mut f) = temporary(dest.parent().ok_or_else(|| err("missing parent"))?)?;
        copy_exact(s, &mut f, e.size, &mut progress)?;
        f.sync_all()?;
        drop(f);
        // Both paths are on the same filesystem. Never overwrite an existing file.
        if let Err(e) = publish_file(&tmp.path, &dest) {
            let msg = format!("cannot publish file without overwrite: {e}");
            let _ = reply(s, Err(err(msg.clone())));
            return Err(err(msg));
        }
        drop(tmp);
        reply(s, Ok(()))?;
    }
    reply(s, Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    fn scratch() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "bssh-test-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        p
    }
    #[test]
    fn exclusive_copy_never_overwrites() {
        let dir = scratch();
        let src = dir.join("source");
        let dest = dir.join("destination");
        fs::write(&src, b"data").unwrap();
        exclusive_copy(&src, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"data");
        fs::write(&src, b"different").unwrap();
        assert!(exclusive_copy(&src, &dest).is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"data");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn invalid_names() {
        for s in [
            "../x",
            "/x",
            "a/../../b",
            "a\\b",
            "a:b",
            "a//b",
            "foo.",
            "CON.txt",
            "COM1",
            "a\nfile",
        ] {
            assert!(validate_rel(s).is_err(), "{s}");
        }
        for s in ["a b.txt", "中文/実験.json", "a/.config", "a/b"] {
            assert!(validate_rel(s).is_ok(), "{s}");
        }
    }
    #[test]
    fn duplicate_manifest() {
        let e = |s: &str| Entry {
            rel: s.into(),
            size: 1,
            dir: false,
        };
        assert!(validate_manifest(&[e("Foo"), e("foo")]).is_err());
        assert!(validate_manifest(&[e("a"), e("a/b")]).is_err());
    }
    #[test]
    fn auth_and_manifest() {
        let mut b = Vec::new();
        hello(&mut b, "secret", "session", UPLOAD).unwrap();
        assert_eq!(
            authenticate(&mut Cursor::new(&b), "secret", "session").unwrap(),
            UPLOAD
        );
        assert!(authenticate(&mut Cursor::new(&b), "bad", "session").is_err());
        let mut b = Vec::new();
        let e = vec![Entry {
            rel: "a".into(),
            size: 12,
            dir: false,
        }];
        send_manifest(&mut b, &e).unwrap();
        assert_eq!(recv_manifest(&mut Cursor::new(b)).unwrap(), e);
    }
    #[test]
    fn full_stream_and_no_overwrite() {
        let src = scratch();
        let dst = scratch();
        fs::create_dir(src.join("dir")).unwrap();
        fs::write(src.join("dir/a.txt"), b"hello world").unwrap();
        fs::write(src.join("dir/empty"), b"").unwrap();
        let plan = make_plan(&[src.join("dir")]).unwrap();
        let entries = manifest(&plan);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let d = dst.clone();
        let ee = entries.clone();
        let th = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            preflight(&d, &ee).unwrap();
            receive_body(&mut s, &d, &ee, |_| {}).unwrap();
        });
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        send_body(&mut s, &plan, |_| {}).unwrap();
        th.join().unwrap();
        assert_eq!(fs::read(dst.join("dir/a.txt")).unwrap(), b"hello world");
        assert_eq!(fs::metadata(dst.join("dir/empty")).unwrap().len(), 0);
        assert!(preflight(&dst, &entries).is_err());
        fs::remove_dir_all(src).unwrap();
        fs::remove_dir_all(dst).unwrap();
    }
    #[test]
    fn truncated_file_is_not_published() {
        struct Short {
            r: Cursor<Vec<u8>>,
        }
        impl Read for Short {
            fn read(&mut self, b: &mut [u8]) -> Result<usize> {
                self.r.read(b)
            }
        }
        impl Write for Short {
            fn write(&mut self, b: &[u8]) -> Result<usize> {
                Ok(b.len())
            }
            fn flush(&mut self) -> Result<()> {
                Ok(())
            }
        }
        let d = scratch();
        let es = vec![Entry {
            rel: "partial".into(),
            size: 10,
            dir: false,
        }];
        let mut s = Short {
            r: Cursor::new(vec![1, 2]),
        };
        assert!(receive_body(&mut s, &d, &es, |_| {}).is_err());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }
}
