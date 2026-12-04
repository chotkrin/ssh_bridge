//! Termux:API directory picker and native multi-file checkbox dialog.
//! Only directly accessible primary shared storage is mapped from SAF URIs.
use crate::common::{err, safe_text, validate_rel, Result};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

const TREE_PREFIX: &str = "content://com.android.externalstorage.documents/tree/";
const MAX_CHOICES: usize = 200;

fn api(command: &str, args: &[&str]) -> Result<String> {
    // A missing or background-restricted Termux:API app must not block forever.
    // Two dialogs fit within the existing peer's 900-second selection timeout.
    let output = Command::new("timeout")
        .args(["-k", "5s", "420s", command])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| err(format!("{command}: {e}; install termux-api and coreutils")))?;
    if !output.status.success() {
        return Err(err(format!(
            "{command} failed ({}) — check Termux:API app and storage permissions: {}",
            output.status,
            safe_text(&String::from_utf8_lossy(&output.stderr), 180)
        )));
    }
    String::from_utf8(output.stdout).map_err(|_| err("invalid UTF-8 from Termux:API"))
}

fn percent_decode(s: &str) -> Result<String> {
    let mut bytes = Vec::with_capacity(s.len());
    let mut it = s.bytes();
    while let Some(b) = it.next() {
        if b == b'%' {
            let hi = it.next().and_then(|v| (v as char).to_digit(16));
            let lo = it.next().and_then(|v| (v as char).to_digit(16));
            match (hi, lo) {
                (Some(hi), Some(lo)) => bytes.push((hi * 16 + lo) as u8),
                _ => return Err(err("invalid escaped SAF URI")),
            }
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8(bytes).map_err(|_| err("SAF URI is not UTF-8"))
}

fn primary_relative(uri: &str) -> Result<PathBuf> {
    let id = uri
        .strip_prefix(TREE_PREFIX)
        .ok_or_else(|| err("choose a folder in internal shared storage, not a cloud provider"))?;
    // The API returns a tree URI, not a document URI or a URI with query parameters.
    if id.contains('/') || id.contains('?') || id.contains('#') {
        return Err(err("unexpected SAF tree URI"));
    }
    let decoded = percent_decode(id)?;
    let rel = decoded
        .strip_prefix("primary:")
        .ok_or_else(|| err("only primary shared storage is supported by this picker"))?;
    if rel.chars().any(|c| c.is_control())
        || rel.split('/').any(|part| part == "." || part == "..")
        || (!rel.is_empty() && rel.split('/').any(str::is_empty))
    {
        return Err(err("unsafe SAF directory path"));
    }
    let path = PathBuf::from(rel);
    if path.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(err("unsafe SAF directory path"));
    }
    Ok(path)
}

fn shared_root() -> Result<PathBuf> {
    if let Some(home) = env::var_os("HOME") {
        if let Ok(p) = fs::canonicalize(PathBuf::from(home).join("storage/shared")) {
            if p.is_dir() {
                return Ok(p);
            }
        }
    }
    let path = env::var_os("EXTERNAL_STORAGE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/storage/emulated/0"));
    fs::canonicalize(path).map_err(|_| err("run termux-setup-storage and grant storage access"))
}

fn directory(path: &Path) -> Result<PathBuf> {
    let path = fs::canonicalize(path)?;
    if !path.is_dir() {
        return Err(err("selected path is not a directory"));
    }
    Ok(path)
}

fn pick_directory() -> Result<Option<PathBuf>> {
    let uri = api("termux-saf-managedir", &[])?;
    let uri = uri.trim();
    if uri.is_empty() {
        return Ok(None);
    }
    let rel = primary_relative(uri)?;
    let root = shared_root()?;
    let selected = directory(&root.join(rel))?;
    if !selected.starts_with(&root) {
        return Err(err("selected directory is outside shared storage"));
    }
    Ok(Some(selected))
}

fn override_directory(key: &str) -> Result<Option<PathBuf>> {
    env::var_os(key)
        .filter(|p| !p.is_empty())
        .map(|p| directory(Path::new(&p)))
        .transpose()
}

fn file_choices(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if entry.file_type()?.is_file()
            && name.to_str().map(|n| validate_rel(n).is_ok()).unwrap_or(false)
        {
            files.push(entry.path());
            if files.len() > MAX_CHOICES {
                return Err(err("folder has over 200 eligible files; choose a smaller folder"));
            }
        }
    }
    files.sort();
    Ok(files)
}

fn selected_indices(json: &str, count: usize) -> Result<Vec<usize>> {
    // Termux:API returns JSON; jq avoids a custom JSON parser or a Rust dependency.
    // The Android positive-button result is -1; negative/cancel returns no choices.
    let mut child = Command::new("jq")
        .args(["-r", "if type != \"object\" or has(\"error\") then error(\"invalid dialog response\") elif .code == -1 then (.values // [])[] | .index else empty end"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| err(format!("jq: {e}; run pkg install jq")))?;
    let input = child.stdin.take().ok_or_else(|| err("missing jq stdin"))?.write_all(json.as_bytes());
    let output = child.wait_with_output()?;
    input?;
    if !output.status.success() || json.trim().is_empty() {
        return Err(err("invalid Termux:API checkbox response"));
    }
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    let raw = String::from_utf8(output.stdout).map_err(|_| err("invalid selection"))?;
    for line in raw.lines() {
        let index: usize = line.parse().map_err(|_| err("invalid selection index"))?;
        if index >= count || !seen.insert(index) {
            return Err(err("invalid or duplicate selection index"));
        }
        result.push(index);
    }
    Ok(result)
}

pub fn pick(title: &str, folders: bool, multi: bool) -> Result<Vec<PathBuf>> {
    // The Windows caller already distinguishes uploads (multi) from downloads.
    // Overrides are optional, useful for Android 11+ where Downloads root may
    // not be selectable by ACTION_OPEN_DOCUMENT_TREE.
    let configured = if !multi && folders {
        override_directory("BSSH_ANDROID_DOWNLOAD_DIR")?
    } else if !folders {
        override_directory("BSSH_ANDROID_UPLOAD_DIR")?
    } else {
        None
    };
    let dir = match configured {
        Some(p) => p,
        None => match pick_directory()? {
            Some(p) => p,
            None => return Ok(Vec::new()),
        },
    };
    if folders {
        return Ok(vec![dir]);
    }
    let files = file_choices(&dir)?;
    if files.is_empty() {
        return Err(err("no transferable files in selected directory"));
    }
    // Use stable indices, not display text, to handle commas and Unicode names.
    // Prefix with a number to distinguish similarly displayed filenames.
    let choices = files.iter().enumerate().map(|(i, p)| {
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        format!("{}. {}", i + 1, safe_text(&name, 64).replace(',', "，").replace('\\', "＼"))
    }).collect::<Vec<_>>().join(",");
    if choices.len() > 48 * 1024 {
        return Err(err("file selection list too large; choose a smaller directory"));
    }
    let response = api("termux-dialog", &["checkbox", "-t", title, "-v", &choices])?;
    let indices = selected_indices(&response, files.len())?;
    if !multi && indices.len() > 1 {
        return Err(err("select only one file"));
    }
    Ok(indices.into_iter().map(|i| files[i].clone()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uri_mapping() {
        let uri = |s: &str| format!("{TREE_PREFIX}{s}");
        assert_eq!(primary_relative(&uri("primary%3ADocuments%2F%E4%B8%AD%E6%96%87")).unwrap(), PathBuf::from("Documents/中文"));
        assert_eq!(primary_relative(&uri("primary%3A")).unwrap(), PathBuf::new());
        for bad in ["primary%3A..%2Fetc", "primary%3A%2Fetc", "primary%3Aa%2F.%2Fb", "primary%3Aa%00", "primary%3A%GG", "ABCD-1234%3Afile", "primary%3Aabc/document/abc"] {
            assert!(primary_relative(&uri(bad)).is_err(), "{bad}");
        }
        assert!(primary_relative("content://other/tree/primary%3Aabc").is_err());
    }
    #[test]
    fn dialog_response() {
        assert_eq!(selected_indices(r#"{"code":-1,"values":[{"index":1,"text":"a,b"},{"index":0}]}"#, 2).unwrap(), vec![1,0]);
        assert!(selected_indices(r#"{"code":-2,"values":[{"index":1}]}"#, 2).unwrap().is_empty());
        assert!(selected_indices(r#"{"code":-1,"values":[{"index":2}]}"#, 2).is_err());
        assert!(selected_indices(r#"{"code":-1,"values":[{"index":0},{"index":0}]}"#, 2).is_err());
    }
}
