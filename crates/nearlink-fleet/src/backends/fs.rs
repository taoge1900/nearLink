//! `fs` — filesystem access confined to configured roots.
//!
//! ## Roots are canonicalized once, then compared against canonicalized requests
//!
//! The check is not a string prefix on the path the caller sent. Relative paths are refused,
//! the request is canonicalized by the OS (which resolves `..`, symlinks and, on Windows, short
//! names), and the result is compared with roots that were canonicalized the same way at
//! construction. A prefix test on un-canonicalized strings is how `root/../escape` passes a
//! check that looks correct.
//!
//! ## Reads are bounded
//!
//! `max_read_bytes` is enforced per request. `read` returns text only when the bytes are valid
//! UTF-8; a binary read reports `utf8: false` with the byte count rather than failing, because
//! "this is not text" is information, not an error. Binary artifacts belong to the file domain.

use crate::backend::unsupported_op;
use crate::grants::FsConfig;
use crate::protocol::{code, RemoteError};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// The `fs` domain.
#[derive(Debug)]
pub struct FsBackend {
    roots: Vec<PathBuf>,
    max_read_bytes: u64,
}

impl FsBackend {
    /// Builds the domain, canonicalizing every root.
    ///
    /// A root that does not exist, is not a directory, or cannot be canonicalized is a
    /// configuration error: a host asked to serve a path it cannot reach should refuse to start
    /// rather than accept requests it will always fail.
    pub fn new(config: FsConfig) -> Result<Self, String> {
        let mut roots = Vec::with_capacity(config.roots.len());
        for root in config.roots {
            let canonical = std::fs::canonicalize(&root)
                .map_err(|e| format!("fs root {} is unusable: {e}", root.display()))?;
            if !canonical.is_dir() {
                return Err(format!("fs root {} is not a directory", canonical.display()));
            }
            roots.push(canonical);
        }
        Ok(Self {
            roots,
            max_read_bytes: config.max_read_bytes.max(1),
        })
    }

    fn resolve(&self, args: &Value) -> Result<PathBuf, RemoteError> {
        let requested = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| RemoteError::new(code::BAD_ARGS, "expected {\"path\": \"<absolute path>\"}"))?;
        let path = Path::new(requested);
        if !path.is_absolute() {
            return Err(RemoteError::new(
                code::BAD_ARGS,
                format!("path {requested:?} must be absolute"),
            ));
        }
        let canonical = std::fs::canonicalize(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                RemoteError::new(code::NOT_FOUND, format!("{}: not found", path.display()))
            } else {
                RemoteError::new(code::IO, format!("{}: {e}", path.display()))
            }
        })?;
        if !self.roots.iter().any(|root| canonical.starts_with(root)) {
            return Err(RemoteError::new(
                code::FORBIDDEN,
                format!("{} is outside the roots this host granted", canonical.display()),
            ));
        }
        Ok(canonical)
    }
}

fn kind_of(metadata: &std::fs::Metadata) -> &'static str {
    if metadata.is_dir() {
        "dir"
    } else if metadata.is_file() {
        "file"
    } else {
        "other"
    }
}

fn modified_ms(metadata: &std::fs::Metadata) -> Option<u64> {
    metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
}

impl crate::backend::Backend for FsBackend {
    fn handle(&self, op: &str, args: &Value) -> Result<Value, RemoteError> {
        match op {
            "list" => {
                let dir = self.resolve(args)?;
                let entries = std::fs::read_dir(&dir)
                    .map_err(|e| RemoteError::new(code::IO, format!("{}: {e}", dir.display())))?;
                let mut listing = Vec::new();
                for entry in entries {
                    let entry = entry.map_err(|e| RemoteError::new(code::IO, e.to_string()))?;
                    let metadata = match entry.metadata() {
                        Ok(m) => m,
                        // A dangling symlink or a file removed mid-scan: report what is knowable
                        // rather than failing the whole listing.
                        Err(_) => continue,
                    };
                    listing.push(json!({
                        "name": entry.file_name().to_string_lossy(),
                        "kind": kind_of(&metadata),
                        "len": metadata.len(),
                        "modified_ms": modified_ms(&metadata),
                    }));
                }
                listing.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
                Ok(json!({ "path": dir.to_string_lossy(), "entries": listing }))
            }
            "stat" => {
                let path = self.resolve(args)?;
                let metadata = std::fs::metadata(&path)
                    .map_err(|e| RemoteError::new(code::IO, format!("{}: {e}", path.display())))?;
                Ok(json!({
                    "path": path.to_string_lossy(),
                    "kind": kind_of(&metadata),
                    "len": metadata.len(),
                    "modified_ms": modified_ms(&metadata),
                    "readonly": metadata.permissions().readonly(),
                }))
            }
            "read" => {
                let path = self.resolve(args)?;
                let requested = args.get("max_bytes").and_then(Value::as_u64);
                let limit = requested.unwrap_or(self.max_read_bytes).min(self.max_read_bytes);
                let metadata = std::fs::metadata(&path)
                    .map_err(|e| RemoteError::new(code::IO, format!("{}: {e}", path.display())))?;
                if metadata.is_dir() {
                    return Err(RemoteError::new(
                        code::BAD_ARGS,
                        format!("{} is a directory", path.display()),
                    ));
                }
                let mut bytes = Vec::new();
                {
                    use std::io::Read;
                    let file = std::fs::File::open(&path)
                        .map_err(|e| RemoteError::new(code::IO, format!("{}: {e}", path.display())))?;
                    file.take(limit)
                        .read_to_end(&mut bytes)
                        .map_err(|e| RemoteError::new(code::IO, format!("{}: {e}", path.display())))?;
                }
                let truncated = metadata.len() > bytes.len() as u64;
                match String::from_utf8(bytes) {
                    Ok(text) => Ok(json!({
                        "path": path.to_string_lossy(),
                        "utf8": true,
                        "truncated": truncated,
                        "text": text,
                    })),
                    Err(err) => {
                        let bytes = err.into_bytes();
                        Ok(json!({
                            "path": path.to_string_lossy(),
                            "utf8": false,
                            "truncated": truncated,
                            "bytes_read": bytes.len(),
                            "text": Value::Null,
                        }))
                    }
                }
            }
            other => Err(unsupported_op("fs", other, &["list", "stat", "read"])),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;

    /// A scratch directory that removes itself.
    ///
    /// Fixed paths under the system temp directory are how a test suite acquires a "permission
    /// denied on a machine someone else ran tests on" failure a month later; this one cannot
    /// leave residue behind.
    struct Scratch(PathBuf);

    impl std::ops::Deref for Scratch {
        type Target = PathBuf;
        fn deref(&self) -> &PathBuf {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "nearlink-fleet-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    #[test]
    fn list_stat_and_read_work_inside_a_root() {
        let root = temp_dir("fsread");
        std::fs::write(root.join("hello.txt"), b"hello").unwrap();
        let backend = FsBackend::new(FsConfig {
            roots: vec![root.to_path_buf()],
            max_read_bytes: 1024,
        })
        .unwrap();
        let list = backend
            .handle("list", &json!({ "path": root.to_string_lossy() }))
            .unwrap();
        assert_eq!(list["entries"].as_array().unwrap().len(), 1);
        assert_eq!(list["entries"][0]["name"], "hello.txt");

        let stat = backend
            .handle("stat", &json!({ "path": root.join("hello.txt").to_string_lossy() }))
            .unwrap();
        assert_eq!(stat["kind"], "file");

        let read = backend
            .handle("read", &json!({ "path": root.join("hello.txt").to_string_lossy() }))
            .unwrap();
        assert_eq!(read["text"], "hello");
        assert_eq!(read["utf8"], true);
    }

    #[test]
    fn escape_and_relative_paths_are_refused() {
        let root = temp_dir("fsescape");
        let outside = temp_dir("fsoutside");
        let backend = FsBackend::new(FsConfig {
            roots: vec![root.to_path_buf()],
            max_read_bytes: 1024,
        })
        .unwrap();

        let escape = root.join("..").join(outside.file_name().unwrap());
        let err = backend
            .handle("list", &json!({ "path": escape.to_string_lossy() }))
            .unwrap_err();
        assert_eq!(err.code, code::FORBIDDEN);

        let err = backend
            .handle("list", &json!({ "path": "relative/dir" }))
            .unwrap_err();
        assert_eq!(err.code, code::BAD_ARGS);
    }

    #[test]
    fn reads_are_capped() {
        let root = temp_dir("fscap");
        std::fs::write(root.join("big.txt"), vec![b'a'; 4096]).unwrap();
        let backend = FsBackend::new(FsConfig {
            roots: vec![root.to_path_buf()],
            max_read_bytes: 16,
        })
        .unwrap();
        let read = backend
            .handle("read", &json!({ "path": root.join("big.txt").to_string_lossy() }))
            .unwrap();
        assert_eq!(read["truncated"], true);
        assert_eq!(read["text"].as_str().unwrap().len(), 16);
    }

    #[test]
    fn binary_content_is_reported_not_failed() {
        let root = temp_dir("fsbinary");
        std::fs::write(root.join("bin"), [0xFFu8, 0xFE, 0x00]).unwrap();
        let backend = FsBackend::new(FsConfig {
            roots: vec![root.to_path_buf()],
            max_read_bytes: 1024,
        })
        .unwrap();
        let read = backend
            .handle("read", &json!({ "path": root.join("bin").to_string_lossy() }))
            .unwrap();
        assert_eq!(read["utf8"], false);
        assert_eq!(read["bytes_read"], 3);
    }

    #[test]
    fn a_missing_root_is_a_startup_error() {
        let missing = std::env::temp_dir().join("nearlink-fleet-definitely-missing-root");
        let err = FsBackend::new(FsConfig {
            roots: vec![missing],
            max_read_bytes: 1,
        })
        .unwrap_err();
        assert!(err.contains("unusable"));
    }
}
