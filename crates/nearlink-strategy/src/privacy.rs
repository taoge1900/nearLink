//! User consent shared by the desktop client and the embedded strategy and SDK processes.
use std::{fs, io, path::Path};

const PRIVATE: &str = "private-mode";

/// Serializes observation writes with local export, deletion and consent changes.
pub fn lock_strategy(dir: &Path) -> io::Result<fs::File> {
    fs::create_dir_all(dir)?;
    let file = fs::OpenOptions::new().create(true).read(true).write(true).open(dir.join(".privacy.lock"))?;
    fs2::FileExt::lock_exclusive(&file)?;
    Ok(file)
}

/// Treats an inaccessible privacy marker as opted out.
pub fn private_at(root: &Path) -> bool {
    match fs::symlink_metadata(root.join(PRIVATE)) {
        Ok(_) => true,
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

/// Reads the current user's consent immediately before collecting or reporting data.
pub fn private_mode() -> bool {
    private_at(&crate::data_dir())
}

/// Persists the user's knowledge reporting preference in the shared data root.
pub fn set_private_at(root: &Path, enabled: bool) -> io::Result<()> {
    let _lock = lock_strategy(&root.join("strategy"))?;
    let path = root.join(PRIVATE);
    if enabled {
        fs::create_dir_all(root)?;
        match fs::OpenOptions::new().create_new(true).write(true).open(path) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        match fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}
