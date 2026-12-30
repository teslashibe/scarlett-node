use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
    time::Duration,
};

pub const FILE: &str = "node.log";

const FOLDER: &str = "Scarlett Node";

pub const LIMIT: u64 = 5 * 1024 * 1024;

const FILES: u32 = 3;

const CHECK_EVERY: Duration = Duration::from_secs(10);

pub fn dir(base: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        base.join("Library").join("Logs").join(FOLDER)
    } else {
        base.join(FOLDER).join("logs")
    }
}

pub fn open(dir: &Path, helper: &Path) -> io::Result<File> {
    private_dir(dir, helper)?;

    let _ = rotate_if_full(dir, LIMIT);
    let file = options().create(true).append(true).open(dir.join(FILE))?;
    check(&file)?;
    Ok(file)
}

pub fn rotate_if_full(dir: &Path, limit: u64) -> io::Result<bool> {
    let current = dir.join(FILE);
    let mut source = match options().read(true).open(&current) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    check(&source)?;
    if source.metadata()?.len() < limit {
        return Ok(false);
    }
    let shifted = (1..FILES - 1).rev().try_for_each(|n| {
        match std::fs::rename(archive(dir, n), archive(dir, n + 1)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    });
    let copied = shifted.and_then(|()| {
        let mut copy = options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(archive(dir, 1))?;
        check(&copy)?;
        io::copy(&mut source, &mut copy).map(drop)
    });
    let emptied = options().write(true).open(&current).and_then(|file| {
        check(&file)?;
        file.set_len(0)
    });
    copied.and(emptied).map(|()| true)
}

pub async fn keep_bounded(dir: PathBuf) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let _ = rotate_if_full(&dir, LIMIT);
    }
}

fn archive(dir: &Path, n: u32) -> PathBuf {
    dir.join(format!("{FILE}.{n}"))
}

fn private_dir(dir: &Path, helper: &Path) -> io::Result<()> {

    #[cfg(unix)]
    if let Some(parent) = dir.parent() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    crate::node::private_dir_with_helper(dir, helper)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "private log directory"))
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        options.custom_flags(0x0020_0000);
    }
    options
}

fn check(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    let refused = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "log is not a private regular file",
        )
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } {
            return Err(refused());
        }
        if meta.mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;

        if !meta.is_file() || meta.file_attributes() & 0x400 != 0 {
            return Err(refused());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn read(path: &Path) -> String {
        let mut text = String::new();
        File::open(path).unwrap().read_to_string(&mut text).unwrap();
        text
    }

    #[test]
    fn log_lives_in_the_platform_log_location() {
        let base = Path::new("/base");
        if cfg!(target_os = "macos") {
            assert_eq!(dir(base), base.join("Library/Logs/Scarlett Node"));
        } else {
            assert_eq!(dir(base), base.join("Scarlett Node").join("logs"));
        }
    }

    #[test]
    fn rotation_keeps_three_bounded_files_while_the_node_appends() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();

        let mut node = options()
            .create(true)
            .append(true)
            .open(dir.join(FILE))
            .unwrap();
        assert!(!rotate_if_full(dir, 8).unwrap());
        for round in ["first", "second", "third"] {
            node.write_all(format!("{round} heartbeat line\n").as_bytes())
                .unwrap();
            assert!(rotate_if_full(dir, 8).unwrap(), "{round}");
            assert_eq!(read(&dir.join(FILE)), "");
        }

        assert_eq!(read(&archive(dir, 1)), "third heartbeat line\n");
        assert_eq!(read(&archive(dir, 2)), "second heartbeat line\n");
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["node.log", "node.log.1", "node.log.2"]);

        node.write_all(b"after\n").unwrap();
        assert_eq!(read(&dir.join(FILE)), "after\n");
        assert!(!rotate_if_full(dir, 8).unwrap());
        assert!(!rotate_if_full(&dir.join("absent"), 8).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn log_is_private_and_never_follows_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let logs = temp.path().join("Logs").join("Scarlett Node");
        let helper = temp.path().join("unused-helper");
        let mut file = open(&logs, &helper).unwrap();
        file.write_all(b"line\n").unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&logs), 0o700);
        assert_eq!(mode(&logs.join(FILE)), 0o600);

        std::fs::set_permissions(logs.join(FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
        open(&logs, &helper).unwrap().write_all(b"again\n").unwrap();
        assert_eq!(read(&logs.join(FILE)), "line\nagain\n");
        assert_eq!(mode(&logs.join(FILE)), 0o600);

        std::fs::write(logs.join(FILE), vec![b'x'; LIMIT as usize]).unwrap();
        open(&logs, &helper).unwrap();
        assert_eq!(std::fs::metadata(logs.join(FILE)).unwrap().len(), 0);
        assert_eq!(std::fs::metadata(archive(&logs, 1)).unwrap().len(), LIMIT);
        assert_eq!(mode(&archive(&logs, 1)), 0o600);

        std::fs::remove_file(logs.join(FILE)).unwrap();
        std::os::unix::fs::symlink(temp.path().join("elsewhere"), logs.join(FILE)).unwrap();
        assert!(open(&logs, &helper).is_err());
        assert!(rotate_if_full(&logs, 0).is_err());
        assert!(!temp.path().join("elsewhere").exists());
        let shared = temp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open(&shared, &helper).is_err());
    }
}
