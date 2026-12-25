//! Files and directories with the data of all accounts: only the owner may read them.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Creates `dir` and what is missing above it. A directory that exists keeps its rights.
pub(super) fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Opens a file for writing, empty. A file that exists loses the rights of others; a device such
/// as `/dev/stdout` keeps its own.
pub(super) fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = file.metadata()?;
        let mode = metadata.permissions().mode();
        if metadata.is_file() && mode & 0o007 != 0 {
            // Fails if the file belongs to someone else, who then decides about its mode.
            let _ = file.set_permissions(fs::Permissions::from_mode(mode & 0o770));
        }
    }
    Ok(file)
}

/// Writes the output of a command, such as `rustsql dump --output`.
pub fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    create_private_file(path)?.write_all(contents)
}
