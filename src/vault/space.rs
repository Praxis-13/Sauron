// Estimate a full copy on the destination, including block rounding, directory
// entries and a reserve for encryption headers, long names and filesystem metadata.
use super::*;
use std::collections::HashSet;

#[derive(Default)]
struct Estimate {
    bytes: u64,
    inodes: u64,
    /// The files' own sizes, before encryption and block rounding.
    plain: u64,
}

impl Estimate {
    fn include(&mut self, source: &Path, block: u64) -> Result<()> {
        let mut pending = vec![source.to_owned()];
        let mut links = HashSet::new();
        while let Some(path) = pending.pop() {
            let m = fs::symlink_metadata(&path).map_err(err)?;
            self.bytes = self.bytes.saturating_add(block);
            self.inodes = self.inodes.saturating_add(2);
            if m.is_dir() {
                for child in fs::read_dir(path).map_err(err)? {
                    pending.push(child.map_err(err)?.path());
                }
            } else if m.nlink() == 1 || links.insert((m.dev(), m.ino())) {
                self.plain = self.plain.saturating_add(m.len());
                let blocks = m.len().div_ceil(4096);
                let size = m
                    .len()
                    .saturating_add(blocks.saturating_mul(32))
                    .saturating_add(18);
                self.bytes = self
                    .bytes
                    .saturating_add(size.div_ceil(block).saturating_mul(block));
            }
        }
        self.bytes = self.bytes.saturating_add(1024 * 1024);
        Ok(())
    }

    fn check(&self, path: &Path, free: u64, inodes: Option<u64>) -> Result<()> {
        if self.bytes > free {
            return Err(format!(
                "Insufficient storage at {}. Estimated need {} MiB, available {} MiB.",
                path.display(),
                self.bytes.div_ceil(1 << 20),
                free >> 20
            ));
        }
        if let Some(available) = inodes.filter(|n| self.inodes > *n) {
            return Err(format!(
                "Insufficient free file entries at {}. Estimated need {}, available {}.",
                path.display(),
                self.inodes,
                available
            ));
        }
        Ok(())
    }
}

/// Free bytes for this account at `dst`.
pub(super) fn free_bytes(dst: &Path) -> Result<u64> {
    let path = CString::new(dst.as_os_str().as_bytes()).map_err(err)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(err(io::Error::last_os_error()));
    }
    let stat = unsafe { stat.assume_init() };
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// What copying `sources` takes: (bytes needed for the encrypted copy at
/// `dst`, bytes of the files as they are).
pub(super) fn sizes<'a>(sources: impl Iterator<Item = &'a Path>, dst: &Path) -> Result<(u64, u64)> {
    let path = CString::new(dst.as_os_str().as_bytes()).map_err(err)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(err(io::Error::last_os_error()));
    }
    let stat = unsafe { stat.assume_init() };
    let mut estimate = Estimate::default();
    for source in sources {
        estimate.include(source, stat.f_frsize.max(1))?;
    }
    Ok((estimate.bytes, estimate.plain))
}

pub(super) fn check_copy<'a>(sources: impl Iterator<Item = &'a Path>, dst: &Path) -> Result<()> {
    let path = CString::new(dst.as_os_str().as_bytes()).map_err(err)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(err(io::Error::last_os_error()));
    }
    let stat = unsafe { stat.assume_init() };
    let mut estimate = Estimate::default();
    for source in sources {
        estimate.include(source, stat.f_frsize.max(1))?;
    }
    estimate.check(
        dst,
        stat.f_bavail.saturating_mul(stat.f_frsize),
        (stat.f_files > 0).then_some(stat.f_favail),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_directories_and_checks_bytes_and_file_entries() {
        let temp = Temp::new(&std::env::temp_dir()).unwrap();
        fs::write(temp.0.join("note"), vec![0; 8192]).unwrap();
        std::os::unix::fs::symlink("/", temp.0.join("link")).unwrap();
        let mut estimate = Estimate::default();
        estimate.include(&temp.0, 4096).unwrap();
        let first = estimate.bytes;
        estimate.include(&temp.0, 4096).unwrap();
        assert_eq!(estimate.bytes, 2 * first);
        assert!(estimate.check(&temp.0, first, None).is_err());
        assert!(estimate.check(&temp.0, estimate.bytes, Some(1)).is_err());
        assert!(estimate
            .check(&temp.0, estimate.bytes, Some(estimate.inodes))
            .is_ok());
    }
}
