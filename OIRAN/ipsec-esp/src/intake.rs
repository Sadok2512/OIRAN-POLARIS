//! 0.1.0 (Analyzer 2.68.0, cœur OIRAN-POLARIS #17 r294 §2) — the SAs reach
//! the process in a memfd only: never a file path, never an environment
//! variable (systemd's `LISTEN_FDNAMES` gives the descriptor's number and
//! name, never its content).
//!
//! The descriptor must be a memfd (`F_GET_SEALS` fails on any other file),
//! sealed against growth, shrinking and further seals, and still writable,
//! so that its content is overwritten with zeroes once read. It is read once;
//! the copy is wiped when dropped. Nothing in this crate opens a path.

use crate::crypto;
use crate::sa::LoadReport;
use std::os::fd::{AsRawFd, OwnedFd};

const MAX_BYTES: usize = 1 << 20;
const F_SEAL_FUTURE_WRITE: libc::c_int = 0x0010;

/// Bytes that may hold keys: wiped when dropped.
pub struct SecretBuf(Vec<u8>);

impl SecretBuf {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        crypto::wipe(&mut self.0);
    }
}

/// Reads the memfd once, then overwrites it with zeroes. A descriptor that is
/// not a sealed memfd is neither read nor changed.
pub fn take_memfd(fd: OwnedFd) -> Result<SecretBuf, &'static str> {
    let raw = fd.as_raw_fd();
    let seals = unsafe { libc::fcntl(raw, libc::F_GET_SEALS) };
    if seals < 0 {
        return Err("not_a_memfd");
    }
    let required = libc::F_SEAL_SEAL | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
    if seals & required != required {
        return Err("not_sealed");
    }
    if seals & (libc::F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
        return Err("write_sealed");
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw, &mut stat) } < 0 {
        return Err("unreadable");
    }
    let length = usize::try_from(stat.st_size).map_err(|_| "unreadable")?;
    if length == 0 {
        return Err("empty");
    }
    if length > MAX_BYTES {
        return Err("too_large");
    }
    let mapping = unsafe {
        libc::mmap(std::ptr::null_mut(), length, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, raw, 0)
    };
    if mapping == libc::MAP_FAILED {
        return Err("unreadable");
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(mapping.cast::<u8>(), length) };
    let mut content = Vec::with_capacity(length);
    content.extend_from_slice(bytes);
    crypto::wipe(bytes);
    unsafe { libc::munmap(mapping, length) };
    drop(fd);
    Ok(SecretBuf(content))
}

/// Takes the memfd and installs its SAs; a refusal is recorded and served.
pub fn take_and_install(fd: OwnedFd) -> Result<LoadReport, &'static str> {
    let outcome = take_memfd(fd).and_then(|content| crate::store::install(content.as_slice()));
    if let Err(reason) = outcome {
        crate::store::record_refusal(reason);
    }
    outcome
}

/// A sealed memfd of `content`, as the operator's loader hands one over. For
/// tests and the bench; the process itself never creates one.
pub fn sealed_memfd_for_bench(content: &[u8]) -> std::io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;
    let name = b"oiran-ipsec-sa\0";
    let fd = unsafe { libc::memfd_create(name.as_ptr().cast(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut written = 0;
    while written < content.len() {
        let rest = &content[written..];
        let count = unsafe { libc::write(fd.as_raw_fd(), rest.as_ptr().cast(), rest.len()) };
        if count <= 0 {
            return Err(std::io::Error::last_os_error());
        }
        written += count as usize;
    }
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;

    fn duplicate(fd: &OwnedFd) -> OwnedFd {
        unsafe { OwnedFd::from_raw_fd(libc::dup(fd.as_raw_fd())) }
    }

    fn read_all(fd: &OwnedFd) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        let count = unsafe { libc::pread(fd.as_raw_fd(), out.as_mut_ptr().cast(), out.len(), 0) };
        out.truncate(count.max(0) as usize);
        out
    }

    /// The memfd is read once and left full of zeroes, its length unchanged.
    #[test]
    fn the_memfd_is_zeroed_once_read() {
        let memfd = sealed_memfd_for_bench(b"fabricated sa line").unwrap();
        let kept = duplicate(&memfd);
        let content = take_memfd(memfd).unwrap();
        assert_eq!(content.as_slice(), b"fabricated sa line");
        assert_eq!(read_all(&kept), vec![0u8; 18], "zeroed, not truncated (sealed)");
        assert_eq!(take_memfd(kept).map(|content| content.as_slice().to_vec()), Ok(vec![0u8; 18]));
    }

    /// A file reached through a path is refused and left untouched: the SAs
    /// never come from a file.
    #[test]
    fn a_file_from_a_path_is_never_read() {
        let directory = std::env::temp_dir();
        let name = format!("oiran-ipsec-not-a-memfd-{}\0", std::process::id());
        let path = [directory.as_os_str().as_encoded_bytes(), b"/", name.as_bytes()].concat();
        let fd = unsafe { libc::open(path.as_ptr().cast(), libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC, 0o600) };
        assert!(fd >= 0);
        let file = unsafe { OwnedFd::from_raw_fd(fd) };
        let line = b"spi=0x1001 dst=192.0.2.1 mode=tunnel enc=null";
        assert_eq!(unsafe { libc::write(file.as_raw_fd(), line.as_ptr().cast(), line.len()) }, line.len() as isize);
        let kept = duplicate(&file);
        assert_eq!(take_memfd(file).map(|_| ()), Err("not_a_memfd"));
        assert_eq!(read_all(&kept), line.to_vec(), "never read nor changed");
        unsafe { libc::unlink(path.as_ptr().cast()) };
    }

    #[test]
    fn an_unsealed_or_write_sealed_memfd_is_refused() {
        let name = b"oiran-ipsec-test\0";
        let open = || unsafe { OwnedFd::from_raw_fd(libc::memfd_create(name.as_ptr().cast(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)) };
        let fill = |fd: &OwnedFd| assert_eq!(unsafe { libc::write(fd.as_raw_fd(), b"x".as_ptr().cast(), 1) }, 1);
        let unsealed = open();
        fill(&unsealed);
        assert_eq!(take_memfd(unsealed).map(|_| ()), Err("not_sealed"));
        let write_sealed = open();
        fill(&write_sealed);
        let seals = libc::F_SEAL_SEAL | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_WRITE;
        assert_eq!(unsafe { libc::fcntl(write_sealed.as_raw_fd(), libc::F_ADD_SEALS, seals) }, 0);
        assert_eq!(take_memfd(write_sealed).map(|_| ()), Err("write_sealed"));
        let empty = sealed_memfd_for_bench(b"").unwrap();
        assert_eq!(take_memfd(empty).map(|_| ()), Err("empty"));
    }
}
