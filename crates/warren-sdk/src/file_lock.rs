//! The advisory lock that processes sharing a state directory take on a
//! file: the writers of the store files ([`crate::store`]) and the
//! placement mirror ([`crate::placement`]).
//!
//! Every Unix takes it through `flock(2)`: std's `File::lock` and
//! `File::try_lock` answer `Unsupported` on Android at the toolchains that
//! build it (1.91 and 1.95; std's list names Android from 1.99), which left
//! every store merge and the placement mirror there without their lock. One
//! call for every Unix keeps the Android path the one the host tests run. Elsewhere it is std's own
//! lock. Either way the lock belongs to the open file and is released when
//! that file closes.

use std::fs::File;

/// Takes the exclusive lock on `file`: waited for when `wait`, tried once
/// otherwise.
///
/// # Errors
///
/// [`std::io::ErrorKind::WouldBlock`] when not waiting and another open
/// file holds the lock, or the error the platform answers (a file system
/// without locks).
pub(crate) fn lock_exclusive(file: &File, wait: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::fs::FlockOperation;
        let operation = if wait {
            FlockOperation::LockExclusive
        } else {
            FlockOperation::NonBlockingLockExclusive
        };
        // A signal delivered to this thread during the wait interrupts it:
        // wait again, the lock is still wanted.
        rustix::io::retry_on_intr(|| rustix::fs::flock(file, operation))
            .map_err(std::io::Error::from)
    }
    #[cfg(not(unix))]
    {
        if wait {
            file.lock()
        } else {
            file.try_lock().map_err(std::io::Error::from)
        }
    }
}
