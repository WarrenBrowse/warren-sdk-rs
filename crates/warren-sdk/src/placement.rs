//! Where the next session of a client asks its exit to place it.
//!
//! The exit assigns each session an inner IPv4 address and keys what it holds
//! for the client on that address, its forwarded ports included. A client
//! whose session died without a close (a process killed or updated, a tunnel
//! that went silent past the client's patience) leaves that session live at
//! the exit until its idle timeout, and its mappings until the orphan
//! reaper's grace after that. An independent session started meanwhile is
//! never placed beside a live session of the same serial, so it lands on
//! another address and holds none of its predecessor's ports.
//!
//! Naming the address the predecessor held, on the token the predecessor was
//! admitted on, places the new session on it: the exit admits a v7 setup on a
//! live serial only when it names an address that serial's session holds
//! (warrenguard `8b79f03`), and the forwarded ports bound to that address are
//! the new session's at once, the same public ports. A setup on any other
//! serial naming that address is placed afresh, so the memory hands nothing
//! to another key. Only token dials name it: two sessions of one process
//! never share a serial (the token source skips the ones it holds), whereas
//! the wallet-signed request is one key for all of them.
//!
//! warren-app's `talpid-warren-tunnel` `session_placement` is the model, and
//! its mirror file has this file's format: the address is remembered with the
//! exit that assigned it and named to that exit only, since an exit that has
//! just restarted may hand a named address to whoever names it.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Mutex;

use warrenguard_wire::ExitId;

/// One exit's assignment: `(exit id, inner IPv4)`.
type Assignment = ([u8; 16], Ipv4Addr);

/// What a client remembers of where its sessions were placed.
#[derive(Default)]
pub(crate) struct SessionPlacement {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The last address an exit assigned, with that exit.
    last: Option<Assignment>,
    /// The mirror file, held open and locked for this process's life, so a
    /// second process with the same state directory never names the address
    /// a live session of the first one holds.
    file: Option<std::fs::File>,
}

/// `<exit id as 32 lowercase hex digits> <IPv4>`, the engine's hex form.
fn encode((exit, address): Assignment) -> String {
    format!("{} {address}\n", ExitId::from_bytes(exit).to_hex())
}

/// [`encode`]'s line, or `None` for anything else.
fn decode(line: &str) -> Option<Assignment> {
    let (hex, address) = line.trim().split_once(' ')?;
    let exit = ExitId::from_hex(hex).ok()?;
    let address = address.parse::<Ipv4Addr>().ok()?;
    (!address.is_unspecified()).then_some((*exit.as_bytes(), address))
}

impl SessionPlacement {
    /// A memory mirrored at `path`: read back now, written at every new
    /// assignment. A file another process holds, or one that cannot be
    /// opened (a link planted at `path` among them), leaves the memory
    /// process-local: the address is a hint, and a connect never depends on
    /// it.
    pub(crate) fn kept_at(path: &Path) -> Self {
        let placement = Self::default();
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        // The mirror is rewritten in place: a link planted there is never
        // followed, so no write lands in another file.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, nix::libc::O_NOFOLLOW);
        let Ok(mut file) = options.open(path) else {
            return placement;
        };
        if crate::file_lock::lock_exclusive(&file, false).is_err() {
            return placement;
        }
        let mut text = String::new();
        let _ = std::io::Read::read_to_string(&mut file, &mut text);
        {
            let mut state = placement.lock();
            state.last = decode(&text);
            state.file = Some(file);
        }
        placement
    }

    /// The address to name when dialing `exit`, if a session of this client
    /// was placed there last.
    pub(crate) fn named_for(&self, exit: [u8; 16]) -> Option<Ipv4Addr> {
        match self.lock().last {
            Some((placed_on, address)) if placed_on == exit => Some(address),
            _ => None,
        }
    }

    /// `exit` placed a session of this client on `address`.
    pub(crate) fn placed(&self, exit: [u8; 16], address: Ipv4Addr) {
        if address.is_unspecified() {
            return;
        }
        let mut state = self.lock();
        if state.last == Some((exit, address)) {
            return;
        }
        state.last = Some((exit, address));
        if let Some(file) = state.file.as_mut() {
            let _ = write_line(file, &encode((exit, address)));
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl std::fmt::Debug for SessionPlacement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The inner address is the client's tunnel identity on its exit.
        f.debug_struct("SessionPlacement")
            .field("remembered", &self.lock().last.is_some())
            .finish()
    }
}

/// Rewrites the locked mirror in place.
fn write_line(file: &mut std::fs::File, line: &str) -> std::io::Result<()> {
    use std::io::{Seek, Write};
    file.set_len(0)?;
    file.seek(std::io::SeekFrom::Start(0))?;
    file.write_all(line.as_bytes())?;
    file.sync_data()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXIT: [u8; 16] = [0x5a; 16];
    const OTHER_EXIT: [u8; 16] = [0x7c; 16];
    const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 66, 3, 9);

    #[test]
    fn an_address_is_named_to_the_exit_that_assigned_it_and_to_no_other() {
        let placement = SessionPlacement::default();
        assert_eq!(placement.named_for(EXIT), None, "nothing before a session");

        placement.placed(EXIT, ADDRESS);

        assert_eq!(placement.named_for(EXIT), Some(ADDRESS));
        assert_eq!(
            placement.named_for(OTHER_EXIT),
            None,
            "an exit that never assigned it could hand it to whoever names it"
        );
    }

    #[test]
    fn a_restarted_process_names_what_its_predecessor_was_placed_on() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("placement");
        {
            let first = SessionPlacement::kept_at(&path);
            first.placed(EXIT, ADDRESS);
        }

        let second = SessionPlacement::kept_at(&path);

        assert_eq!(second.named_for(EXIT), Some(ADDRESS));
    }

    #[test]
    fn a_second_live_process_on_the_same_file_names_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("placement");
        let first = SessionPlacement::kept_at(&path);
        first.placed(EXIT, ADDRESS);

        let second = SessionPlacement::kept_at(&path);

        assert_eq!(
            second.named_for(EXIT),
            None,
            "naming a live session's address would place two processes on one downlink"
        );
        assert_eq!(first.named_for(EXIT), Some(ADDRESS));
    }

    #[test]
    fn an_unreadable_mirror_reads_as_no_predecessor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("placement");
        std::fs::write(&path, "10.66.3.9\n").expect("write");

        assert_eq!(SessionPlacement::kept_at(&path).named_for(EXIT), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_planted_at_the_mirror_is_never_written_through() {
        let dir = tempfile::tempdir().expect("tempdir");
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, "untouched").expect("write");
        let path = dir.path().join("placement");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("symlink");

        SessionPlacement::kept_at(&path).placed(EXIT, ADDRESS);

        assert_eq!(
            std::fs::read_to_string(&elsewhere).expect("read"),
            "untouched"
        );
    }

    #[test]
    fn the_mirror_line_keeps_the_app_format_and_refuses_a_malformed_exit_id() {
        let line = format!("{} 10.66.3.9\n", "5a".repeat(16));

        assert_eq!(
            encode((EXIT, ADDRESS)),
            line,
            "warren-app's mirror file has this format"
        );
        assert_eq!(decode(&line), Some((EXIT, ADDRESS)));
        assert_eq!(
            decode(&line.to_uppercase()),
            Some((EXIT, ADDRESS)),
            "a hand-edited file in capitals still names the same exit"
        );
        for malformed in [
            format!("{} 10.66.3.9", "5a".repeat(15)),
            format!("{}5 10.66.3.9", "5a".repeat(15)),
            format!("{}zz 10.66.3.9", "5a".repeat(15)),
            format!("{} 10.66.3.9", "+a".repeat(16)),
            format!("{}\u{e9} 10.66.3.9", "5a".repeat(15)),
            format!("{} 0.0.0.0", "5a".repeat(16)),
        ] {
            assert_eq!(decode(&malformed), None, "{malformed:?} must not decode");
        }
    }
}
