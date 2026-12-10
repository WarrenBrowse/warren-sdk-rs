//! File-backed persistence for the anti-rollback floor, the trust-on-first-use
//! server pin, the token rotation and the device identity, so they survive
//! process restarts.
//!
//! The in-memory defaults reset every run, which lets a network attacker replay an
//! older-but-validly-signed list to a freshly launched client. These stores write
//! the trusted state to a small file, closing that window for native and FFI
//! consumers alike.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use warren_api::{AnchorStore, DeviceIdentity};
use warren_contract::product::AnchorSuccessionChain;
use warren_contract::v3_read::V3Seen;

use crate::{GenerationStore, ServerKeyStore};

/// A [`GenerationStore`] that persists the highest trusted generation to a file
/// (decimal text). Writes are best-effort (the trait cannot report I/O errors);
/// the in-memory cache always reflects the highest value seen this run.
///
/// Each write is whole, through a side file synced before its rename, and
/// starts from the file as it is under an advisory lock on `<path>.lock`,
/// so processes sharing one state directory never lower each other's floor in
/// the file; a process adopts a higher floor another one kept at its next
/// store, and reads its own until then. A file that exists but cannot be
/// read is never written over. A side file a writer left when it died is
/// removed as the [`FileAnchorStore`] ones are. A store that raises the
/// floor waits for another process holding the lock, on the thread that
/// stores.
#[derive(Debug)]
pub struct FileGenerationStore {
    path: PathBuf,
    floor: Mutex<u64>,
}

impl FileGenerationStore {
    /// Opens (or initializes) the store at `path`, reading any persisted floor.
    ///
    /// # Errors
    ///
    /// [`std::io::Error`] if `path` exists but cannot be read. A missing file is
    /// not an error (the floor starts at `0`).
    pub fn new(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let floor = read_u64(&path)?;
        clear_side_files(&path, &beside(&path, ".lock"));
        Ok(Self {
            path,
            floor: Mutex::new(floor),
        })
    }
}

impl GenerationStore for FileGenerationStore {
    fn load_floor(&self) -> u64 {
        *self.floor.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn store_floor(&self, generation: u64) {
        let mut floor = self.floor.lock().unwrap_or_else(|e| e.into_inner());
        if generation <= *floor {
            return;
        }
        // Another process on the same state directory may have kept a
        // higher floor since this one read the file: the read, the
        // comparison and the write run under its lock. A lock that cannot
        // be taken does not hold the write back.
        let held = locked(&beside(&self.path, ".lock"), true);
        if held.is_some() {
            remove_side_files(&self.path);
        }
        // A file that cannot be read may hold a higher floor: never write
        // over it. This process still holds the floor it verified.
        let Ok(on_disk) = read_u64(&self.path) else {
            *floor = generation;
            return;
        };
        *floor = generation.max(on_disk);
        if *floor > on_disk {
            // Best-effort: the trait has no error channel, and the in-memory cache
            // still guards anti-rollback for the rest of this run on a write failure.
            let _ = write_whole(&self.path, floor.to_string().as_bytes());
        }
    }
}

/// A [`ServerKeyStore`] that persists the trust-on-first-use server pin (hex text)
/// to a file, so the pin learned on the first fetch survives a restart.
///
/// The pin is written whole, through a side file synced before its rename,
/// under an advisory lock on `<path>.lock`: of processes sharing one state
/// directory that learn a pin at once, the first one kept is the pin of
/// every one. A
/// file that exists but cannot be read is never written over. The first
/// pin waits for another process holding the lock, on the thread that
/// stores it.
#[derive(Debug)]
pub struct FileServerKeyStore {
    path: PathBuf,
    pin: Mutex<Option<String>>,
}

impl FileServerKeyStore {
    /// Opens (or initializes) the store at `path`, reading any persisted pin.
    ///
    /// # Errors
    ///
    /// [`std::io::Error`] if `path` exists but cannot be read. A missing file is
    /// not an error (no pin yet).
    pub fn new(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let pin = read_pin(&path)?;
        clear_side_files(&path, &beside(&path, ".lock"));
        Ok(Self {
            path,
            pin: Mutex::new(pin),
        })
    }
}

impl ServerKeyStore for FileServerKeyStore {
    fn load_pin(&self) -> Option<String> {
        self.pin.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn store_pin(&self, server_pubkey_hex: &str) {
        let mut pin = self.pin.lock().unwrap_or_else(|e| e.into_inner());
        if pin.is_some() {
            return;
        }
        // Another process on the same state directory may have pinned a
        // key since this one read the file: that pin is the first one, and
        // stays.
        let held = locked(&beside(&self.path, ".lock"), true);
        if held.is_some() {
            remove_side_files(&self.path);
        }
        match read_pin(&self.path) {
            Ok(Some(kept)) => *pin = Some(kept),
            Ok(None) => {
                *pin = Some(server_pubkey_hex.to_owned());
                let _ = write_whole(&self.path, server_pubkey_hex.as_bytes());
            }
            // A file that cannot be read may hold another process's pin:
            // never write over it. This process pins for itself.
            Err(_) => *pin = Some(server_pubkey_hex.to_owned()),
        }
    }
}

/// An [`AnchorStore`] that keeps, in one JSON file, the succession
/// statements each followed anchor reached
/// ([`crate::WarrenClientBuilder::anchor_store`]), so a restarted client
/// verifies the `/v3` documents under the generation it reached before it
/// asks the network. Keep it beside the other state files.
///
/// The file holds public statements only. Writes are best-effort (the trait
/// has no error channel) and whole, through a side file: a store that
/// cannot write leaves the anchor at its shipped generation at the next
/// start, which then follows the served chain again. Each write starts from
/// the file as it is and holds an advisory lock on `<path>.lock`, so
/// processes sharing one state directory never move an anchor back nor
/// drop each other's.
///
/// The `/v3` routes a document was verified from
/// ([`AnchorStore::store_seen`]) sit beside it, in `<path>.v3-seen`: a JSON
/// object holding the sorted route paths of each API environment, which
/// only grow, also when several processes mark at once (each rewrite holds
/// an advisory lock on `<path>.v3-seen.lock`). A marks file that cannot be
/// read, holds another shape or is empty, at open or later, heals to every
/// route marked ([`V3Seen::all`]): it is rewritten whole as
/// `{"all_routes_marked":true}`, the store logs one warning that names no
/// path, and a `404` on any `/v3` document route is refused from then on.
/// Read as no mark, it would turn every sticky route back into one that
/// falls back. Why that form: [`V3Seen`]. Earlier builds of this store read
/// it as damage: from 45cba53 to db07d63 they refuse to open on it, which
/// stays closed; from 4724d50 to daa6fee they read it as no mark, and
/// write their own list over it at their next mark. A marks file that
/// cannot be written leaves the marks to the process.
///
/// A side file a writer left when it died between its write and its rename
/// is removed at the next open, or the next write, that takes that file's
/// lock, once it is a minute old. A writer still at work holds the lock, or
/// wrote its side file seconds ago, so its own stays.
#[derive(Debug)]
pub struct FileAnchorStore {
    path: PathBuf,
    kept: Mutex<Vec<AnchorSuccessionChain>>,
    seen: Mutex<Marks>,
}

/// The marks file of a [`FileAnchorStore`]: a JSON object holding one
/// [`V3Seen::persisted_value`] per API environment, or the form of
/// [`V3Seen::all`] alone, `{"all_routes_marked":true}`, for every route of
/// every environment marked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Marks {
    all: bool,
    scopes: std::collections::BTreeMap<String, V3Seen>,
}

impl Marks {
    fn all() -> Self {
        Self {
            all: true,
            scopes: std::collections::BTreeMap::new(),
        }
    }

    /// The marks of `scope`.
    fn get(&self, scope: &str) -> V3Seen {
        if self.all {
            return V3Seen::all();
        }
        self.scopes.get(scope).cloned().unwrap_or_default()
    }

    /// Joins `seen` to the marks of `scope`, dropping none.
    fn add(&mut self, scope: &str, seen: &V3Seen) {
        if !self.all {
            warren_api::followed::keep_seen(&mut self.scopes, scope, seen);
        }
    }

    /// Joins `other`, dropping no mark.
    fn join(&mut self, other: &Self) {
        if self.all {
            return;
        }
        if other.all {
            *self = Self::all();
            return;
        }
        for (scope, seen) in &other.scopes {
            self.add(scope, seen);
        }
    }

    /// The marks a file holds, `None` when it holds another shape.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        if V3Seen::from_persisted_value(&value).is_some_and(|seen| seen.is_all()) {
            return Some(Self::all());
        }
        let serde_json::Value::Object(scopes) = value else {
            return None;
        };
        let scopes = scopes
            .iter()
            .map(|(scope, seen)| Some((scope.clone(), V3Seen::from_persisted_value(seen)?)))
            .collect::<Option<_>>()?;
        Some(Self { all: false, scopes })
    }

    /// The bytes of the file that holds these marks.
    fn to_json(&self) -> Vec<u8> {
        if self.all {
            return V3Seen::all().persisted_json();
        }
        serde_json::Value::Object(
            self.scopes
                .iter()
                .map(|(scope, seen)| (scope.clone(), seen.persisted_value()))
                .collect(),
        )
        .to_string()
        .into_bytes()
    }
}

/// What the marks file holds.
enum OnDisk {
    /// Marks it holds, none when it is missing.
    Read(Marks),
    /// It holds another shape, or cannot be read.
    Damaged,
}

impl FileAnchorStore {
    /// Opens (or initializes) the store at `path`, reading what it kept. A
    /// missing chains file, or one that does not parse, keeps nothing; a
    /// missing marks file keeps no mark; a marks file that cannot be read or
    /// does not parse heals to every route marked (see [`FileAnchorStore`]).
    ///
    /// # Errors
    ///
    /// [`std::io::Error`] if `path` exists but cannot be read, or if its
    /// directory does not take a new file (missing, read-only) or does not
    /// let one be removed: such a store would keep the `/v3` marks for the
    /// process only.
    pub fn new(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let kept = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let store = Self {
            path,
            kept: Mutex::new(kept),
            seen: Mutex::new(Marks::default()),
        };
        // Side files a writer that died between its write and its rename
        // left behind.
        clear_side_files(&store.path, &store.chain_lock_path());
        clear_side_files(&store.seen_path(), &store.seen_lock_path());
        // A store that cannot write keeps its `/v3` marks for the process
        // only, and a restarted client would take a forged `404` for a
        // route the API does not serve: refuse it here, where the caller
        // can still choose.
        store.probe_writable()?;
        {
            let mut memory = store.seen.lock().unwrap_or_else(|e| e.into_inner());
            match store.seen_on_disk() {
                OnDisk::Read(marks) => *memory = marks,
                OnDisk::Damaged => store.sync_seen(&mut memory, None),
            }
        }
        Ok(store)
    }

    /// Creates and removes a side file beside the chains: the directory
    /// takes the files every write renames into it. A side file of its own
    /// ([`side_file`]), created new ([`create_side_file`]), so stores
    /// opening at once never share it, and one a crash leaves behind is
    /// cleared as one.
    fn probe_writable(&self) -> std::io::Result<()> {
        let probe = side_file(&self.path);
        create_side_file(&probe)?;
        match std::fs::remove_file(&probe) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// `<path>.lock`, held while the chain file is rewritten.
    fn chain_lock_path(&self) -> PathBuf {
        beside(&self.path, ".lock")
    }

    /// `<path>.v3-seen`, the file of the `/v3` marks.
    fn seen_path(&self) -> PathBuf {
        beside(&self.path, ".v3-seen")
    }

    /// `<path>.v3-seen.lock`, held while the marks file is rewritten.
    fn seen_lock_path(&self) -> PathBuf {
        beside(&self.path, ".v3-seen.lock")
    }

    /// The marks file as it is now.
    fn seen_on_disk(&self) -> OnDisk {
        match std::fs::read(self.seen_path()) {
            Ok(bytes) => Marks::parse(&bytes).map_or(OnDisk::Damaged, OnDisk::Read),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => OnDisk::Read(Marks::default()),
            Err(_) => OnDisk::Damaged,
        }
    }

    /// Joins what the marks file holds, `memory`, and `added`, rewrites the
    /// file whole when it lacks any of it, and leaves the join in `memory`.
    /// The read, the join and the write run under an advisory lock on
    /// `<path>.v3-seen.lock`, so a process marking at once drops none of
    /// this one's marks, nor this one of its. A lock that cannot be taken
    /// does not hold the write back.
    ///
    /// A file that cannot be read, or holds another shape, heals: it is read
    /// as every route marked ([`V3Seen::all`]), which drops no mark it held,
    /// and rewritten in that form. The store logs it once, when its own
    /// marks turn to every route marked.
    fn sync_seen(&self, memory: &mut Marks, added: Option<(&str, &V3Seen)>) {
        let held = locked(&self.seen_lock_path(), true);
        if held.is_some() {
            remove_side_files(&self.seen_path());
        }
        let (mut merged, on_disk) = match self.seen_on_disk() {
            OnDisk::Read(marks) => (marks.clone(), Some(marks)),
            OnDisk::Damaged => {
                if !memory.all {
                    // No path, and none of the bytes read: the file sits
                    // in the client's state directory, beside its identity.
                    tracing::warn!(
                        "the /v3 marks could not be read and now count every /v3 document \
                         route as verified: a 404 on any of them is refused"
                    );
                }
                (Marks::all(), None)
            }
        };
        merged.join(memory);
        if let Some((scope, seen)) = added {
            merged.add(scope, seen);
        }
        // Compared with the file rather than with memory, so a write that
        // failed is tried again at the next mark.
        if on_disk.as_ref() != Some(&merged) {
            let _ = write_whole(&self.seen_path(), &merged.to_json());
        }
        *memory = merged;
    }
}

impl AnchorStore for FileAnchorStore {
    fn load(&self, subject: &str) -> Option<AnchorSuccessionChain> {
        self.kept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|kept| kept.subject == subject)
            .cloned()
    }

    fn store(&self, reached: &AnchorSuccessionChain) {
        // With nothing to verify a kept entry, each one counts as verified
        // (`keep_reached`).
        self.store_verified(reached, &|_| true);
    }

    fn store_verified(
        &self,
        reached: &AnchorSuccessionChain,
        verifies: &dyn Fn(&AnchorSuccessionChain) -> bool,
    ) {
        use warren_api::followed::{keep_read_back, keep_verified};

        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        // Another process on the same state directory may be storing too:
        // the read, the merge and the write run under an advisory lock on
        // `<path>.lock`, so neither drops the other's chain. A lock that
        // cannot be taken does not hold the write back.
        let held = locked(&self.chain_lock_path(), true);
        if held.is_some() {
            remove_side_files(&self.path);
        }
        // Another process may have written a longer chain since this one
        // opened the file: start from the file, so the store only ever
        // moves each anchor forward.
        let on_disk: Vec<AnchorSuccessionChain> = std::fs::read(&self.path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        // What this process holds is a copy, unverified since it was read:
        // it adds generations, and replaces no signatures. Only the chain
        // the follower verified does.
        let mut merged = on_disk.clone();
        for chain in kept.iter() {
            keep_read_back(&mut merged, chain);
        }
        keep_verified(&mut merged, reached, verifies);
        // Compared with the file rather than with memory, so a write that
        // failed is tried again at the next store.
        if merged != on_disk
            && let Ok(json) = serde_json::to_vec(&merged)
        {
            let _ = write_whole(&self.path, &json);
        }
        *kept = merged;
    }

    fn load_seen(&self, scope: &str) -> V3Seen {
        let mut memory = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        // Another process may have marked since: what the file holds joins
        // the marks here. A file damaged since heals.
        match self.seen_on_disk() {
            OnDisk::Read(marks) => memory.join(&marks),
            OnDisk::Damaged => self.sync_seen(&mut memory, None),
        }
        memory.get(scope)
    }

    fn store_seen(&self, scope: &str, seen: &V3Seen) {
        let mut memory = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        self.sync_seen(&mut memory, Some((scope, seen)));
    }
}

/// Reads a persisted `u64` floor, treating a missing file or unparsable content as
/// `0` (a corrupt floor must not crash; anti-rollback simply restarts from zero).
fn read_u64(path: &Path) -> std::io::Result<u64> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(s.trim().parse().unwrap_or(0)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// The token rotation kept at `path` for [`crate::WarrenClientBuilder::token_rotation`]:
/// read back, or drawn and kept there on first use.
///
/// An exit gives a client back its inner address and forwarded ports only
/// when it leads with the serial its previous session was admitted on, so a
/// client that draws a new rotation at every start loses both at every
/// restart. A path it cannot write to leaves this process its own draw.
#[must_use]
pub fn kept_token_rotation(path: &Path) -> u64 {
    if let Some(kept) = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
    {
        return kept;
    }
    let drawn: u64 = rand::random();
    let _ = write_whole(path, drawn.to_string().as_bytes());
    drawn
}

/// This install's device identity (warren-core doc 115), kept at `path` for
/// [`crate::WarrenClientBuilder::device`]: read back, or drawn
/// ([`DeviceIdentity::generate`]) and kept there on first use. Keep it next to
/// the token rotation, in the install's own state directory.
///
/// The account's device list names an install by this identity, so one
/// drawn anew at every start would add a device to the list at every start.
/// A path it cannot write to leaves this process its own draw, and an
/// unreadable file is replaced by a new draw.
#[must_use]
pub fn kept_device_identity(path: &Path) -> DeviceIdentity {
    if let Some(kept) = read_device_identity(path) {
        return kept;
    }
    let drawn = DeviceIdentity::generate();
    if let Ok(json) = serde_json::to_vec(&drawn) {
        let _ = write_whole(path, &json);
    }
    drawn
}

/// Keeps `name` as the name of the device identity kept at `path`, once the
/// account renamed the device: the next start registers under it.
///
/// # Errors
///
/// [`std::io::ErrorKind::NotFound`] when no readable identity is kept at
/// `path` (a name is never kept without the identifier it names), or the
/// error of the write.
pub fn keep_device_name(path: &Path, name: &str) -> std::io::Result<()> {
    let mut kept = read_device_identity(path).ok_or(std::io::ErrorKind::NotFound)?;
    name.clone_into(&mut kept.name);
    let json = serde_json::to_vec(&kept).map_err(std::io::Error::other)?;
    write_whole(path, &json)
}

/// Erases the device identity kept at `path`: the device was revoked, or
/// logged out. The next [`kept_device_identity`] draws a new one, which the
/// account lists as a new device.
///
/// # Errors
///
/// The error of the removal; an identity that is not there is already
/// forgotten.
pub fn forget_device_identity(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn read_device_identity(path: &Path) -> Option<DeviceIdentity> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// `<path><suffix>`, a file beside `path`.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Removes the side files a writer of `target` that died between its write
/// and its rename left behind, when the lock `lock` its writers take is
/// free. A writer still at work holds it: its files stay, and the open
/// does not wait for it.
fn clear_side_files(target: &Path, lock: &Path) {
    if let Some(_held) = locked(lock, false) {
        remove_side_files(target);
    }
}

/// The advisory lock on `lock`, created if missing: waited for when `wait`,
/// tried once otherwise. `None` when it cannot be taken (no such directory,
/// a read-only one, a platform without file locks, a link at `lock` on
/// Unix, or, when not waiting, another holder). Released when the file
/// drops.
fn locked(lock: &Path, wait: bool) -> Option<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    // A link planted at the lock is never followed: taking a lock never
    // creates a file elsewhere. Such a lock cannot be taken.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, nix::libc::O_NOFOLLOW);
    let file = options.open(lock).ok()?;
    crate::file_lock::lock_exclusive(&file, wait).ok()?;
    Some(file)
}

/// How old a side file is before it counts as a dead writer's: a write and
/// its rename take milliseconds.
const SIDE_FILE_AGE: std::time::Duration = std::time::Duration::from_secs(60);

/// Removes the side files [`write_whole`] leaves beside `target` when a
/// writer dies between its write and its rename. Called under the lock
/// every writer of `target` takes while it writes, so no writer holding it
/// is live; a side file younger than [`SIDE_FILE_AGE`] also stays, for a
/// writer that could not take the lock and wrote anyway.
fn remove_side_files(target: &Path) {
    let Some(name) = target.file_name() else {
        return;
    };
    let mut prefix = name.to_owned();
    prefix.push(".partial.");
    let dir = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(prefix.as_encoded_bytes())
        {
            continue;
        }
        let old = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= SIDE_FILE_AGE);
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Writes `bytes` to a side file then renames it over `path`, because a torn
/// write would still parse as another value. The side file is this
/// writer's own ([`side_file`]), and created new
/// ([`create_side_file`]), so two writers of one path, in one process or
/// two, never write into each other's. The side file is
/// synced before the rename, and the directory after it on Unix, so a
/// power loss leaves the old file or the new one.
fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_whole_syncing(path, &side_file(path), bytes, &std::fs::File::sync_all)
}

/// A side file of `path` no other writer names:
/// `<path>.partial.<pid>.<n>.<random>`, the process id, a counter of this
/// process and 64 random bits. The random part because a process id comes
/// back: a container's first process has the same one at every start, and
/// counts from zero again past the side files a crash left.
fn side_file(path: &Path) -> PathBuf {
    static SIDE_FILES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut name = path.as_os_str().to_owned();
    name.push(format!(
        ".partial.{}.{}.{:016x}",
        std::process::id(),
        SIDE_FILES.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        rand::random::<u64>()
    ));
    PathBuf::from(name)
}

/// Creates the side file `partial`, refused when anything is already there:
/// a file a dead writer left under a reused process id, or a link someone
/// planted to have the write land elsewhere. Never followed, never
/// truncated.
fn create_side_file(partial: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(partial)
}

/// [`write_whole`] through the side file `partial`, `sync` standing for
/// `fsync`.
fn write_whole_syncing(
    path: &Path,
    partial: &Path,
    bytes: &[u8],
    sync: &dyn Fn(&std::fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write as _;

    // What is already at that name is not this writer's to remove.
    let mut file = create_side_file(partial)?;
    // The bytes reach the disk before the rename makes them the file: a
    // crash then leaves the old file or the new one, never a torn one.
    let synced = file.write_all(bytes).and_then(|()| sync(&file));
    // Closed before the rename, which Windows refuses on an open file.
    drop(file);
    let written = synced.and_then(|()| std::fs::rename(partial, path));
    if written.is_err() {
        let _ = std::fs::remove_file(partial);
        return written;
    }
    // And the rename itself, where a directory can be synced. A sync that
    // fails here leaves a whole file, old or new.
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(
        path.parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    ) {
        let _ = sync(&dir);
    }
    Ok(())
}

/// Reads a persisted pin, treating a missing file as "no pin yet".
fn read_pin(path: &Path) -> std::io::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let s = s.trim().to_owned();
            Ok((!s.is_empty()).then_some(s))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_write_reaches_the_disk_before_it_replaces_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchors");
        std::fs::write(&path, "old").unwrap();
        // At each sync: whether `path` already holds the new bytes.
        let syncs = Mutex::new(Vec::new());

        write_whole_syncing(&path, &side_file(&path), b"new", &|_| {
            syncs
                .lock()
                .unwrap()
                .push(std::fs::read(&path).unwrap() == b"new");
            Ok(())
        })
        .expect("writes");

        // The side file before the rename; then, where a directory can be
        // synced, the directory that names the file.
        let expected = if cfg!(unix) {
            vec![false, true]
        } else {
            vec![false]
        };
        assert_eq!(*syncs.lock().unwrap(), expected);
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn a_whole_write_that_cannot_sync_leaves_the_file_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchors");
        std::fs::write(&path, "old").unwrap();

        let written = write_whole_syncing(&path, &side_file(&path), b"new", &|_| {
            Err(std::io::Error::other("the disk refused"))
        });

        assert!(written.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != "anchors")
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn side_files_a_writer_of_an_earlier_start_left_never_block_a_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token_rotation");
        // A writer under the same process id (a container's first process)
        // died after creating side files; this one counts from zero again.
        let taken = side_file(&path);
        let counted: u64 = taken
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.split('.').nth(3))
            .and_then(|count| count.parse().ok())
            .expect("the side file names its count");
        for count in counted + 1..counted + 200 {
            let left = format!("token_rotation.partial.{}.{count}", std::process::id());
            std::fs::write(dir.path().join(left), "left").unwrap();
        }

        write_whole(&path, b"new").expect("a side file of its own");

        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn a_whole_write_never_writes_through_a_link_at_its_side_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchors");
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&path, "old").unwrap();
        std::fs::write(&elsewhere, "someone else's").unwrap();
        let partial = side_file(&path);
        std::os::unix::fs::symlink(&elsewhere, &partial).unwrap();

        let written = write_whole_syncing(&path, &partial, b"new", &|_| Ok(()));

        assert!(written.is_err(), "a name already taken is refused");
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"someone else's");
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert!(
            std::fs::symlink_metadata(&partial).is_ok(),
            "what was there is not this writer's to remove"
        );
    }

    #[test]
    fn a_kept_token_rotation_is_read_back_by_the_next_process() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token_rotation");

        let drawn = kept_token_rotation(&path);

        assert_eq!(kept_token_rotation(&path), drawn);
    }

    #[test]
    fn an_unreadable_token_rotation_is_drawn_again_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token_rotation");
        std::fs::write(&path, b"not a number").unwrap();

        let drawn = kept_token_rotation(&path);

        assert_eq!(kept_token_rotation(&path), drawn);
    }

    #[test]
    fn a_kept_device_identity_is_read_back_by_the_next_process() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");

        let drawn = kept_device_identity(&path);

        assert_eq!(kept_device_identity(&path), drawn);
    }

    #[test]
    fn an_unreadable_device_identity_is_drawn_again_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        std::fs::write(&path, b"{\"device_id\":\"short\"}").unwrap();

        let drawn = kept_device_identity(&path);

        assert_eq!(kept_device_identity(&path), drawn);
    }

    #[test]
    fn a_kept_name_replaces_the_name_and_keeps_the_identifier() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let drawn = kept_device_identity(&path);

        keep_device_name(&path, "calm heron").unwrap();

        let kept = kept_device_identity(&path);
        assert_eq!(kept.device_id, drawn.device_id);
        assert_eq!(kept.name, "calm heron");
    }

    #[test]
    fn a_name_is_never_kept_for_an_identity_that_was_never_drawn() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");

        let err = keep_device_name(&path, "calm heron").unwrap_err();

        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert!(!path.exists());
    }

    #[test]
    fn a_forgotten_device_identity_is_drawn_anew() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let drawn = kept_device_identity(&path);

        forget_device_identity(&path).unwrap();

        assert!(!path.exists());
        assert_ne!(kept_device_identity(&path).device_id, drawn.device_id);
        forget_device_identity(&dir.path().join("never-drawn"))
            .expect("forgetting nothing is done already");
    }

    #[test]
    fn generation_floor_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gen");

        let store = FileGenerationStore::new(&path).unwrap();
        assert_eq!(store.load_floor(), 0, "missing file starts at zero");
        store.store_floor(7);
        assert_eq!(store.load_floor(), 7);

        // A fresh instance (modelling a restart) reads the persisted floor.
        let reopened = FileGenerationStore::new(&path).unwrap();
        assert_eq!(reopened.load_floor(), 7, "floor survives a restart");
    }

    #[test]
    fn generation_floor_never_decreases() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileGenerationStore::new(dir.path().join("gen")).unwrap();
        store.store_floor(5);
        store.store_floor(3); // a replayed older list must not lower the floor
        assert_eq!(store.load_floor(), 5);
    }

    #[test]
    fn server_pin_persists_and_is_write_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pin");

        let store = FileServerKeyStore::new(&path).unwrap();
        assert_eq!(store.load_pin(), None);
        store.store_pin("ab");
        // Trust-on-first-use: a later (attacker-supplied) key must not overwrite.
        store.store_pin("cd");
        assert_eq!(store.load_pin().as_deref(), Some("ab"));

        let reopened = FileServerKeyStore::new(&path).unwrap();
        assert_eq!(reopened.load_pin().as_deref(), Some("ab"));
    }

    #[test]
    fn a_floor_another_process_kept_is_never_lowered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gen");
        // Two processes on one state directory, both opened before either
        // wrote.
        let first = FileGenerationStore::new(&path).unwrap();
        let second = FileGenerationStore::new(&path).unwrap();

        first.store_floor(5);
        second.store_floor(3);

        assert_eq!(FileGenerationStore::new(&path).unwrap().load_floor(), 5);
        assert_eq!(second.load_floor(), 5, "the floor read under the lock");
    }

    #[test]
    fn the_first_pin_kept_wins_over_one_another_process_learns_later() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pin");
        let first = FileServerKeyStore::new(&path).unwrap();
        let second = FileServerKeyStore::new(&path).unwrap();

        first.store_pin("ab");
        second.store_pin("cd");

        assert_eq!(
            FileServerKeyStore::new(&path)
                .unwrap()
                .load_pin()
                .as_deref(),
            Some("ab")
        );
        assert_eq!(second.load_pin().as_deref(), Some("ab"));
    }

    /// Writes `name` in `dir` as a writer that died an hour ago left it.
    fn left_an_hour_ago(dir: &Path, name: &str) {
        let path = dir.join(name);
        std::fs::write(&path, "x").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
    }

    /// The names in `dir` that hold `.partial`.
    fn side_files_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".partial"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn side_files_a_dead_writer_of_the_floor_or_the_pin_left_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        left_an_hour_ago(dir.path(), "gen.partial.4242.0");
        left_an_hour_ago(dir.path(), "pin.partial.4242.1");

        let floor = FileGenerationStore::new(dir.path().join("gen")).unwrap();
        let pin = FileServerKeyStore::new(dir.path().join("pin")).unwrap();

        assert!(side_files_in(dir.path()).is_empty());

        // And at a write, for one left after the store opened.
        left_an_hour_ago(dir.path(), "gen.partial.4242.2");
        left_an_hour_ago(dir.path(), "pin.partial.4242.3");
        floor.store_floor(4);
        pin.store_pin("ab");

        assert!(side_files_in(dir.path()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_floor_or_a_pin_file_that_cannot_be_read_is_never_written_over() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let (gen_path, pin_path) = (dir.path().join("gen"), dir.path().join("pin"));
        std::fs::write(&gen_path, "1").unwrap();
        let floor = FileGenerationStore::new(&gen_path).unwrap();
        let pin = FileServerKeyStore::new(&pin_path).unwrap();
        // Another process keeps a higher floor and a pin, and the files
        // then cannot be read.
        std::fs::write(&gen_path, "9").unwrap();
        std::fs::write(&pin_path, "ab").unwrap();
        for path in [&gen_path, &pin_path] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        // A superuser reads through the mode: nothing to prove there.
        let unreadable = std::fs::read(&gen_path).is_err();

        floor.store_floor(5);
        pin.store_pin("cd");

        for path in [&gen_path, &pin_path] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        if unreadable {
            assert_eq!(std::fs::read(&gen_path).unwrap(), b"9");
            assert_eq!(std::fs::read(&pin_path).unwrap(), b"ab");
        }
        assert_eq!(floor.load_floor(), 5, "the process keeps what it verified");
    }

    /// The lock every writer of a store file takes, on every platform a
    /// client runs on (Android included, where std's own lock answers
    /// `Unsupported` at the toolchains that build it).
    #[test]
    fn a_store_lock_is_refused_while_held_and_taken_again_once_released() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("gen.lock");

        let first = locked(&lock, false);
        assert!(first.is_some(), "a free lock is taken");
        assert!(locked(&lock, false).is_none(), "a held lock is refused");
        drop(first);

        assert!(
            locked(&lock, false).is_some(),
            "a released lock is taken again"
        );
    }

    #[test]
    fn a_writer_waits_for_the_store_lock_another_holds() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("gen.lock");
        let holder = locked(&lock, false).expect("a free lock is taken");
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            let released_at = std::time::Instant::now();
            drop(holder);
            released_at
        });

        let waited = locked(&lock, true);
        let taken_at = std::time::Instant::now();
        let released_at = release.join().unwrap();

        assert!(waited.is_some(), "the lock is taken once released");
        assert!(
            taken_at >= released_at,
            "the writer waited for the holder to release it"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_a_lock_file_is_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, dir.path().join("gen.lock")).unwrap();

        FileGenerationStore::new(dir.path().join("gen"))
            .unwrap()
            .store_floor(3);

        assert!(std::fs::symlink_metadata(&elsewhere).is_err());
        assert_eq!(std::fs::read(dir.path().join("gen")).unwrap(), b"3");
    }

    #[cfg(unix)]
    #[test]
    fn the_floor_and_the_pin_are_written_whole_never_through_the_file_in_place() {
        let dir = tempfile::tempdir().unwrap();
        // A link where each file goes: a write in place lands at the other
        // end, a whole write puts a new file in its place.
        let (gen_path, pin_path) = (dir.path().join("gen"), dir.path().join("pin"));
        let (gen_target, pin_target) =
            (dir.path().join("gen-target"), dir.path().join("pin-target"));
        std::fs::write(&gen_target, "1").unwrap();
        std::fs::write(&pin_target, "").unwrap();
        std::os::unix::fs::symlink(&gen_target, &gen_path).unwrap();
        std::os::unix::fs::symlink(&pin_target, &pin_path).unwrap();

        FileGenerationStore::new(&gen_path).unwrap().store_floor(7);
        FileServerKeyStore::new(&pin_path).unwrap().store_pin("ab");

        assert_eq!(std::fs::read(&gen_target).unwrap(), b"1");
        assert_eq!(std::fs::read(&pin_target).unwrap(), b"");
        assert!(!std::fs::symlink_metadata(&gen_path).unwrap().is_symlink());
        assert_eq!(std::fs::read(&gen_path).unwrap(), b"7");
        assert_eq!(std::fs::read(&pin_path).unwrap(), b"ab");
    }
}
