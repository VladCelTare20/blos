//! In-memory filesystem (ramfs) behind a small path-based VFS.
//!
//! A Unix-flavoured model: every object is a [`Node`] — a byte **file** or a **directory** that
//! maps names to child node ids. Node id 0 is the root directory. Paths are `/`-separated and
//! resolved from the root, honouring `.` and `..` (kept on a walk stack, so no parent pointers
//! are needed). The whole tree lives behind one `RwLock`, so reads (`read`/`list`/`stat`) run
//! concurrently and only mutations (`mkdir`/`write`/`remove`) are exclusive.
//!
//! This is deliberately a concrete ramfs with a filesystem-agnostic free-function API, so a
//! real VFS trait (to mount a disk filesystem alongside it) can slot in later without changing
//! callers.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use lazy_static::lazy_static;
use spin::RwLock;

/// Filesystem operation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsError {
    /// A path component does not exist.
    NotFound,
    /// Target already exists (create/mkdir).
    AlreadyExists,
    /// A path component that must be a directory is a file.
    NotADirectory,
    /// Operation needs a file but the target is a directory (or vice versa).
    IsADirectory,
    /// Removing a non-empty directory.
    NotEmpty,
    /// Malformed path (e.g. empty name, or operating on the root itself).
    InvalidPath,
}

/// What a node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    File,
    Dir,
}

/// A node's metadata: what it is, its size (bytes for files, entries for dirs), and the Unix
/// timestamp of its last modification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metadata {
    pub kind: FileKind,
    pub size: usize,
    pub mtime: u64,
}

/// One entry in a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub kind: FileKind,
    pub size: usize,
    pub mtime: u64,
}

type NodeId = usize;
const ROOT: NodeId = 0;

enum NodeKind {
    File(Vec<u8>),
    Dir(BTreeMap<String, NodeId>),
}

struct Node {
    kind: NodeKind,
    mtime: u64,
}

/// Current wall-clock time in Unix seconds, for stamping modifications.
fn now() -> u64 {
    crate::time::now_unix()
}

/// The in-memory filesystem tree.
pub struct Ramfs {
    nodes: BTreeMap<NodeId, Node>,
    next: NodeId,
}

/// Split `path` into `(parent, name)`, or `None` if it names the root / has no final component.
fn split_parent(path: &str) -> Option<(&str, &str)> {
    let trimmed = path.trim_end_matches('/');
    let idx = trimmed.rfind('/')?;
    let name = &trimmed[idx + 1..];
    if name.is_empty() {
        return None;
    }
    let parent = if idx == 0 { "/" } else { &trimmed[..idx] };
    Some((parent, name))
}

/// Resolve `path` against the absolute working directory `base` into a canonical absolute path.
/// An absolute `path` (leading `/`) ignores `base`; a relative one is taken from `base`. `.` and
/// `..` are folded away (`..` at the root is a no-op), and empty components (from `//`) are dropped.
pub fn normalize_path(base: &str, path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    if !path.starts_with('/') {
        // Relative: start from the base directory's components.
        stack.extend(base.split('/').filter(|c| !c.is_empty()));
    }
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        match comp {
            "." => {}
            ".." => {
                stack.pop();
            }
            c => stack.push(c),
        }
    }
    let mut out = String::from("/");
    for (i, c) in stack.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(c);
    }
    out
}

impl Ramfs {
    /// A fresh filesystem with an empty root directory.
    pub fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            ROOT,
            Node {
                kind: NodeKind::Dir(BTreeMap::new()),
                mtime: now(),
            },
        );
        Ramfs { nodes, next: 1 }
    }

    fn alloc(&mut self, kind: NodeKind) -> NodeId {
        let id = self.next;
        self.next += 1;
        self.nodes.insert(id, Node { kind, mtime: now() });
        id
    }

    /// Resolve an absolute path to a node id, following `.`/`..` via a walk stack.
    fn resolve(&self, path: &str) -> Result<NodeId, FsError> {
        let mut stack = alloc::vec![ROOT];
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            match comp {
                "." => {}
                ".." => {
                    if stack.len() > 1 {
                        stack.pop();
                    }
                }
                name => {
                    let cur = *stack.last().unwrap();
                    match self.nodes.get(&cur).map(|n| &n.kind) {
                        Some(NodeKind::Dir(children)) => {
                            let child = *children.get(name).ok_or(FsError::NotFound)?;
                            stack.push(child);
                        }
                        Some(NodeKind::File(_)) => return Err(FsError::NotADirectory),
                        None => return Err(FsError::NotFound),
                    }
                }
            }
        }
        Ok(*stack.last().unwrap())
    }

    /// Resolve `path`'s parent directory id and validate it is a directory that does/doesn't
    /// already contain `name` as required.
    fn parent_dir(&self, path: &str) -> Result<(NodeId, String), FsError> {
        let (parent, name) = split_parent(path).ok_or(FsError::InvalidPath)?;
        let pid = self.resolve(parent)?;
        match self.nodes.get(&pid).map(|n| &n.kind) {
            Some(NodeKind::Dir(_)) => Ok((pid, name.to_string())),
            Some(NodeKind::File(_)) => Err(FsError::NotADirectory),
            None => Err(FsError::NotFound),
        }
    }

    fn child(&self, dir: NodeId, name: &str) -> Option<NodeId> {
        match self.nodes.get(&dir).map(|n| &n.kind) {
            Some(NodeKind::Dir(children)) => children.get(name).copied(),
            _ => None,
        }
    }

    fn link(&mut self, dir: NodeId, name: String, id: NodeId) {
        if let Some(node) = self.nodes.get_mut(&dir) {
            if let NodeKind::Dir(children) = &mut node.kind {
                children.insert(name, id);
                node.mtime = now();
            }
        }
    }

    /// Create an empty directory at `path`.
    pub fn mkdir(&mut self, path: &str) -> Result<(), FsError> {
        let (pid, name) = self.parent_dir(path)?;
        if self.child(pid, &name).is_some() {
            return Err(FsError::AlreadyExists);
        }
        let id = self.alloc(NodeKind::Dir(BTreeMap::new()));
        self.link(pid, name, id);
        Ok(())
    }

    /// Create every missing directory along `path` (like `mkdir -p`).
    pub fn mkdir_all(&mut self, path: &str) -> Result<(), FsError> {
        let mut acc = String::from("/");
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            if acc.len() > 1 {
                acc.push('/');
            }
            acc.push_str(comp);
            match self.mkdir(&acc) {
                Ok(()) | Err(FsError::AlreadyExists) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Write `data` to the file at `path`, creating or overwriting it.
    pub fn write(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let (pid, name) = self.parent_dir(path)?;
        match self.child(pid, &name) {
            Some(id) => match self.nodes.get_mut(&id).map(|n| (&mut n.kind, &mut n.mtime)) {
                Some((NodeKind::File(content), mtime)) => {
                    content.clear();
                    content.extend_from_slice(data);
                    *mtime = now();
                    Ok(())
                }
                _ => Err(FsError::IsADirectory),
            },
            None => {
                let id = self.alloc(NodeKind::File(data.to_vec()));
                self.link(pid, name, id);
                Ok(())
            }
        }
    }

    /// Append `data` to the file at `path` (creating it if absent). Returns the new length.
    pub fn append(&mut self, path: &str, data: &[u8]) -> Result<usize, FsError> {
        let (pid, name) = self.parent_dir(path)?;
        match self.child(pid, &name) {
            Some(id) => match self.nodes.get_mut(&id).map(|n| (&mut n.kind, &mut n.mtime)) {
                Some((NodeKind::File(content), mtime)) => {
                    content.extend_from_slice(data);
                    *mtime = now();
                    Ok(content.len())
                }
                _ => Err(FsError::IsADirectory),
            },
            None => {
                let id = self.alloc(NodeKind::File(data.to_vec()));
                self.link(pid, name, id);
                Ok(data.len())
            }
        }
    }

    /// Read the whole file at `path`.
    pub fn read(&self, path: &str) -> Result<Vec<u8>, FsError> {
        match self.nodes.get(&self.resolve(path)?).map(|n| &n.kind) {
            Some(NodeKind::File(content)) => Ok(content.clone()),
            Some(NodeKind::Dir(_)) => Err(FsError::IsADirectory),
            None => Err(FsError::NotFound),
        }
    }

    /// List the directory at `path`, sorted by name.
    pub fn list(&self, path: &str) -> Result<Vec<DirEntry>, FsError> {
        match self.nodes.get(&self.resolve(path)?).map(|n| &n.kind) {
            Some(NodeKind::Dir(children)) => Ok(children
                .iter()
                .map(|(name, &id)| DirEntry {
                    name: name.clone(),
                    kind: self.kind_of(id),
                    size: self.size_of(id),
                    mtime: self.mtime_of(id),
                })
                .collect()),
            Some(NodeKind::File(_)) => Err(FsError::NotADirectory),
            None => Err(FsError::NotFound),
        }
    }

    /// Metadata for the node at `path`.
    pub fn stat(&self, path: &str) -> Result<Metadata, FsError> {
        let id = self.resolve(path)?;
        Ok(Metadata {
            kind: self.kind_of(id),
            size: self.size_of(id),
            mtime: self.mtime_of(id),
        })
    }

    /// Whether anything exists at `path`.
    pub fn exists(&self, path: &str) -> bool {
        self.resolve(path).is_ok()
    }

    /// Remove the file or empty directory at `path`.
    pub fn remove(&mut self, path: &str) -> Result<(), FsError> {
        let (pid, name) = self.parent_dir(path)?;
        let id = self.child(pid, &name).ok_or(FsError::NotFound)?;
        if let Some(NodeKind::Dir(children)) = self.nodes.get(&id).map(|n| &n.kind) {
            if !children.is_empty() {
                return Err(FsError::NotEmpty);
            }
        }
        self.unlink_name(pid, &name);
        self.nodes.remove(&id);
        Ok(())
    }

    /// Detach `name` from directory `dir`'s child map, leaving the node it pointed to intact (used
    /// by `remove`, which then deletes the node, and by `rename`, which re-links it elsewhere).
    fn unlink_name(&mut self, dir: NodeId, name: &str) {
        if let Some(node) = self.nodes.get_mut(&dir) {
            if let NodeKind::Dir(children) = &mut node.kind {
                children.remove(name);
                node.mtime = now();
            }
        }
    }

    /// Rename/move the node at `from` to `to`. Overwrites an existing *file* at `to`; refuses to
    /// clobber a directory, and refuses to move a directory into its own subtree (which would
    /// orphan it). `from`/`to` are expected to be canonical absolute paths.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), FsError> {
        let id = self.resolve(from)?; // the node to move (also validates `from` exists)
        let from_trim = from.trim_end_matches('/');
        if to == from_trim || to.starts_with(&alloc::format!("{from_trim}/")) {
            return Err(FsError::InvalidPath); // into itself / a descendant
        }
        let (fpid, fname) = self.parent_dir(from)?;
        let (tpid, tname) = self.parent_dir(to)?;
        if let Some(existing) = self.child(tpid, &tname) {
            if existing == id {
                return Ok(()); // renaming onto itself
            }
            if matches!(
                self.nodes.get(&existing).map(|n| &n.kind),
                Some(NodeKind::Dir(_))
            ) {
                return Err(FsError::AlreadyExists); // don't overwrite a directory
            }
            self.unlink_name(tpid, &tname);
            self.nodes.remove(&existing);
        }
        self.unlink_name(fpid, &fname);
        self.link(tpid, tname, id);
        Ok(())
    }

    fn kind_of(&self, id: NodeId) -> FileKind {
        match self.nodes.get(&id).map(|n| &n.kind) {
            Some(NodeKind::Dir(_)) => FileKind::Dir,
            _ => FileKind::File,
        }
    }

    fn size_of(&self, id: NodeId) -> usize {
        match self.nodes.get(&id).map(|n| &n.kind) {
            Some(NodeKind::File(c)) => c.len(),
            Some(NodeKind::Dir(c)) => c.len(),
            None => 0,
        }
    }

    fn mtime_of(&self, id: NodeId) -> u64 {
        self.nodes.get(&id).map_or(0, |n| n.mtime)
    }

    /// A flat, tree-ordered snapshot of every node (parents before children): `(path, content)`
    /// where a directory has `None` and a file its bytes. Used to persist the filesystem.
    pub fn snapshot(&self) -> Vec<(String, Option<Vec<u8>>)> {
        let mut out = Vec::new();
        let mut queue = alloc::collections::VecDeque::new();
        queue.push_back((ROOT, String::new()));
        while let Some((id, path)) = queue.pop_front() {
            if let Some(Node {
                kind: NodeKind::Dir(children),
                ..
            }) = self.nodes.get(&id)
            {
                for (name, &cid) in children {
                    let child_path = alloc::format!("{path}/{name}");
                    match self.nodes.get(&cid).map(|n| &n.kind) {
                        Some(NodeKind::File(content)) => {
                            out.push((child_path, Some(content.clone())))
                        }
                        _ => {
                            out.push((child_path.clone(), None));
                            queue.push_back((cid, child_path));
                        }
                    }
                }
            }
        }
        out
    }

    /// Rebuild the filesystem from a [`snapshot`](Self::snapshot) (parents must precede children).
    pub fn restore(&mut self, entries: &[(String, Option<Vec<u8>>)]) {
        *self = Ramfs::new();
        for (path, content) in entries {
            match content {
                None => {
                    let _ = self.mkdir_all(path);
                }
                Some(data) => {
                    let _ = self.write(path, data);
                }
            }
        }
    }
}

impl Default for Ramfs {
    fn default() -> Self {
        Self::new()
    }
}

lazy_static! {
    /// The system filesystem.
    static ref FS: RwLock<Ramfs> = RwLock::new(Ramfs::new());
}

/// Create a directory at `path`.
pub fn mkdir(path: &str) -> Result<(), FsError> {
    FS.write().mkdir(path)
}
/// Create every missing directory along `path`.
pub fn mkdir_all(path: &str) -> Result<(), FsError> {
    FS.write().mkdir_all(path)
}
/// Write (create/overwrite) the file at `path`.
pub fn write(path: &str, data: &[u8]) -> Result<(), FsError> {
    FS.write().write(path, data)
}
/// Append to the file at `path` (creating it if absent); returns the new length.
pub fn append(path: &str, data: &[u8]) -> Result<usize, FsError> {
    FS.write().append(path, data)
}
/// Read the whole file at `path`.
pub fn read(path: &str) -> Result<Vec<u8>, FsError> {
    FS.read().read(path)
}
/// List the directory at `path`.
pub fn list(path: &str) -> Result<Vec<DirEntry>, FsError> {
    FS.read().list(path)
}
/// Metadata for the node at `path`.
pub fn stat(path: &str) -> Result<Metadata, FsError> {
    FS.read().stat(path)
}
/// Whether anything exists at `path`.
pub fn exists(path: &str) -> bool {
    FS.read().exists(path)
}
/// Remove the file or empty directory at `path`.
pub fn remove(path: &str) -> Result<(), FsError> {
    FS.write().remove(path)
}
/// Rename/move `from` to `to` (canonical absolute paths).
pub fn rename(from: &str, to: &str) -> Result<(), FsError> {
    FS.write().rename(from, to)
}
/// A tree-ordered snapshot of the whole filesystem (for persistence).
pub fn snapshot() -> Vec<(String, Option<Vec<u8>>)> {
    FS.read().snapshot()
}
/// Replace the filesystem contents from a snapshot.
pub fn restore(entries: &[(String, Option<Vec<u8>>)]) {
    FS.write().restore(entries)
}

#[cfg(test)]
mod tests {
    use super::{normalize_path, split_parent, FileKind, FsError, Ramfs};

    #[test_case]
    fn normalize_path_cases() {
        assert_eq!(normalize_path("/", "foo"), "/foo");
        assert_eq!(normalize_path("/a/b", "c"), "/a/b/c");
        assert_eq!(normalize_path("/a/b", "../c"), "/a/c");
        assert_eq!(normalize_path("/a/b", "/x/y"), "/x/y"); // absolute ignores base
        assert_eq!(normalize_path("/a", ".."), "/");
        assert_eq!(normalize_path("/", ".."), "/"); // can't climb above root
        assert_eq!(normalize_path("/a/b", "."), "/a/b");
        assert_eq!(normalize_path("/a//b", "c"), "/a/b/c"); // empty components dropped
        assert_eq!(normalize_path("/a/b/c", "../../x"), "/a/x");
        assert_eq!(normalize_path("/tmp", ""), "/tmp"); // empty path stays put
    }

    #[test_case]
    fn split_parent_cases() {
        assert_eq!(split_parent("/foo/bar"), Some(("/foo", "bar")));
        assert_eq!(split_parent("/foo"), Some(("/", "foo")));
        assert_eq!(split_parent("/foo/bar/"), Some(("/foo", "bar")));
        assert_eq!(split_parent("/"), None); // the root has no parent
        assert_eq!(split_parent("foo"), None); // not absolute
    }

    #[test_case]
    fn create_read_write_roundtrip() {
        let mut fs = Ramfs::new();
        fs.write("/hello.txt", b"world").unwrap();
        assert_eq!(fs.read("/hello.txt").unwrap(), b"world");
        // Overwrite.
        fs.write("/hello.txt", b"again").unwrap();
        assert_eq!(fs.read("/hello.txt").unwrap(), b"again");
        assert_eq!(fs.stat("/hello.txt").unwrap().size, 5);
        assert_eq!(fs.stat("/hello.txt").unwrap().kind, FileKind::File);
    }

    #[test_case]
    fn nested_directories_and_dotdot() {
        let mut fs = Ramfs::new();
        fs.mkdir_all("/a/b/c").unwrap();
        fs.write("/a/b/c/f", b"x").unwrap();
        assert!(fs.exists("/a/b/c/f"));
        // `..` climbs back out.
        assert_eq!(fs.read("/a/b/c/../c/f").unwrap(), b"x");
        assert_eq!(fs.read("/a/b/c/../../b/c/f").unwrap(), b"x");
        // `.` is a no-op.
        assert!(fs.exists("/a/./b/./c"));
    }

    #[test_case]
    fn listing_is_sorted_with_kinds() {
        let mut fs = Ramfs::new();
        fs.mkdir("/dir").unwrap();
        fs.write("/apple", b"..").unwrap();
        fs.write("/banana", b"....").unwrap();
        let names: alloc::vec::Vec<_> = fs
            .list("/")
            .unwrap()
            .iter()
            .map(|e| e.name.clone())
            .collect();
        assert_eq!(names, alloc::vec!["apple", "banana", "dir"]); // BTreeMap → sorted
        let dir = fs
            .list("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "dir")
            .unwrap();
        assert_eq!(dir.kind, FileKind::Dir);
        let banana = fs
            .list("/")
            .unwrap()
            .into_iter()
            .find(|e| e.name == "banana")
            .unwrap();
        assert_eq!(banana.size, 4);
    }

    #[test_case]
    fn error_conditions() {
        let mut fs = Ramfs::new();
        assert_eq!(fs.read("/missing"), Err(FsError::NotFound));
        assert_eq!(fs.mkdir("/"), Err(FsError::InvalidPath));
        fs.mkdir("/d").unwrap();
        assert_eq!(fs.mkdir("/d"), Err(FsError::AlreadyExists));
        assert_eq!(fs.read("/d"), Err(FsError::IsADirectory));
        fs.write("/d/f", b"z").unwrap();
        assert_eq!(fs.mkdir("/d/f/x"), Err(FsError::NotADirectory));
        assert_eq!(fs.remove("/d"), Err(FsError::NotEmpty));
        // Empty it, then removal works.
        fs.remove("/d/f").unwrap();
        fs.remove("/d").unwrap();
        assert!(!fs.exists("/d"));
    }

    #[test_case]
    fn append_grows_file() {
        let mut fs = Ramfs::new();
        assert_eq!(fs.append("/log", b"a").unwrap(), 1);
        assert_eq!(fs.append("/log", b"bc").unwrap(), 3);
        assert_eq!(fs.read("/log").unwrap(), b"abc");
    }

    #[test_case]
    fn rename_moves_and_overwrites() {
        let mut fs = Ramfs::new();
        fs.mkdir_all("/a/b").unwrap();
        fs.write("/a/x", b"one").unwrap();
        // Move within a directory.
        fs.rename("/a/x", "/a/y").unwrap();
        assert!(!fs.exists("/a/x"));
        assert_eq!(fs.read("/a/y").unwrap(), b"one");
        // Move across directories.
        fs.rename("/a/y", "/a/b/z").unwrap();
        assert_eq!(fs.read("/a/b/z").unwrap(), b"one");
        // Overwrite an existing file.
        fs.write("/a/keep", b"new").unwrap();
        fs.rename("/a/keep", "/a/b/z").unwrap();
        assert_eq!(fs.read("/a/b/z").unwrap(), b"new");
        assert!(!fs.exists("/a/keep"));
        // Errors: source missing, clobbering a directory, into own subtree.
        assert_eq!(fs.rename("/a/nope", "/a/q"), Err(FsError::NotFound));
        fs.mkdir("/a/dir").unwrap();
        fs.write("/a/f", b"f").unwrap();
        assert_eq!(fs.rename("/a/f", "/a/dir"), Err(FsError::AlreadyExists));
        assert_eq!(fs.rename("/a", "/a/b/self"), Err(FsError::InvalidPath));
    }
}
