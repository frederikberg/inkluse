use std::fs;
use std::io::{self, Read, Seek};
use std::path::PathBuf;

/// One entry of a folder listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
}

/// An open file of a source: read, and rewound to read again.
pub trait SourceFile: Read + Seek + Send {}

impl<T: Read + Seek + Send> SourceFile for T {}

/// Read access to the folder a person chose, wherever it lives. Paths are
/// relative to that folder, `/`-separated, the empty path being the folder
/// itself. Nothing is ever written through a source.
pub trait Source {
    /// The entries of folder `dir`.
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>>;
    /// File `path`, positioned at its start. The handle stays on the file
    /// it opened even when the name is given to another file meanwhile.
    fn open(&self, path: &str) -> io::Result<Box<dyn SourceFile>>;
}

impl<S: Source + ?Sized> Source for Box<S> {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
        (**self).list(dir)
    }

    fn open(&self, path: &str) -> io::Result<Box<dyn SourceFile>> {
        (**self).open(path)
    }
}

/// A folder of the file system.
#[derive(Debug, Clone)]
pub struct PathSource {
    root: PathBuf,
}

impl PathSource {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        PathSource { root: root.into() }
    }

    fn path(&self, rel: &str) -> PathBuf {
        let mut p = self.root.clone();
        p.extend(rel.split('/').filter(|c| !c.is_empty()));
        p
    }

    /// File `path` of the folder, opened as [`Source::open`] opens it.
    pub fn file(&self, path: &str) -> io::Result<fs::File> {
        fs::File::open(self.path(path))
    }
}

impl Source for PathSource {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
        let mut out = Vec::new();
        for e in fs::read_dir(self.path(dir))? {
            let e = e?;
            // Follows symbolic links, as opening a file does; a dangling one
            // and a name that is not UTF-8 are not listed.
            let (Ok(meta), Ok(name)) = (fs::metadata(e.path()), e.file_name().into_string()) else {
                continue;
            };
            out.push(Entry {
                name,
                size: meta.len(),
                is_dir: meta.is_dir(),
            });
        }
        Ok(out)
    }

    fn open(&self, path: &str) -> io::Result<Box<dyn SourceFile>> {
        Ok(Box::new(self.file(path)?))
    }
}
