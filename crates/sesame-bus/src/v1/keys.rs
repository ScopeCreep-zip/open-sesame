//! The bus's static keys and the hub's endpoint: how they are made, written
//! and read.
//!
//! Every end of the bus has an X25519 static keypair. Every location is
//! `sesame_layout::v1::Layout`'s and every file is written through
//! `sesame_layout::v1::file` (atomic, mode set exactly), under the runtime
//! directory, which lasts as long as the user's login does:
//!
//! - `Layout::bus_endpoint_file` (0644): the Noise protocol the hub speaks
//!   and the hub's public key ([`Endpoint`]). The hub's private key is held
//!   in memory and is never written.
//! - `Layout::key_file(principal, ..)`: one directory per principal (each
//!   daemon and the user), entered by the user alone, holding its private
//!   key (0600), its public key (0644) and a checksum (0600).
//!
//! The directory is per principal because Landlock rules grant access by
//! directory. A confined daemon is granted its own key directory, which it
//! re-reads on key rotation, and no other principal's. A key file is
//! published by a rename inside that directory, so the directory a rule
//! was made for is the one a rotated key is written into.
//!
//! The three files of a keypair are not replaced atomically as a set. The
//! checksum is written last, so a reader that overlaps a write gets
//! [`KeyError::Tampered`] and tries again (`dialler::Attempts`).
//!
//! The checksum is BLAKE3 of the private half keyed by the public half: a
//! half replaced or damaged on its own is found when the pair is read. It
//! is no defence against whoever can write all three files, which only a
//! root of trust outside the filesystem would be.

use std::path::{Path, PathBuf};

use rekindle_transport_ipc::v4::crypto::noise::{
    self as transport, KEY_LEN, NoiseError, NoiseSuite, NotAKey, StaticKeypair, generate_keypair,
};
use sesame_layout::v1::file::{self, Mode, WriteError};
use sesame_layout::v1::{KeyFile, Layout};
use sesame_types::v1::{Daemon, NoiseCipher, NoiseHash};

/// Why a key or the endpoint was not made, read or written.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// No keypair could be made.
    #[error("no keypair made: {0}")]
    Keygen(NoiseError),
    /// The layout places no runtime directory for this user.
    #[error("{0}")]
    Layout(sesame_layout::v1::Error),
    /// A file or directory could not be read or made.
    #[error("{what} {}: {cause}", path.display())]
    Io {
        what: &'static str,
        path: PathBuf,
        cause: std::io::Error,
    },
    /// A file was not published.
    #[error("{}: {cause}", path.display())]
    Write { path: PathBuf, cause: WriteError },
    /// A key file does not hold a key.
    #[error("{}: {cause}", path.display())]
    NotAKey { path: PathBuf, cause: NotAKey },
    /// The pair read does not match the checksum written with it: one of
    /// the three files was replaced or damaged without the others.
    #[error(
        "TAMPER DETECTED: the keypair of {principal} does not match its checksum; delete {}, {} and {}, then restart {}",
        private.display(),
        public.display(),
        checksum.display(),
        Daemon::Profile.name()
    )]
    Tampered {
        principal: String,
        private: PathBuf,
        public: PathBuf,
        checksum: PathBuf,
    },
    /// The endpoint file does not hold an endpoint this end can dial.
    #[error("{} is not a bus endpoint record: {why}", path.display())]
    NotAnEndpoint { path: PathBuf, why: String },
    /// The runtime ended before the file work did.
    #[error("the runtime ended before the bus's key files were read or written")]
    Abandoned,
}

impl From<sesame_layout::v1::Error> for KeyError {
    fn from(error: sesame_layout::v1::Error) -> Self {
        Self::Layout(error)
    }
}

/// The hub's published identity: the Noise protocol it handshakes every
/// dialler under (`[crypto] noise_cipher` and `noise_hash`, as the profile
/// daemon read them) and its static public key. A dialler handshakes with
/// exactly this.
///
/// On disk (`Layout::bus_endpoint_file`): the protocol name, a newline, the
/// public key as 64 hex digits, a newline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub cipher: NoiseCipher,
    pub hash: NoiseHash,
    /// The hub's static public key.
    pub public_key: [u8; KEY_LEN],
}

/// The transport's suite of `cipher` and `hash`.
#[must_use]
pub const fn suite(cipher: NoiseCipher, hash: NoiseHash) -> NoiseSuite {
    NoiseSuite::new(
        match cipher {
            NoiseCipher::ChaChaPoly => transport::NoiseCipher::ChaChaPoly,
            NoiseCipher::AesGcm => transport::NoiseCipher::AesGcm,
        },
        match hash {
            NoiseHash::Blake2s => transport::NoiseHash::Blake2s,
            NoiseHash::Sha256 => transport::NoiseHash::Sha256,
        },
    )
}

impl Endpoint {
    /// The transport's suite of this endpoint's cipher and hash.
    #[must_use]
    pub const fn suite(&self) -> NoiseSuite {
        suite(self.cipher, self.hash)
    }

    fn encode(&self) -> String {
        format!(
            "{}\n{}\n",
            self.suite().protocol_name(),
            hex::encode(self.public_key)
        )
    }

    /// The endpoint `text` records; `path` names the file for the error's
    /// reader.
    fn decode(text: &str, path: &Path) -> Result<Self, KeyError> {
        let malformed = |why: String| KeyError::NotAnEndpoint {
            path: path.to_owned(),
            why,
        };
        let mut lines = text.split_terminator('\n');
        let (Some(protocol), Some(key), None) = (lines.next(), lines.next(), lines.next()) else {
            return Err(malformed(
                "expected a protocol name line and a key line".to_owned(),
            ));
        };
        let named = NoiseSuite::from_protocol_name(protocol)
            .map_err(|error| malformed(error.to_string()))?;
        let (cipher, hash) = match (named.cipher, named.hash) {
            (transport::NoiseCipher::ChaChaPoly, transport::NoiseHash::Blake2s) => {
                (NoiseCipher::ChaChaPoly, NoiseHash::Blake2s)
            }
            (transport::NoiseCipher::ChaChaPoly, transport::NoiseHash::Sha256) => {
                (NoiseCipher::ChaChaPoly, NoiseHash::Sha256)
            }
            (transport::NoiseCipher::AesGcm, transport::NoiseHash::Blake2s) => {
                (NoiseCipher::AesGcm, NoiseHash::Blake2s)
            }
            (transport::NoiseCipher::AesGcm, transport::NoiseHash::Sha256) => {
                (NoiseCipher::AesGcm, NoiseHash::Sha256)
            }
        };
        let public_key = hex::decode(key)
            .ok()
            .and_then(|bytes| <[u8; KEY_LEN]>::try_from(bytes).ok())
            .ok_or_else(|| malformed("the key line is not 64 hex digits".to_owned()))?;
        Ok(Self {
            cipher,
            hash,
            public_key,
        })
    }
}

/// Publish the hub's endpoint (`Layout::bus_endpoint_file`, 0644).
///
/// # Errors
///
/// `Layout` when the runtime directory cannot be placed; `Write` when the
/// file is not published.
pub fn publish_endpoint(layout: &Layout, endpoint: &Endpoint) -> Result<(), KeyError> {
    let path = layout.bus_endpoint_file()?;
    publish(&path, endpoint.encode().as_bytes(), Mode::PublicRead)?;
    tracing::info!(path = %path.display(), protocol = endpoint.suite().protocol_name(), "bus endpoint published");
    Ok(())
}

/// The published endpoint of the hub.
///
/// # Errors
///
/// `Io` when the file cannot be read (the hub is not running);
/// `NotAnEndpoint` when it holds no endpoint, or one of another protocol.
pub fn read_endpoint(layout: &Layout) -> Result<Endpoint, KeyError> {
    let path = layout.bus_endpoint_file()?;
    let text = std::fs::read_to_string(&path).map_err(io("read", &path))?;
    Endpoint::decode(&text, &path)
}

/// Make the directory of every principal's key directory, entered by the
/// user alone.
///
/// # Errors
///
/// `Io` when the directory cannot be made or restricted.
pub fn prepare(layout: &Layout) -> Result<(), KeyError> {
    let keys = layout.keys_dir()?;
    file::create_private_dir(&keys).map_err(io("create", &keys))
}

/// A new keypair and its public half: how every key of the bus's comes to
/// be. The hub's own goes no further than this.
///
/// # Errors
///
/// `Keygen` when no keypair could be made; `NotAKey` for one whose public
/// half is not a key's length, which no keypair made by the transport is.
pub fn generate() -> Result<(StaticKeypair, [u8; KEY_LEN]), KeyError> {
    let keypair = generate_keypair().map_err(KeyError::Keygen)?;
    let public = public_half(&keypair, Path::new("a generated keypair"))?;
    Ok((keypair, public))
}

/// Make a new keypair and write it as `principal`'s, in place of any it
/// had. Returns its public half: what a registry admits its holder by.
/// The private half is wiped when this returns.
///
/// # Errors
///
/// As [`generate`] and [`write()`].
pub fn issue(layout: &Layout, principal: &str) -> Result<[u8; KEY_LEN], KeyError> {
    let (keypair, _) = generate()?;
    write(layout, principal, &keypair)
}

/// The three files of one principal's keypair.
struct Files {
    private: PathBuf,
    public: PathBuf,
    checksum: PathBuf,
}

impl Files {
    fn of(layout: &Layout, principal: &str) -> Result<Self, KeyError> {
        Ok(Self {
            private: layout.key_file(principal, KeyFile::Private)?,
            public: layout.key_file(principal, KeyFile::Public)?,
            checksum: layout.key_file(principal, KeyFile::Checksum)?,
        })
    }
}

/// Write `keypair` as `principal`'s: the private half 0600, the public
/// half 0644, then the checksum 0600, and return the public half. The
/// principal's directory is made owner-only when it is absent and is never
/// replaced.
///
/// # Errors
///
/// `NotAKey` for a keypair whose public half is not a key's length;
/// `Write` when a file is not published.
pub fn write(
    layout: &Layout,
    principal: &str,
    keypair: &StaticKeypair,
) -> Result<[u8; KEY_LEN], KeyError> {
    let files = Files::of(layout, principal)?;
    let public = public_half(keypair, &files.public)?;
    publish(&files.private, &keypair.private, Mode::OwnerOnly)?;
    publish(&files.public, &public, Mode::PublicRead)?;
    publish(
        &files.checksum,
        &proof(&public, &keypair.private),
        Mode::OwnerOnly,
    )?;
    tracing::debug!(principal, public = %files.public.display(), "keypair written");
    Ok(public)
}

/// Read `principal`'s keypair, held to its checksum. The private half is
/// the keypair's as soon as it is read, and is wiped with it.
///
/// # Errors
///
/// `Io` for a file that cannot be read, the checksum among them; `NotAKey`
/// for one that holds no key; `Tampered` when the pair does not match its
/// checksum.
pub fn read(layout: &Layout, principal: &str) -> Result<StaticKeypair, KeyError> {
    let files = Files::of(layout, principal)?;
    let public = read_public_at(&files.public)?;
    let written = std::fs::read(&files.checksum).map_err(io("read", &files.checksum))?;
    let private = std::fs::read(&files.private).map_err(io("read", &files.private))?;
    let keypair = StaticKeypair::from_halves(private, public.to_vec()).map_err(|cause| {
        KeyError::NotAKey {
            path: files.private.clone(),
            cause,
        }
    })?;
    if written != proof(&public, &keypair.private) {
        return Err(KeyError::Tampered {
            principal: principal.to_owned(),
            private: files.private,
            public: files.public,
            checksum: files.checksum,
        });
    }
    Ok(keypair)
}

/// Read `principal`'s public half alone: what a dialler compares with the
/// key the hub announced it rotated to.
///
/// # Errors
///
/// `Io` for a file that cannot be read; `NotAKey` for one that holds no
/// key.
pub fn read_public(layout: &Layout, principal: &str) -> Result<[u8; KEY_LEN], KeyError> {
    read_public_at(&layout.key_file(principal, KeyFile::Public)?)
}

fn read_public_at(path: &Path) -> Result<[u8; KEY_LEN], KeyError> {
    let half = std::fs::read(path).map_err(io("read", path))?;
    let len = half.len();
    half.try_into().map_err(|_| KeyError::NotAKey {
        path: path.to_owned(),
        cause: NotAKey {
            half: "public",
            len,
        },
    })
}

/// Run `work`, which reads or writes key files, off the runtime's own
/// threads: a publication waits on the disk.
///
/// # Errors
///
/// The work's own; `Abandoned` when the runtime ended before it did.
///
/// # Panics
///
/// When `work` panics, with its panic.
pub async fn off_thread<T, W>(work: W) -> Result<T, KeyError>
where
    T: Send + 'static,
    W: FnOnce() -> Result<T, KeyError> + Send + 'static,
{
    match tokio::task::spawn_blocking(work).await {
        Ok(done) => done,
        Err(ended) => match ended.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            Err(_cancelled) => Err(KeyError::Abandoned),
        },
    }
}

/// The public half of `keypair`; `path` names it for the error's reader.
fn public_half(keypair: &StaticKeypair, path: &Path) -> Result<[u8; KEY_LEN], KeyError> {
    keypair
        .public
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::NotAKey {
            path: path.to_owned(),
            cause: NotAKey {
                half: "public",
                len: keypair.public.len(),
            },
        })
}

/// What is written beside a keypair to find one half changed without the
/// other: BLAKE3 of the private half, keyed by the public half.
fn proof(public: &[u8; KEY_LEN], private: &[u8]) -> [u8; blake3::OUT_LEN] {
    *blake3::keyed_hash(public, private).as_bytes()
}

fn publish(path: &Path, contents: &[u8], mode: Mode) -> Result<(), KeyError> {
    file::write(path, contents, mode).map_err(|cause| KeyError::Write {
        path: path.to_owned(),
        cause,
    })
}

fn io<'path>(
    what: &'static str,
    path: &'path Path,
) -> impl FnOnce(std::io::Error) -> KeyError + 'path {
    move |cause| KeyError::Io {
        what,
        path: path.to_owned(),
        cause,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WM: &str = Daemon::Wm.name();

    /// A layout under a fresh root, with the keys directory made.
    fn layout() -> (tempfile::TempDir, Layout) {
        let root = tempfile::tempdir().expect("a directory");
        let layout = Layout::under(root.path());
        prepare(&layout).expect("prepared");
        (root, layout)
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path)
            .expect("present")
            .permissions()
            .mode()
            & 0o777
    }

    fn held(directory: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(directory)
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .into_string()
                    .expect("a name")
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_keypair_written_is_read_back_whole() {
        let (_root, layout) = layout();
        let (written, public) = generate().expect("a keypair");
        assert_eq!(write(&layout, WM, &written).expect("written"), public);
        let read = read(&layout, WM).expect("read");
        assert_eq!(
            (&read.public, &read.private),
            (&written.public, &written.private)
        );
        assert_eq!(read_public(&layout, WM).expect("public"), public);
    }

    #[test]
    fn a_keypair_issued_is_the_one_read_back_and_replaces_the_one_before() {
        let (_root, layout) = layout();
        let first = issue(&layout, WM).expect("issued");
        assert_eq!(read_public(&layout, WM).expect("public"), first);
        assert_eq!(read(&layout, WM).expect("read").public, first);

        let second = issue(&layout, WM).expect("issued again");
        assert_ne!(second, first, "a key issued is a new one");
        assert_eq!(read_public(&layout, WM).expect("public"), second);
    }

    // SECURITY INVARIANT: the keys directory and each principal's own are
    // entered by the user alone; the private half and the checksum are
    // read by the user alone.
    #[cfg(unix)]
    #[test]
    fn the_private_half_and_the_key_directories_are_the_users_alone() {
        let (_root, layout) = layout();
        issue(&layout, WM).expect("issued");
        assert_eq!(mode(&layout.keys_dir().expect("placed")), 0o700);
        assert_eq!(mode(&layout.principal_keys_dir(WM).expect("placed")), 0o700);
        for (file, expected) in [
            (KeyFile::Private, 0o600),
            (KeyFile::Public, 0o644),
            (KeyFile::Checksum, 0o600),
        ] {
            let path = layout.key_file(WM, file).expect("placed");
            assert_eq!(mode(&path), expected, "{}", path.display());
        }
    }

    /// A principal's directory holds exactly its three key files, and a
    /// key issued again is written into the same directory: the one a
    /// confined daemon's rule was made for.
    #[test]
    fn each_principals_key_is_in_a_directory_of_its_own_which_a_new_key_is_written_into() {
        let (_root, layout) = layout();
        issue(&layout, WM).expect("issued");
        issue(&layout, "user").expect("issued");

        let own = layout.principal_keys_dir(WM).expect("placed");
        assert_eq!(held(&own), ["key.checksum", "key.key", "key.pub"]);
        assert_ne!(
            own,
            layout.principal_keys_dir("user").expect("placed"),
            "the user's key is in another"
        );

        let before = std::fs::metadata(&own).expect("present");
        let again = issue(&layout, WM).expect("issued again");
        let after = std::fs::metadata(&own).expect("present");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                before.ino(),
                after.ino(),
                "the directory an end holds is the one its next key is written into"
            );
        }
        #[cfg(not(unix))]
        let _ = (before, after);
        assert_eq!(read_public(&layout, WM).expect("public"), again);
        assert_eq!(
            held(&own),
            ["key.checksum", "key.key", "key.pub"],
            "nothing is left unplaced"
        );
    }

    // SECURITY INVARIANT: a half replaced without the others is found when
    // the pair is read, and the error names the files to delete.
    #[test]
    fn a_half_replaced_without_the_others_is_found_when_the_pair_is_read() {
        let (_root, layout) = layout();
        issue(&layout, WM).expect("issued");
        let (other, _) = generate().expect("another");
        let private = layout.key_file(WM, KeyFile::Private).expect("placed");
        std::fs::write(&private, &other.private).expect("replaced");
        let error = read(&layout, WM).expect_err("tampered");
        assert!(matches!(error, KeyError::Tampered { .. }), "{error}");
        let said = error.to_string();
        assert!(said.contains("TAMPER DETECTED"), "{said}");
        assert!(said.contains(&private.display().to_string()), "{said}");
    }

    #[test]
    fn a_checksum_replaced_is_found_when_the_pair_is_read() {
        let (_root, layout) = layout();
        issue(&layout, WM).expect("issued");
        let checksum = layout.key_file(WM, KeyFile::Checksum).expect("placed");
        std::fs::write(&checksum, [0xDE; 32]).expect("replaced");
        let said = read(&layout, WM).expect_err("tampered").to_string();
        assert!(said.contains("TAMPER DETECTED"), "{said}");
        assert!(said.contains(&checksum.display().to_string()), "{said}");
    }

    // SECURITY INVARIANT: deleting the checksum does not bypass
    // verification; every writer writes one, so its absence is an error.
    #[test]
    fn a_missing_checksum_is_an_error_naming_it() {
        let (_root, layout) = layout();
        issue(&layout, WM).expect("issued");
        let checksum = layout.key_file(WM, KeyFile::Checksum).expect("placed");
        std::fs::remove_file(&checksum).expect("removed");
        let Err(KeyError::Io {
            what: "read", path, ..
        }) = read(&layout, WM)
        else {
            panic!("a pair without its checksum was read");
        };
        assert_eq!(path, checksum);
    }

    #[test]
    fn a_file_that_holds_no_key_is_refused_as_one() {
        let (_root, layout) = layout();
        issue(&layout, WM).expect("issued");
        let public = layout.key_file(WM, KeyFile::Public).expect("placed");
        std::fs::write(&public, [7; KEY_LEN - 1]).expect("cut short");
        assert!(matches!(
            read_public(&layout, WM),
            Err(KeyError::NotAKey { .. })
        ));
        assert!(matches!(read(&layout, WM), Err(KeyError::NotAKey { .. })));
    }

    #[test]
    fn a_keypair_never_written_is_an_io_error_naming_its_file() {
        let (_root, layout) = layout();
        let Err(KeyError::Io {
            what: "read", path, ..
        }) = read(&layout, Daemon::Input.name())
        else {
            panic!("a read of nothing succeeded");
        };
        assert_eq!(
            path,
            layout
                .key_file(Daemon::Input.name(), KeyFile::Public)
                .expect("placed")
        );
    }

    // SECURITY INVARIANT: the endpoint is world-readable and holds no
    // private key material; the hub's private key is never written.
    #[test]
    fn the_endpoint_round_trips_is_public_and_holds_no_private_half() {
        let (_root, layout) = layout();
        let (keypair, public_key) = generate().expect("a keypair");
        let endpoint = Endpoint {
            cipher: NoiseCipher::AesGcm,
            hash: NoiseHash::Sha256,
            public_key,
        };
        publish_endpoint(&layout, &endpoint).expect("published");
        assert_eq!(read_endpoint(&layout).expect("read"), endpoint);

        let path = layout.bus_endpoint_file().expect("placed");
        let contents = std::fs::read(&path).expect("present");
        assert!(
            !contents
                .windows(keypair.private.len())
                .any(|window| window == keypair.private.as_slice()),
            "the endpoint does not hold the private half"
        );
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o644);
        assert_eq!(
            held(&layout.runtime_dir().expect("placed")),
            ["bus.endpoint", "keys"],
            "only the endpoint and the keys directory are written"
        );
    }

    const CIPHERS: [NoiseCipher; 2] = [NoiseCipher::ChaChaPoly, NoiseCipher::AesGcm];
    const HASHES: [NoiseHash; 2] = [NoiseHash::Blake2s, NoiseHash::Sha256];

    #[test]
    fn an_endpoint_record_round_trips_for_every_cipher_and_hash() {
        let path = Path::new("/r/runtime/pds/bus.endpoint");
        let key = "a7".repeat(KEY_LEN);
        let mut names = Vec::new();
        for cipher in CIPHERS {
            for hash in HASHES {
                let endpoint = Endpoint {
                    cipher,
                    hash,
                    public_key: [0xA7; KEY_LEN],
                };
                let text = endpoint.encode();
                assert_eq!(
                    text,
                    format!("{}\n{key}\n", endpoint.suite().protocol_name())
                );
                assert_eq!(Endpoint::decode(&text, path).expect("decoded"), endpoint);
                names.push(endpoint.suite().protocol_name());
            }
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(
            names.len(),
            4,
            "each cipher and hash is a protocol of its own"
        );
        assert_eq!(
            suite(NoiseCipher::default(), NoiseHash::default()).protocol_name(),
            "Noise_IK_25519_ChaChaPoly_BLAKE2s",
            "the configuration's default"
        );
    }

    #[test]
    fn a_malformed_endpoint_record_is_refused() {
        let path = Path::new("/r/runtime/pds/bus.endpoint");
        let key = "a7".repeat(KEY_LEN);
        let name = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
        for malformed in [
            String::new(),
            format!("{name}\n"),
            format!("{name}\n{key}\nextra\n"),
            format!("{name}\n{}\n", "a7".repeat(KEY_LEN - 1)),
            format!("Noise_XX_25519_ChaChaPoly_BLAKE2s\n{key}\n"),
            format!("Noise_IK_25519_AESGCM_MD5\n{key}\n"),
            // A raw key, with no record around it.
            String::from_utf8_lossy(&[0xA7; KEY_LEN]).into_owned(),
        ] {
            let error = Endpoint::decode(&malformed, path).expect_err("refused");
            assert!(
                matches!(error, KeyError::NotAnEndpoint { .. }),
                "{malformed:?}: {error}"
            );
            assert!(
                error.to_string().contains("not a bus endpoint record"),
                "{error}"
            );
        }
    }
}
