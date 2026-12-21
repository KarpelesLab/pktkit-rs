//! Secret values: passwords, pre-shared keys, private keys.
//!
//! Every secret key takes the same three forms, so that credentials need not
//! sit in a spec file that is often committed or world-readable:
//!
//! ```toml
//! password = "inline"                 # as any string
//! password = { file = "vpn.pass" }    # read when the topology is built
//! password = { env = "VPN_PASSWORD" } # likewise, from the environment
//! ```
//!
//! Files and variables are read at build time, not parse time, so that
//! `pktkit check` works on a machine without them (it warns instead). A
//! secret's value never reaches an error, a `Debug` or a `Display`: those
//! show where it comes from (`<secret from $VPN_PASSWORD>`) and nothing more.

use super::toml::{Item, Pos, Value, error_at};
use crate::Result;
use std::fmt;
use std::path::{Path, PathBuf};

/// A string wiped from memory on drop. `Debug` never shows it.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct SecretString(String);

#[cfg(not(target_family = "wasm"))]
impl SecretString {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // SAFETY: zero bytes are valid UTF-8, and the string is about to go.
        wipe(unsafe { self.0.as_mut_vec() });
    }
}

/// Zero a secret's bytes before they are freed.
pub(crate) fn wipe(b: &mut [u8]) {
    for x in b {
        // Volatile so the wipe of a value about to be freed is not
        // optimised away.
        unsafe { std::ptr::write_volatile(x, 0) };
    }
}

/// Where a secret comes from.
#[derive(Clone)]
pub(crate) enum Source {
    // Only the builder reads it.
    Inline(#[cfg_attr(target_family = "wasm", allow(dead_code))] SecretString),
    /// A path as written: relative ones resolve against the spec's directory.
    File(String),
    /// An environment variable's name.
    Env(String),
}

/// A secret key's value, or where to find it.
#[derive(Clone)]
pub(crate) struct Secret {
    pub source: Source,
    /// The key it was given under, and where, for errors at build time.
    pub key: String,
    pub pos: Pos,
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            Source::Inline(_) => f.write_str("<inline secret>"),
            Source::File(p) => write!(f, "<secret from file {p}>"),
            Source::Env(v) => write!(f, "<secret from ${v}>"),
        }
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({self})")
    }
}

/// What a secret key accepts, for "must be ..." errors.
const FORMS: &str = "a string, { file = \"path\" } or { env = \"VAR\" }";

impl Secret {
    /// Check a secret key's value. `validate` checks an inline value (a
    /// WireGuard key's base64, say); a file's or variable's is checked when
    /// it is read.
    pub fn parse(item: &Item, key: &str, validate: &dyn Fn(&str) -> Result<()>) -> Result<Secret> {
        let source = match &item.value {
            Value::String(s) => {
                if s.is_empty() {
                    return Err(error_at(item.pos, format!("`{key}` is empty")));
                }
                validate(s)?;
                Source::Inline(SecretString(s.clone()))
            }
            Value::Table(t) => {
                let mut source = None;
                for e in &t.entries {
                    let name = match e.key.as_str() {
                        "file" | "env" => e.key.as_str(),
                        other => {
                            let mut msg = format!("unknown key `{other}` in `{key}`");
                            match super::schema::did_you_mean(other, ["file", "env"]) {
                                Some(s) => msg.push_str(&format!("; did you mean `{s}`?")),
                                None => msg.push_str(" (a secret takes `file` or `env`)"),
                            }
                            return Err(error_at(e.key_pos, msg));
                        }
                    };
                    if source.is_some() {
                        return Err(error_at(
                            e.key_pos,
                            format!("`{key}` takes `file` or `env`, not both"),
                        ));
                    }
                    let Value::String(v) = &e.item.value else {
                        return Err(error_at(
                            e.item.pos,
                            format!(
                                "`{key}.{name}` must be a string, not a {}",
                                e.item.value.type_name()
                            ),
                        ));
                    };
                    if name == "env" && (v.is_empty() || v.contains(['=', '\0'])) {
                        return Err(error_at(
                            e.item.pos,
                            format!("`{key}.env`: {v:?} is not an environment variable name"),
                        ));
                    }
                    if name == "file" && (v.is_empty() || v.contains('\0')) {
                        return Err(error_at(
                            e.item.pos,
                            format!("`{key}.file`: {v:?} is not a path"),
                        ));
                    }
                    source = Some(if name == "file" {
                        Source::File(v.clone())
                    } else {
                        Source::Env(v.clone())
                    });
                }
                source.ok_or_else(|| {
                    error_at(
                        item.pos,
                        format!("`{key}` must be {FORMS}, not an empty table"),
                    )
                })?
            }
            v => {
                return Err(error_at(
                    item.pos,
                    format!("`{key}` must be {FORMS}, not a {}", v.type_name()),
                ));
            }
        };
        Ok(Secret {
            source,
            key: key.to_string(),
            pos: item.pos,
        })
    }

    /// The file a `{ file = ... }` secret reads, relative paths resolved
    /// against `dir` (the spec's directory; the working directory if none).
    pub fn path(&self, dir: Option<&Path>) -> Option<PathBuf> {
        let Source::File(p) = &self.source else {
            return None;
        };
        let p = Path::new(p);
        Some(match dir {
            Some(d) if p.is_relative() => d.join(p),
            _ => p.to_path_buf(),
        })
    }
}

// Reading is the builder's, which wasm lacks.
#[cfg(not(target_family = "wasm"))]
impl Secret {
    /// The value: inline, or read now from its file or variable. Errors
    /// carry the key's position and name, never the value.
    pub fn read(&self, dir: Option<&Path>) -> Result<SecretString> {
        let s = match &self.source {
            Source::Inline(s) => return Ok(s.clone()),
            Source::File(_) => {
                let path = self.path(dir).expect("a file secret");
                let bytes = std::fs::read(&path).map_err(|e| {
                    let msg = format!("`{}`: secret file {}: {e}", self.key, path.display());
                    std::io::Error::new(e.kind(), format!("{}: {msg}", self.pos))
                })?;
                let mut s = match String::from_utf8(bytes) {
                    Ok(s) => SecretString(s),
                    Err(e) => {
                        wipe(&mut e.into_bytes());
                        return Err(
                            self.error(format!("secret file {} is not UTF-8", path.display()))
                        );
                    }
                };
                // One trailing newline, as `echo` and editors leave: the
                // value is what is on the line.
                if s.0.ends_with('\n') {
                    s.0.pop();
                    if s.0.ends_with('\r') {
                        s.0.pop();
                    }
                }
                s
            }
            Source::Env(v) => match std::env::var(v) {
                Ok(s) => SecretString(s),
                Err(std::env::VarError::NotPresent) => {
                    return Err(self.error(format!("environment variable ${v} is not set")));
                }
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(self.error(format!("environment variable ${v} is not UTF-8")));
                }
            },
        };
        if s.0.is_empty() {
            return Err(self.error(format!("{self} is empty")));
        }
        Ok(s)
    }

    /// A 32-byte base64 key, as `wg genkey` prints it, read as [`read`]
    /// does.
    ///
    /// [`read`]: Secret::read
    pub fn read_key(&self, dir: Option<&Path>) -> Result<super::schema::Key32> {
        let s = self.read(dir)?;
        decode_key(s.as_str()).map_err(|e| self.error(format!("{self}: {e}")))
    }

    fn error(&self, msg: String) -> std::io::Error {
        error_at(self.pos, format!("`{}`: {msg}", self.key))
    }
}

impl Secret {
    /// Whether the secret can be read now: `None` if so, or why not. For
    /// `check`, which does not read secrets.
    pub fn unavailable(&self, dir: Option<&Path>) -> Option<String> {
        match &self.source {
            Source::Inline(_) => None,
            Source::File(_) => {
                let path = self.path(dir).expect("a file secret");
                match std::fs::metadata(&path) {
                    Ok(m) if m.is_file() => None,
                    Ok(_) => Some(format!("secret file {} is not a file", path.display())),
                    // A build without a filesystem (wasm32-unknown-unknown)
                    // cannot tell; the build will.
                    Err(e) if e.kind() == std::io::ErrorKind::Unsupported => None,
                    Err(e) => Some(format!("secret file {}: {e}", path.display())),
                }
            }
            Source::Env(v) => match std::env::var_os(v) {
                Some(_) => None,
                None => Some(format!("environment variable ${v} is not set")),
            },
        }
    }

    /// The mode bits of a `{ file = ... }` secret readable by group or
    /// others, if any: such a file defeats the point of moving the secret
    /// out of the spec.
    #[cfg(unix)]
    pub fn loose_file(&self, dir: Option<&Path>) -> Option<(PathBuf, u32)> {
        let path = self.path(dir)?;
        let mode = loose_mode(&path)?;
        Some((path, mode))
    }
}

/// `path`'s permission bits, if group or others may read it.
#[cfg(unix)]
pub(crate) fn loose_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o044 != 0).then_some(mode)
}

/// Decode a 32-byte base64 key. The error never echoes the value: it is a
/// secret, or a typo of one.
pub(crate) fn decode_key(s: &str) -> std::result::Result<super::schema::Key32, String> {
    let mut bytes =
        super::schema::base64_decode(s).map_err(|e| format!("invalid base64 key: {e}"))?;
    let key = <[u8; 32]>::try_from(bytes.as_slice()).map(super::schema::Key32);
    let len = bytes.len();
    wipe(&mut bytes);
    key.map_err(|_| format!("a key is 32 bytes (44 base64 characters), this is {len} bytes"))
}

#[cfg(test)]
// Most of these read secrets, which wasm builds cannot.
#[cfg_attr(target_family = "wasm", allow(dead_code, unused_imports))]
mod tests {
    use super::*;
    use crate::spec::toml;

    /// `password = <value>` parsed as a secret.
    fn secret(value: &str) -> Result<Secret> {
        let t = toml::parse(&format!("password = {value}\n"))?;
        Secret::parse(&t.entries[0].item, "password", &|_| Ok(()))
    }

    fn err(value: &str) -> String {
        match secret(value) {
            Ok(s) => panic!("expected an error for {value}, got {s}"),
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "{e}");
                e.to_string()
            }
        }
    }

    /// A directory of its own under the system temp dir, emptied first.
    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pktkit-secret-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(path: &Path, data: &str, mode: u32) {
        std::fs::write(path, data).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
    }

    fn set_env(name: &str, value: &str) {
        // SAFETY: test-only, under a variable name no other test uses, set
        // before anything reads it.
        unsafe { std::env::set_var(name, value) };
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn inline() {
        let s = secret("'hunter2'").unwrap();
        assert_eq!(s.read(None).unwrap().as_str(), "hunter2");
        assert_eq!(s.to_string(), "<inline secret>");
        let dbg = format!("{s:?} {:?}", s.read(None).unwrap());
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(s.unavailable(None).is_none());
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn file_relative_to_the_spec_and_one_newline_trimmed() {
        let dir = temp("file");
        write(&dir.join("pw"), "s3cret\n\n", 0o600);
        write(&dir.join("crlf"), "s3cret\r\n", 0o600);
        let s = secret("{ file = 'pw' }").unwrap();
        assert_eq!(s.to_string(), "<secret from file pw>");
        assert_eq!(s.path(Some(&dir)).unwrap(), dir.join("pw"));
        // Only one newline goes: the second is part of the value.
        assert_eq!(s.read(Some(&dir)).unwrap().as_str(), "s3cret\n");
        let s = secret("{ file = 'crlf' }").unwrap();
        assert_eq!(s.read(Some(&dir)).unwrap().as_str(), "s3cret");
        // An absolute path ignores the directory.
        let abs = dir.join("crlf");
        let s = secret(&format!("{{ file = {:?} }}", abs.to_str().unwrap())).unwrap();
        assert_eq!(s.path(Some(Path::new("/elsewhere"))).unwrap(), abs);

        // A missing file: an error at the key, naming the file.
        let s = secret("{ file = 'nope' }").unwrap();
        let e = s.read(Some(&dir)).unwrap_err().to_string();
        assert!(e.starts_with("1:12: `password`: secret file "), "{e}");
        assert!(e.contains("nope"), "{e}");
        assert!(s.unavailable(Some(&dir)).unwrap().contains("nope"));
        assert!(
            secret("{ file = 'pw' }")
                .unwrap()
                .unavailable(Some(&dir))
                .is_none()
        );

        write(&dir.join("empty"), "\n", 0o600);
        let e = secret("{ file = 'empty' }")
            .unwrap()
            .read(Some(&dir))
            .unwrap_err();
        assert!(
            e.to_string().contains("<secret from file empty> is empty"),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn env_set_and_unset() {
        set_env("PKTKIT_TEST_SECRET_SET", "from-env");
        let s = secret("{ env = 'PKTKIT_TEST_SECRET_SET' }").unwrap();
        assert_eq!(s.to_string(), "<secret from $PKTKIT_TEST_SECRET_SET>");
        assert_eq!(s.read(None).unwrap().as_str(), "from-env");
        assert!(s.unavailable(None).is_none());

        let s = secret("{ env = 'PKTKIT_TEST_SECRET_UNSET' }").unwrap();
        let e = s.read(None).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            e.to_string(),
            "1:12: `password`: environment variable $PKTKIT_TEST_SECRET_UNSET is not set"
        );
        assert!(
            s.unavailable(None)
                .unwrap()
                .contains("$PKTKIT_TEST_SECRET_UNSET")
        );
    }

    #[test]
    fn wrong_forms() {
        let e = err("{ file = 1 }");
        assert!(
            e.contains("1:21: `password.file` must be a string, not a integer"),
            "{e}"
        );
        let e = err("{ fil = 'x' }");
        assert!(
            e.contains("1:14: unknown key `fil` in `password`; did you mean `file`?"),
            "{e}"
        );
        let e = err("{ path = 'x' }");
        assert!(e.contains("(a secret takes `file` or `env`)"), "{e}");
        let e = err("{ file = 'x', env = 'Y' }");
        assert!(
            e.contains("1:26: `password` takes `file` or `env`, not both"),
            "{e}"
        );
        let e = err("{}");
        assert!(e.contains("not an empty table"), "{e}");
        let e = err("1");
        assert!(
            e.contains("`password` must be a string, { file = \"path\" } or { env = \"VAR\" }, not a integer"),
            "{e}"
        );
        assert!(err("''").contains("1:12: `password` is empty"));
        assert!(err("{ env = 'A=B' }").contains("is not an environment variable name"));
        assert!(err("{ env = '' }").contains("is not an environment variable name"));
        assert!(err("{ file = '' }").contains("is not a path"));
    }

    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn keys_never_echoed() {
        let dir = temp("key");
        let good = super::super::schema::base64_encode(&[7u8; 32]);
        write(&dir.join("wg.key"), &format!("{good}\n"), 0o600);
        write(&dir.join("bad.key"), "c2hvcnQ=\n", 0o600);
        let s = secret("{ file = 'wg.key' }").unwrap();
        assert_eq!(s.read_key(Some(&dir)).unwrap().0, [7u8; 32]);
        let e = secret("{ file = 'bad.key' }")
            .unwrap()
            .read_key(Some(&dir))
            .unwrap_err();
        let e = e.to_string();
        assert!(e.contains("a key is 32 bytes"), "{e}");
        assert!(!e.contains("c2hvcnQ"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Through `Spec`: where each secret comes from is shown by `check`
    /// and in errors, the value never.
    #[cfg(all(feature = "socks", feature = "vclient"))]
    mod spec {
        use super::*;
        use crate::spec::Spec;

        const HOST: &str = "[[device]]\nname = 'h'\ntype = 'vclient'\naddress = '10.0.0.2/24'\n";

        fn socks(password: &str) -> String {
            format!(
                "{HOST}[[service]]\nname = 's'\ntype = 'socks5'\nlisten = '127.0.0.1:0'\n\
                 via = 'h'\n[[service.users]]\nusername = 'me'\npassword = {password}\n"
            )
        }

        #[test]
        fn check_output_and_debug_redact() {
            let spec = Spec::parse(&socks("'hunter2'")).unwrap();
            let shown = spec.to_string();
            assert!(
                shown.contains("s.users[1].password  <inline secret>"),
                "{shown}"
            );
            assert!(!shown.contains("hunter2"), "{shown}");
            let dbg = format!("{spec:?} {:?}", spec.services);
            assert!(!dbg.contains("hunter2"), "{dbg}");
            assert!(spec.warnings().is_empty(), "{:?}", spec.warnings());

            let spec = Spec::parse(&socks("{ env = 'PKTKIT_TEST_NEVER_SET' }")).unwrap();
            assert!(
                spec.to_string()
                    .contains("<secret from $PKTKIT_TEST_NEVER_SET>")
            );
            let w = spec.warnings();
            assert_eq!(
                w,
                ["12:12: `password`: environment variable $PKTKIT_TEST_NEVER_SET is not set"]
            );
            // The build fails the same way, at the key.
            #[cfg(not(target_family = "wasm"))]
            {
                let e = spec.build().unwrap_err().to_string();
                assert!(
                    e.contains("12:12: `password`: environment variable $PKTKIT_TEST_NEVER_SET"),
                    "{e}"
                );
            }

            let e = Spec::parse(&socks("{ file = 1 }")).unwrap_err().to_string();
            assert!(e.contains("12:21: `password.file` must be a string"), "{e}");
        }

        /// A password from the environment logs a user in; a wrong one does
        /// not.
        #[cfg(not(target_family = "wasm"))]
        #[test]
        fn builds_with_a_password_from_env() {
            use std::io::{Read, Write};
            set_env("PKTKIT_TEST_SOCKS_PASSWORD", "envpw");
            let spec = Spec::parse(&socks("{ env = 'PKTKIT_TEST_SOCKS_PASSWORD' }")).unwrap();
            let mut topo = spec.build().unwrap();
            let server: std::sync::Arc<crate::socks::Server> = topo.get("s").unwrap();
            let login = |password: &[u8]| {
                let mut s = std::net::TcpStream::connect(server.local_addr()).unwrap();
                s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                s.write_all(&[5, 1, 2]).unwrap();
                let mut m = [0u8; 2];
                s.read_exact(&mut m).unwrap();
                assert_eq!(m, [5, 2]);
                let mut req = vec![1, 2, b'm', b'e', password.len() as u8];
                req.extend_from_slice(password);
                s.write_all(&req).unwrap();
                s.read_exact(&mut m).unwrap();
                m[1]
            };
            assert_eq!(login(b"envpw"), 0);
            assert_ne!(login(b"wrong"), 0);
            topo.close();
        }

        #[cfg(not(target_family = "wasm"))]
        #[test]
        fn file_relative_to_the_spec_file() {
            let dir = temp("specfile");
            write(&dir.join("pw.txt"), "filepw\n", 0o600);
            let path = dir.join("t.toml");
            write(&path, &socks("{ file = 'pw.txt' }"), 0o600);
            let spec = Spec::from_file(&path).unwrap();
            assert!(spec.warnings().is_empty(), "{:?}", spec.warnings());
            let (_, s) = &spec.secrets()[0];
            assert_eq!(s.read(spec.dir()).unwrap().as_str(), "filepw");

            // Parsed from a string, it resolves against the working
            // directory, or what `set_dir` says.
            let mut spec = Spec::parse(&socks("{ file = 'pw.txt' }")).unwrap();
            let w = spec.warnings();
            assert!(
                w[0].starts_with("12:12: `password`: secret file pw.txt"),
                "{w:?}"
            );
            spec.set_dir(&dir);
            assert!(spec.warnings().is_empty());
            let _ = std::fs::remove_dir_all(&dir);
        }

        #[cfg(unix)]
        #[test]
        fn permission_warnings() {
            let dir = temp("perms");
            let path = dir.join("t.toml");

            write(&path, &socks("'inline'"), 0o600);
            assert!(Spec::from_file(&path).unwrap().warnings().is_empty());
            write(&path, &socks("'inline'"), 0o644);
            let spec = Spec::from_file(&path).unwrap();
            let w = spec.permission_warnings();
            assert_eq!(w.len(), 1, "{w:?}");
            assert!(
                w[0].contains("holds inline secrets (`s.users[1].password` at 12:12)"),
                "{w:?}"
            );
            assert!(w[0].contains("mode 644"), "{w:?}");
            assert!(!w[0].contains("inline'"), "{w:?}");
            // And the build says so through its log.
            #[cfg(not(target_family = "wasm"))]
            {
                let mut logged = Vec::new();
                let topo = spec
                    .build_with_log(&mut |l| logged.push(l.to_string()))
                    .unwrap();
                drop(topo);
                assert!(
                    logged[0].starts_with("warning: ") && logged[0].contains("mode 644"),
                    "{logged:?}"
                );
            }

            // A world-readable spec without inline secrets is fine; a
            // readable secret file is not.
            write(&path, &socks("{ file = 'pw' }"), 0o644);
            write(&dir.join("pw"), "x\n", 0o600);
            assert!(Spec::from_file(&path).unwrap().warnings().is_empty());
            write(&dir.join("pw"), "x\n", 0o640);
            let w = Spec::from_file(&path).unwrap().warnings();
            assert_eq!(w.len(), 1, "{w:?}");
            assert!(
                w[0].contains("t.toml:12:12: `password`: secret file "),
                "{w:?}"
            );
            assert!(
                w[0].contains("is readable by other users (mode 640)"),
                "{w:?}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
