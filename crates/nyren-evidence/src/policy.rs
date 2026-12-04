//! What may be read: path resolution, the compiled-in deny-lists and the profile's local lists.

use std::path::{Component, Path, PathBuf};

/// Never readable, whatever the profile says: the kernel's and the devices' pseudo files,
/// secrets, the daemon's own state.
const SECRET_TREES: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run/user",
    "/run/secrets",
    "/var/run/secrets",
    "/etc/ssl/private",
    "/etc/kubernetes",
    "/var/lib/nyren",
    "/var/lib/systemd/coredump",
    "/var/crash",
];

const SECRET_FILES: &[&str] = &[
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/security/opasswd",
];

/// Directories that hold credentials wherever they are (a home, /root, /etc/skel).
const SECRET_DIRS: &[&[&str]] = &[
    &[".aws"],
    &[".azure"],
    &[".kube"],
    &[".gnupg"],
    &[".password-store"],
    &[".config", "gcloud"],
    &[".local", "share", "keyrings"],
];

const SECRET_NAMES: &[&str] = &[
    ".netrc",
    ".pgpass",
    ".my.cnf",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".vault-token",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_ecdsa_sk",
    "id_ed25519_sk",
];

const SECRET_EXTENSIONS: &[&str] = &[".key", ".pem", ".p12", ".pfx", ".jks", ".keystore"];

/// Customer data: denied by default, readable under the profile's `allow_data`.
const DATA_TREES: &[&str] = &[
    "/var/lib/postgresql",
    "/var/lib/mysql",
    "/var/lib/mariadb",
    "/var/lib/redis",
    "/var/lib/mongodb",
    "/var/lib/docker/volumes",
    "/var/lib/containerd",
    "/var/mail",
    "/var/spool/mail",
];

/// Browser profiles, wherever the home is.
const DATA_DIRS: &[&[&str]] = &[
    &[".mozilla"],
    &[".config", "google-chrome"],
    &[".config", "chromium"],
    &[".config", "BraveSoftware"],
    &["snap", "firefox"],
];

/// Database files and dumps: metadata only, unless under `allow_data`.
const DATA_EXTENSIONS: &[&str] = &[
    ".sql", ".sql.gz", ".dump", ".sqlite", ".sqlite3", ".db", ".rdb", ".bak",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    Allow,
    /// Size, owner, times and the sha256; never the bytes.
    MetadataOnly(String),
    Deny(String),
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Non-empty: file questions only under these.
    pub allow: Vec<PathBuf>,
    /// Data stores readable under these.
    pub allow_data: Vec<PathBuf>,
}

impl Policy {
    pub fn new(allow: &[String], allow_data: &[String]) -> Self {
        let paths = |v: &[String]| v.iter().map(|p| normalize(Path::new(p))).collect();
        Policy {
            allow: paths(allow),
            allow_data: paths(allow_data),
        }
    }

    /// Classifies a path. `owner` is the file's uid, `target_uid` the frozen target's.
    pub fn classify(&self, path: &Path, owner: Option<u32>, target_uid: Option<u32>) -> Class {
        if let Some(why) = secret(path) {
            return Class::Deny(why);
        }
        if is_history(path) && (owner.is_none() || owner != target_uid) {
            return Class::Deny(format!(
                "{} is another user's shell history",
                path.display()
            ));
        }
        if !self.allow.is_empty() && !self.allow.iter().any(|a| path.starts_with(a)) {
            return Class::Deny(format!(
                "{} is outside the profile's evidence allow-list",
                path.display()
            ));
        }
        let data_ok = self.allow_data.iter().any(|a| path.starts_with(a));
        if !data_ok {
            if DATA_TREES.iter().any(|t| path.starts_with(t)) || has_dirs(path, DATA_DIRS) {
                return Class::Deny(format!("{} holds customer data", path.display()));
            }
            if let Some(ext) = name(path).and_then(|n| ends_with_any(n, DATA_EXTENSIONS)) {
                return Class::MetadataOnly(format!("a database file or dump ({ext})"));
            }
        }
        Class::Allow
    }
}

fn secret(path: &Path) -> Option<String> {
    let deny = |what: &str| Some(format!("{} is {what}", path.display()));
    if SECRET_TREES.iter().any(|t| path.starts_with(t)) {
        return deny("on the deny-list");
    }
    if SECRET_FILES.iter().any(|f| path == Path::new(f)) {
        return deny("on the deny-list");
    }
    if path.starts_with("/etc/nyren") {
        let n = name(path).unwrap_or("");
        if n.ends_with(".env") || n.starts_with("licence") {
            return deny("the daemon's own secret");
        }
    }
    if has_dirs(path, SECRET_DIRS) {
        return deny("in a credentials directory");
    }
    let n = name(path).unwrap_or("");
    if path.starts_with("/etc/ssh") && n.starts_with("ssh_host_") && n.ends_with("_key") {
        return deny("a host private key");
    }
    if SECRET_NAMES.contains(&n) || ends_with_any(n, SECRET_EXTENSIONS).is_some() {
        return deny("a credentials file");
    }
    if path.ends_with(".docker/config.json") {
        return deny("a credentials file");
    }
    // ~/.ssh: only public keys, authorized_keys and known_hosts.
    let comps: Vec<&str> = components(path);
    if let Some(i) = comps.iter().position(|c| *c == ".ssh")
        && i + 1 < comps.len()
    {
        let ok = i + 2 == comps.len()
            && (n.ends_with(".pub")
                || n.starts_with("authorized_keys")
                || n.starts_with("known_hosts"));
        if !ok {
            return deny("a private SSH file");
        }
    }
    None
}

fn is_history(path: &Path) -> bool {
    let n = name(path).unwrap_or("");
    n.starts_with('.')
        && (n.ends_with("_history") || matches!(n, ".lesshst" | ".viminfo" | ".zhistory"))
}

fn name(path: &Path) -> Option<&str> {
    path.file_name().and_then(|n| n.to_str())
}

fn components(path: &Path) -> Vec<&str> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect()
}

/// `path` contains one of `seqs` as consecutive components: it is that directory or under it.
fn has_dirs(path: &Path, seqs: &[&[&str]]) -> bool {
    let comps = components(path);
    seqs.iter()
        .any(|seq| comps.windows(seq.len()).any(|w| w == *seq))
}

fn ends_with_any<'a>(n: &str, exts: &[&'a str]) -> Option<&'a str> {
    let lower = n.to_ascii_lowercase();
    exts.iter()
        .copied()
        .find(|e| lower.ends_with(e) && lower.len() > e.len())
}

/// `..` and `.` removed lexically; no filesystem access.
pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in path.components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}

/// A requested path checked and resolved: the lexical form and the canonical one (every
/// symlink and `..` resolved). Both are classified.
pub fn resolve(requested: &str) -> Result<(PathBuf, PathBuf), String> {
    if !requested.starts_with('/') {
        return Err("path must be absolute".into());
    }
    if requested.contains('\0') || requested.len() > 4096 {
        return Err("invalid path".into());
    }
    let lexical = normalize(Path::new(requested));
    let canonical = std::fs::canonicalize(requested).map_err(|e| e.to_string())?;
    Ok((lexical, canonical))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(p: &str) -> Class {
        Policy::default().classify(Path::new(p), Some(0), Some(0))
    }

    fn denied(p: &str) -> bool {
        matches!(class(p), Class::Deny(_))
    }

    #[test]
    fn secrets_are_denied() {
        for p in [
            "/etc/shadow",
            "/etc/gshadow-",
            "/etc/security/opasswd",
            "/etc/ssh/ssh_host_ed25519_key",
            "/etc/ssl/private/site.key",
            "/srv/app/tls/server.pem",
            "/srv/app/cert.p12",
            "/root/.ssh/id_rsa",
            "/home/a/.ssh/id_ed25519",
            "/home/a/.ssh/config",
            "/home/a/.aws/credentials",
            "/home/a/.config/gcloud/application_default_credentials.json",
            "/home/a/.azure/accessTokens.json",
            "/root/.kube/config",
            "/etc/kubernetes/admin.conf",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/home/a/.docker/config.json",
            "/home/a/.netrc",
            "/var/lib/postgresql/.pgpass",
            "/root/.my.cnf",
            "/home/a/.git-credentials",
            "/srv/app/.npmrc",
            "/home/a/.password-store/github.gpg",
            "/home/a/.gnupg/private-keys-v1.d/x.key",
            "/home/a/.local/share/keyrings/login.keyring",
            "/var/lib/nyren/licence.json",
            "/var/lib/nyren/incidents/inc-1/trace.jsonl",
            "/etc/nyren/nyrend.env",
            "/etc/nyren/licence.key",
            "/proc/1/environ",
            "/proc/kcore",
            "/sys/kernel/btf/vmlinux",
            "/dev/mem",
            "/var/lib/systemd/coredump/core.x.zst",
            "/home/a/.vault-token",
        ] {
            assert!(denied(p), "{p} should be denied");
        }
    }

    #[test]
    fn ordinary_files_are_allowed() {
        for p in [
            "/etc/passwd",
            "/etc/nginx/nginx.conf",
            "/etc/nyren/profile.toml",
            "/etc/systemd/system/app.service",
            "/srv/app/package.json",
            "/home/a/.ssh/authorized_keys",
            "/home/a/.ssh/id_ed25519.pub",
            "/home/a/.ssh/known_hosts",
            "/home/a/.ssh",
            "/home/a/.docker",
            "/tmp/harness-sleep",
            "/var/log/syslog",
        ] {
            assert_eq!(class(p), Class::Allow, "{p}");
        }
    }

    #[test]
    fn histories_only_of_the_target_user() {
        let p = Policy::default();
        let h = Path::new("/home/www/.bash_history");
        assert_eq!(p.classify(h, Some(33), Some(33)), Class::Allow);
        assert!(matches!(
            p.classify(h, Some(1000), Some(33)),
            Class::Deny(_)
        ));
        assert!(matches!(p.classify(h, Some(33), None), Class::Deny(_)));
        assert!(matches!(
            p.classify(Path::new("/root/.python_history"), Some(0), Some(33)),
            Class::Deny(_)
        ));
    }

    #[test]
    fn customer_data_denied_or_metadata_only_unless_allowed_locally() {
        for p in [
            "/var/lib/postgresql/16/main/base/1/1259",
            "/var/lib/mysql/ibdata1",
            "/var/lib/redis/dump.rdb",
            "/var/lib/docker/volumes/x/_data/a",
            "/var/mail/root",
            "/home/a/.mozilla/firefox/x.default/logins.json",
            "/home/a/.config/google-chrome/Default/Cookies",
        ] {
            assert!(denied(p), "{p}");
        }
        for p in [
            "/srv/app/data.sqlite",
            "/srv/backup/db.sql.gz",
            "/srv/app/x.db",
            "/srv/a.BAK",
        ] {
            assert!(matches!(class(p), Class::MetadataOnly(_)), "{p}");
        }
        let p = Policy::new(&[], &["/var/lib/redis".into(), "/srv/backup".into()]);
        assert_eq!(
            p.classify(Path::new("/var/lib/redis/dump.rdb"), None, None),
            Class::Allow
        );
        assert_eq!(
            p.classify(Path::new("/srv/backup/db.sql.gz"), None, None),
            Class::Allow
        );
        // allow_data never opens a secret.
        assert!(matches!(
            Policy::new(&[], &["/".into()]).classify(Path::new("/etc/shadow"), None, None),
            Class::Deny(_)
        ));
    }

    #[test]
    fn allow_list_narrows_and_never_widens() {
        let p = Policy::new(&["/srv/app".into()], &[]);
        assert_eq!(
            p.classify(Path::new("/srv/app/index.js"), None, None),
            Class::Allow
        );
        assert!(matches!(
            p.classify(Path::new("/srv/application"), None, None),
            Class::Deny(_)
        ));
        assert!(matches!(
            p.classify(Path::new("/etc/passwd"), None, None),
            Class::Deny(_)
        ));
        let p = Policy::new(&["/".into()], &[]);
        assert!(matches!(
            p.classify(Path::new("/root/.ssh/id_rsa"), None, None),
            Class::Deny(_)
        ));
    }

    #[test]
    fn normalize_removes_dots() {
        assert_eq!(
            normalize(Path::new("/srv/app/../../etc/./shadow")),
            Path::new("/etc/shadow")
        );
        assert_eq!(normalize(Path::new("/../../..")), Path::new("/"));
    }

    #[test]
    fn resolve_rejects_relative_and_nul() {
        assert!(resolve("etc/passwd").is_err());
        assert!(resolve("/etc/pa\0sswd").is_err());
    }
}
