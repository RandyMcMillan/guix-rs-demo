//! Store path construction, ported from Guix's `(guix store)`:
//! `make-store-path`, `output-path`, and `fixed-output-path`.
//!
//! A store path is `<store-dir>/<nix-base32-of-20-byte-hash>-<name>`, where
//! the 20-byte hash is the cyclic-XOR compression of a SHA-256 over a
//! *fingerprint* string. The fingerprint format depends on the path type:
//!
//! - outputs of a derivation:
//!   `output:<output>:sha256:<hex drv-hash>:<store-dir>:<name>`
//! - fixed output, recursive SHA-256 (sources added to the store):
//!   `source:sha256:<hex content-hash>:<store-dir>:<name>`
//! - fixed output, non-recursive (flat file, e.g. a downloaded tarball):
//!   inner tag `fixed:<output>[:r:]<algo>:<hex>:` is hashed first, then
//!   `output:<output>:sha256:<hex inner>:<store-dir>:<name>`

use crate::base32;
use crate::hash::{compress_hash, from_hex, sha256, to_hex};

/// Default store directory (GNU Guix).
pub const DEFAULT_STORE_DIR: &str = "/gnu/store";

/// Hash length in bytes for store paths.
pub const HASH_LEN: usize = 20;

/// A store object name: the part after `<hash>-`.
///
/// Allowed characters follow Nix's `nameRegex`: alphanumerics plus
/// `+ - . _ ? =`, must not start with `.`, max 211 chars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreName(String);

impl StoreName {
    pub fn new(name: &str) -> Result<Self, String> {
        if name.is_empty() {
            return Err("store name: must not be empty".into());
        }
        if name.len() > 211 {
            return Err(format!("store name: '{name}' longer than 211 chars"));
        }
        if name.starts_with('.') {
            return Err(format!("store name: '{name}' must not start with '.'"));
        }
        for c in name.chars() {
            if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_' | '?' | '=')) {
                return Err(format!("store name: illegal character {c:?}"));
            }
        }
        Ok(Self(name.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A parsed `/gnu/store/<hash>-<name>` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePath {
    /// 20-byte digest.
    pub digest: [u8; HASH_LEN],
    pub name: StoreName,
}

impl StorePath {
    /// Render as `<store-dir>/<hash>-<name>`.
    pub fn to_string(&self, store_dir: &str) -> String {
        format!(
            "{}/{}-{}",
            store_dir,
            base32::encode(&self.digest),
            self.name.as_str()
        )
    }

    /// Parse a full store path.
    pub fn parse(path: &str, store_dir: &str) -> Result<Self, String> {
        let prefix = format!("{store_dir}/");
        let rest = path
            .strip_prefix(&prefix)
            .ok_or_else(|| format!("store path: '{path}' not under '{store_dir}'"))?;
        let (hash_part, name_part) = rest
            .split_once('-')
            .ok_or_else(|| format!("store path: '{path}' missing name"))?;
        if hash_part.len() != 32 {
            return Err(format!("store path: bad hash length in '{path}'"));
        }
        let digest_vec = base32::decode(hash_part)?;
        if digest_vec.len() != HASH_LEN {
            return Err(format!("store path: bad digest length in '{path}'"));
        }
        let mut digest = [0u8; HASH_LEN];
        digest.copy_from_slice(&digest_vec);
        Ok(Self {
            digest,
            name: StoreName::new(name_part)?,
        })
    }
}

/// The fingerprint string for a given path type, hash, and name.
fn fingerprint(ty: &str, hash: &[u8; 32], store_dir: &str, name: &str) -> String {
    format!("{ty}:sha256:{}:{store_dir}:{name}", to_hex(hash))
}

/// `make-store-path`: hash the fingerprint, compress to 20 bytes, build the path.
pub fn make_store_path(store_dir: &str, ty: &str, hash: &[u8; 32], name: &StoreName) -> StorePath {
    let fp = fingerprint(ty, hash, store_dir, name.as_str());
    let h = sha256(fp.as_bytes());
    let mut digest = [0u8; HASH_LEN];
    digest.copy_from_slice(&compress_hash(&h, HASH_LEN));
    StorePath {
        digest,
        name: name.clone(),
    }
}

/// `output-path`: path of output `output` of a derivation called `name`
/// with ATerm hash `drv_hash`.
pub fn output_path(
    store_dir: &str,
    output: &str,
    drv_hash: &[u8; 32],
    name: &StoreName,
) -> StorePath {
    let ty = format!("output:{output}");
    // Non-"out" outputs get "-<output>" appended to the name.
    let effective = if output == "out" {
        name.clone()
    } else {
        StoreName::new(&format!("{}-{output}", name.as_str())).expect("derived name valid")
    };
    make_store_path(store_dir, &ty, drv_hash, &effective)
}

/// `fixed-output-path`: path of a fixed-output derivation's output.
///
/// * `recursive? = true` + SHA-256 → legacy `source:` tag (recursive
///   additions to the store).
/// * `recursive? = false` (flat files, e.g. downloaded tarballs) → the
///   `fixed:` tag is hashed first, and the resulting hash feeds a normal
///   `output:` path.
pub fn fixed_output_path(
    store_dir: &str,
    name: &StoreName,
    content_hash: &[u8; 32],
    output: &str,
    recursive: bool,
) -> StorePath {
    if recursive {
        // Only sha256 is supported for the source tag (matches Guix).
        make_store_path(store_dir, "source", content_hash, name)
    } else {
        let tag = format!("fixed:{output}:sha256:{}:", to_hex(content_hash));
        let inner = sha256(tag.as_bytes());
        let ty = format!("output:{output}");
        make_store_path(store_dir, &ty, &inner, name)
    }
}

/// Convenience: parse a 64-char hex SHA-256.
pub fn sha256_from_hex(s: &str) -> [u8; 32] {
    let v = from_hex(s);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_guix_fixed_output_vector() {
        // Real vector from a Guix "guix download" of hello-2.10.tar.gz:
        // content sha256 (base32 0ssi1wpaf…q1i) → hex below; the resulting
        // store path is documented at guix.gnu.org/blog.
        let hash =
            sha256_from_hex("31e066137a962676e89f69d1b65382de95a7ef7d914b8cb956f41ea72e0f516b");
        let name = StoreName::new("hello-2.10.tar.gz").unwrap();
        // url-fetch tarballs are non-recursive fixed outputs.
        let p = fixed_output_path(DEFAULT_STORE_DIR, &name, &hash, "out", false);
        assert_eq!(
            p.to_string(DEFAULT_STORE_DIR),
            "/gnu/store/hbdalsf5lpf01x4dcknwx6xbn6n5km6k-hello-2.10.tar.gz"
        );
    }

    #[test]
    fn parse_roundtrip() {
        let name = StoreName::new("demo-0.1.0").unwrap();
        let p = make_store_path(
            DEFAULT_STORE_DIR,
            "output:out",
            &sha256_from_hex("18648d6fd27f5d3db58545dab895fc5ce9aeb8a7b274e27fcdd4a1a244b587dd"),
            &name,
        );
        let s = p.to_string(DEFAULT_STORE_DIR);
        let q = StorePath::parse(&s, DEFAULT_STORE_DIR).unwrap();
        assert_eq!(p, q);
    }

    #[test]
    fn rejects_bad_names() {
        assert!(StoreName::new("").is_err());
        assert!(StoreName::new(".hidden").is_err());
        assert!(StoreName::new("bad name").is_err());
        assert!(StoreName::new("good.name-1.0+git").is_ok());
    }

    #[test]
    fn rejects_bad_paths() {
        assert!(StorePath::parse("/gnu/store/short-demo", DEFAULT_STORE_DIR).is_err());
        assert!(StorePath::parse(
            "/elsewhere/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-demo",
            DEFAULT_STORE_DIR
        )
        .is_err());
    }
}
