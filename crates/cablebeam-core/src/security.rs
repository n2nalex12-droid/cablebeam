use std::path::{Component, Path, PathBuf};

use rand::RngCore;

use crate::error::{CoreError, Result};

const CLIENT_AUTH_KEY_CONTEXT: &str = "cablebeam-v1-pin-auth-key";
const CLIENT_AUTH_DOMAIN: &[u8] = b"cablebeam-auth-client-v1";
const SERVER_AUTH_DOMAIN: &[u8] = b"cablebeam-auth-server-v1";

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Strictly sanitizes a wire-provided relative path and converts `/` separators
/// into a safe OS-native relative [`PathBuf`].
///
/// Rejects:
/// - empty strings
/// - null bytes (`\0`)
/// - backslashes (`\`) and UNC paths (`\\server\share`, `//server/share`)
/// - absolute paths (leading `/` or `\`)
/// - empty path components (`a//b`, trailing `/`)
/// - `.` and `..` traversal components
/// - Windows drive prefixes (`C:`, `c:foo`, `C:/foo`)
/// - Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`),
///   case-insensitively and with or without extensions (e.g., `con.txt`, `NUL.log`)
pub fn sanitize_relative_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        return Err(CoreError::UnsafePath {
            raw: raw.to_owned(),
            reason: "path must not be empty".to_owned(),
        });
    }

    if raw.contains('\0') {
        return Err(CoreError::UnsafePath {
            raw: raw.to_owned(),
            reason: "path contains null byte".to_owned(),
        });
    }

    if raw.contains('\\') {
        return Err(CoreError::UnsafePath {
            raw: raw.to_owned(),
            reason: "path contains backslash".to_owned(),
        });
    }

    if raw.starts_with('/') {
        return Err(CoreError::UnsafePath {
            raw: raw.to_owned(),
            reason: "absolute paths and UNC prefixes are not allowed".to_owned(),
        });
    }

    if raw.ends_with('/') {
        return Err(CoreError::UnsafePath {
            raw: raw.to_owned(),
            reason: "trailing slash produces an empty path component".to_owned(),
        });
    }

    let mut out = PathBuf::new();

    for comp in raw.split('/') {
        if comp.is_empty() {
            return Err(CoreError::UnsafePath {
                raw: raw.to_owned(),
                reason: "path contains empty component".to_owned(),
            });
        }

        if comp == "." || comp == ".." {
            return Err(CoreError::UnsafePath {
                raw: raw.to_owned(),
                reason: format!("traversal component {comp:?} is not allowed"),
            });
        }

        // Reject Windows drive-letter prefixes such as "C:" or "c:foo"
        let bytes = comp.as_bytes();
        if (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
            || comp.starts_with(':')
        {
            return Err(CoreError::UnsafePath {
                raw: raw.to_owned(),
                reason: format!("drive prefix or leading colon in {comp:?} is not allowed"),
            });
        }

        // Reject whitespace/dot-only components (e.g. "..." or "   ")
        if comp.trim_matches(|c| c == '.' || c == ' ').is_empty() {
            return Err(CoreError::UnsafePath {
                raw: raw.to_owned(),
                reason: format!("invalid dot/space component {comp:?}"),
            });
        }

        // Reject Windows reserved device filenames (with or without extension)
        let stem = comp.split('.').next().unwrap_or(comp).trim_end_matches(' ');
        let upper_stem = stem.to_ascii_uppercase();
        if WINDOWS_RESERVED_NAMES.contains(&upper_stem.as_str()) {
            return Err(CoreError::UnsafePath {
                raw: raw.to_owned(),
                reason: format!("Windows reserved filename {comp:?} is not allowed"),
            });
        }

        // Double-check with std::path::Path component parser on the host OS
        let mut parsed = Path::new(comp).components();
        match (parsed.next(), parsed.next()) {
            (Some(Component::Normal(os_comp)), None) => {
                out.push(os_comp);
            }
            _ => {
                return Err(CoreError::UnsafePath {
                    raw: raw.to_owned(),
                    reason: format!("component {comp:?} is not a normal path segment"),
                });
            }
        }
    }

    if out.as_os_str().is_empty() {
        return Err(CoreError::UnsafePath {
            raw: raw.to_owned(),
            reason: "sanitized path is empty".to_owned(),
        });
    }

    Ok(out)
}

/// Generates a cryptographically secure 32-byte random nonce.
pub fn generate_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

fn derive_pin_key(pin: &str) -> [u8; 32] {
    blake3::derive_key(CLIENT_AUTH_KEY_CONTEXT, pin.as_bytes())
}

/// Computes a keyed-BLAKE3 authentication proof binding the shared PIN and both peer nonces.
///
/// The PIN is never transmitted over the wire; only this 32-byte MAC is sent.
pub fn compute_auth_proof(
    pin: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let key = derive_pin_key(pin);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(CLIENT_AUTH_DOMAIN);
    hasher.update(client_nonce);
    hasher.update(server_nonce);
    *hasher.finalize().as_bytes()
}

/// Computes the server's mutual authentication proof over the PIN and both nonces
/// using a distinct domain separation tag.
pub fn compute_server_auth_proof(
    pin: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let key = derive_pin_key(pin);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(SERVER_AUTH_DOMAIN);
    hasher.update(server_nonce);
    hasher.update(client_nonce);
    *hasher.finalize().as_bytes()
}

/// Constant-time comparison of two equal-length byte slices.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Verifies a client authentication proof in constant time.
pub fn verify_auth_proof(
    pin: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    proof: &[u8; 32],
) -> bool {
    let expected = compute_auth_proof(pin, client_nonce, server_nonce);
    constant_time_eq(&expected, proof)
}

/// Verifies a server mutual authentication proof in constant time.
pub fn verify_server_auth_proof(
    pin: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    proof: &[u8; 32],
) -> bool {
    let expected = compute_server_auth_proof(pin, client_nonce, server_nonce);
    constant_time_eq(&expected, proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_relative_paths() {
        assert_eq!(
            sanitize_relative_path("file.txt").unwrap(),
            PathBuf::from("file.txt")
        );
        let expected = PathBuf::from("folder").join("sub").join("archive.zip");
        assert_eq!(
            sanitize_relative_path("folder/sub/archive.zip").unwrap(),
            expected
        );
        assert_eq!(
            sanitize_relative_path("console_game/update.rpf").unwrap(),
            PathBuf::from("console_game").join("update.rpf")
        );
    }

    #[test]
    fn rejects_traversal_and_unsafe_paths() {
        let bad_paths = [
            "",
            "/",
            "//server/share/file",
            "/etc/passwd",
            "../secret",
            "a/../b",
            "a/..",
            ".",
            "./a",
            "a/./b",
            "a//b",
            "a/",
            "a\\b",
            "..\\secret",
            "\\\\server\\share\\file",
            "\\\\?\\C:\\Windows",
            "C:",
            "C:foo.txt",
            "c:/Users/test",
            "foo\0bar",
            "...",
            "CON",
            "con",
            "CON.txt",
            "prn.log",
            "Aux",
            "nul.tar.gz",
            "COM1",
            "com9.bin",
            "LPT1",
            "lpt9.dat",
            "CON .txt",
        ];

        for bad in bad_paths {
            let res = sanitize_relative_path(bad);
            assert!(
                res.is_err(),
                "expected unsafe path {bad:?} to be rejected, got {res:?}"
            );
        }
    }

    #[test]
    fn auth_proof_verifies_and_rejects_wrong_pin_or_nonce() {
        let c_nonce = [0x11u8; 32];
        let s_nonce = [0x22u8; 32];
        let pin = "482910";

        let proof = compute_auth_proof(pin, &c_nonce, &s_nonce);
        assert!(verify_auth_proof(pin, &c_nonce, &s_nonce, &proof));

        // Wrong PIN
        assert!(!verify_auth_proof("482911", &c_nonce, &s_nonce, &proof));
        // Swapped nonces
        assert!(!verify_auth_proof(pin, &s_nonce, &c_nonce, &proof));
        // Tampered proof
        let mut bad_proof = proof;
        bad_proof[0] ^= 0x01;
        assert!(!verify_auth_proof(pin, &c_nonce, &s_nonce, &bad_proof));

        // Server mutual proof differs from client proof
        let s_proof = compute_server_auth_proof(pin, &c_nonce, &s_nonce);
        assert_ne!(proof, s_proof);
        assert!(verify_server_auth_proof(pin, &c_nonce, &s_nonce, &s_proof));
        assert!(!verify_server_auth_proof(pin, &c_nonce, &s_nonce, &proof));
    }
}
