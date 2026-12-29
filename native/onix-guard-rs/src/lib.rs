//! onix_guard - Memory-safe native security & cryptography engine for Onix OS.
//!
//! Zero external crates (pure Rust std) for minimal supply-chain attack surface.
//! Exposes a clean C-ABI so Python (ctypes) can call into Rust directly:
//!   - `onix_guard_version`            : ABI version string
//!   - `onix_const_time_eq`            : constant-time byte comparison (anti-timing attack)
//!   - `onix_shannon_entropy`          : high-speed Shannon entropy (bits/byte)
//!   - `onix_scan_trojan_source`       : bitmask scan for Bidi/Zero-Width/Null-byte attacks
//!   - `onix_sha256_hex`               : pure Rust FIPS 180-4 SHA-256 hex digest

use std::ffi::c_char;
use std::slice;

const VERSION_CSTR: &[u8] = b"onix_guard/1.1.0 (rust-ffi)\0";

// Trojan Source / Unicode attack bitmask flags
const FLAG_BIDI_OVERRIDE: u32 = 1 << 0;
const FLAG_ZERO_WIDTH: u32 = 1 << 1;
const FLAG_NULL_BYTE: u32 = 1 << 2;
const FLAG_ANSI_ESCAPE: u32 = 1 << 3;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[no_mangle]
pub extern "C" fn onix_guard_version() -> *const c_char {
    VERSION_CSTR.as_ptr() as *const c_char
}

/// Constant-time equality comparison (returns 1 if equal, 0 otherwise).
#[no_mangle]
pub unsafe extern "C" fn onix_const_time_eq(
    a_ptr: *const u8,
    a_len: usize,
    b_ptr: *const u8,
    b_len: usize,
) -> i32 {
    if a_ptr.is_null() || b_ptr.is_null() || a_len != b_len {
        return 0;
    }
    let a = slice::from_raw_parts(a_ptr, a_len);
    let b = slice::from_raw_parts(b_ptr, b_len);
    let mut diff: u8 = 0;
    for i in 0..a_len {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    if std::hint::black_box(diff) == 0 { 1 } else { 0 }
}

/// Computes Shannon entropy in bits/byte over raw buffer.
#[no_mangle]
pub unsafe extern "C" fn onix_shannon_entropy(data_ptr: *const u8, len: usize) -> f64 {
    if data_ptr.is_null() || len == 0 {
        return 0.0;
    }
    let data = slice::from_raw_parts(data_ptr, len);
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let total = len as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Scans UTF-8 input bytes for Trojan Source bidi overrides, zero-width chars, null bytes, and ANSI escapes.
#[no_mangle]
pub unsafe extern "C" fn onix_scan_trojan_source(data_ptr: *const u8, len: usize) -> u32 {
    if data_ptr.is_null() || len == 0 {
        return 0;
    }
    let bytes = slice::from_raw_parts(data_ptr, len);
    let mut flags: u32 = 0;
    for &b in bytes {
        if b == 0x00 {
            flags |= FLAG_NULL_BYTE;
        } else if b == 0x1b {
            flags |= FLAG_ANSI_ESCAPE;
        }
    }
    // Use lossy UTF-8 decoding so embedding invalid bytes (e.g. 0xFF) cannot bypass Bidi/ZW scan
    let text = String::from_utf8_lossy(bytes);
    for ch in text.chars() {
        match ch {
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => flags |= FLAG_BIDI_OVERRIDE,
            '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' => flags |= FLAG_ZERO_WIDTH,
            _ => {}
        }
    }
    flags
}

/// Writes 64-byte hex SHA-256 digest + null terminator into `out_hex` (requires `out_len >= 65`).
#[no_mangle]
pub unsafe extern "C" fn onix_sha256_hex(
    data_ptr: *const u8,
    len: usize,
    out_hex: *mut u8,
    out_len: usize,
) -> i32 {
    if out_hex.is_null() || out_len < 65 {
        return -1;
    }
    let data = if data_ptr.is_null() || len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(data_ptr, len)
    };
    let digest = sha256_digest(data);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let out = slice::from_raw_parts_mut(out_hex, 65);
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out[64] = 0;
    0
}

/// Securely wipes sensitive memory using volatile writes + compiler fence.
#[no_mangle]
pub unsafe extern "C" fn onix_secure_zero(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    for i in 0..len {
        std::ptr::write_volatile(ptr.add(i), 0u8);
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Computes RFC 2104 HMAC-SHA256 hex digest (64 hex chars + NUL) without external crates.
#[no_mangle]
pub unsafe extern "C" fn onix_hmac_sha256_hex(
    key_ptr: *const u8,
    key_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    out_hex: *mut u8,
    out_len: usize,
) -> i32 {
    if out_hex.is_null() || out_len < 65 {
        return -1;
    }
    let key_raw = if key_ptr.is_null() || key_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(key_ptr, key_len)
    };
    let msg = if msg_ptr.is_null() || msg_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(msg_ptr, msg_len)
    };
    let mut k_block = [0u8; 64];
    if key_raw.len() > 64 {
        let kh = sha256_digest(key_raw);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key_raw.len()].copy_from_slice(key_raw);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    let mut opad = Vec::with_capacity(64 + 32);
    for &b in &k_block {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5c);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256_digest(&ipad);
    opad.extend_from_slice(&inner);
    let mac = sha256_digest(&opad);

    // Zeroize temporary key material (including ipad/opad buffers)
    onix_secure_zero(k_block.as_mut_ptr(), k_block.len());
    onix_secure_zero(ipad.as_mut_ptr(), ipad.len());
    onix_secure_zero(opad.as_mut_ptr(), opad.len());

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let out = slice::from_raw_parts_mut(out_hex, 65);
    for (i, &b) in mac.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out[64] = 0;
    0
}

fn hmac_sha256_raw(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_digest(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    let mut opad = Vec::with_capacity(64 + 32);
    for &b in &k_block {
        ipad.push(b ^ 0x36);
        opad.push(b ^ 0x5c);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256_digest(&ipad);
    opad.extend_from_slice(&inner);
    let mac = sha256_digest(&opad);
    unsafe {
        onix_secure_zero(k_block.as_mut_ptr(), k_block.len());
        onix_secure_zero(ipad.as_mut_ptr(), ipad.len());
        onix_secure_zero(opad.as_mut_ptr(), opad.len());
    }
    mac
}

/// Computes RFC 2898 PBKDF2-HMAC-SHA256 (32-byte key -> 64 hex chars + NUL) without external crates.
#[no_mangle]
pub unsafe extern "C" fn onix_pbkdf2_hmac_sha256_hex(
    pass_ptr: *const u8,
    pass_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    iterations: u32,
    out_hex: *mut u8,
    out_len: usize,
) -> i32 {
    if out_hex.is_null() || out_len < 65 || iterations == 0 || iterations > 5_000_000 {
        return -1;
    }
    let pass = if pass_ptr.is_null() || pass_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(pass_ptr, pass_len)
    };
    let salt = if salt_ptr.is_null() || salt_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(salt_ptr, salt_len)
    };
    let mut salt_blk = Vec::with_capacity(salt.len() + 4);
    salt_blk.extend_from_slice(salt);
    salt_blk.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256_raw(pass, &salt_blk);
    let mut dk = u;
    for _ in 1..iterations {
        u = hmac_sha256_raw(pass, &u);
        for i in 0..32 {
            dk[i] ^= u[i];
        }
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let out = slice::from_raw_parts_mut(out_hex, 65);
    for (i, &b) in dk.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out[64] = 0;
    onix_secure_zero(u.as_mut_ptr(), u.len());
    onix_secure_zero(dk.as_mut_ptr(), dk.len());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_empty() {
        let digest = sha256_digest(b"");
        let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn test_entropy_and_const_time() {
        unsafe {
            assert_eq!(onix_const_time_eq(b"onix".as_ptr(), 4, b"onix".as_ptr(), 4), 1);
            assert_eq!(onix_const_time_eq(b"onix".as_ptr(), 4, b"oniy".as_ptr(), 4), 0);
            let e_zero = onix_shannon_entropy(b"AAAAAAAA".as_ptr(), 8);
            assert!(e_zero.abs() < 1e-9);
            let e_one = onix_shannon_entropy(b"ABABABAB".as_ptr(), 8);
            assert!((e_one - 1.0).abs() < 1e-9);
        }
    }

    #[test]
    fn test_trojan_source_flags() {
        let sample = "hello \u{202e} world".as_bytes();
        unsafe {
            let f = onix_scan_trojan_source(sample.as_ptr(), sample.len());
            assert_ne!(f & FLAG_BIDI_OVERRIDE, 0);
        }
        // Invalid UTF-8 prefix must not bypass Bidi detection
        let mut hostile = vec![0xFFu8, 0xFEu8];
        hostile.extend_from_slice("\u{202e}".as_bytes());
        unsafe {
            let f2 = onix_scan_trojan_source(hostile.as_ptr(), hostile.len());
            assert_ne!(f2 & FLAG_BIDI_OVERRIDE, 0);
        }
    }

    #[test]
    fn test_pbkdf2_rfc6070_vector() {
        let mut out = [0u8; 65];
        unsafe {
            let rc = onix_pbkdf2_hmac_sha256_hex(
                b"password".as_ptr(),
                8,
                b"salt".as_ptr(),
                4,
                1,
                out.as_mut_ptr(),
                65,
            );
            assert_eq!(rc, 0);
            let hex = std::str::from_utf8(&out[..64]).unwrap();
            assert_eq!(hex, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
        }
    }
}
