//! SLH-DSA (FIPS 205), a signature scheme designed to stay secure against quantum computers.
//!
//! It only relies on hash functions. Keys are tiny, but signatures are large and slow to make.
//!
//! The names of the schemes tell the hash function, the security level, and what they are optimized for:
//!
//! - `s` makes signatures smaller.
//! - `f` makes signing faster.
//! - `Rls` makes signatures even smaller, but signing is very slow, and a key must not sign more than 2^24 messages.
//!
//! Sizes are in bytes:
//!
//! ```
//! +-------+------------+------------+-------------+-------------+---------------+
//! | Level | Public key | Secret key | s signature | f signature | Rls signature |
//! +-------+------------+------------+-------------+-------------+---------------+
//! | 128   | 32         | 64         | 7856        | 17088       | 3856          |
//! | 192   | 48         | 96         | 16224       | 35664       | 7752          |
//! | 256   | 64         | 128        | 29792       | 49856       | 14944         |
//! +-------+------------+------------+-------------+-------------+---------------+
//! ```
//!
//! The TurboSHAKE variants are faster than the SHAKE ones, but they are not part of the standard.
//!
//! ```zig
//! const slhdsa = @import("zig_slh_dsa");
//!
//! const kp = slhdsa.SlhDsaSha2_128s.KeyPair.generate(io);
//! const sig = kp.sign("Hello, post-quantum world!", null);
//! try sig.verify("Hello, post-quantum world!", kp.public_key);
//! ```

pub const Params = @import("params.zig").Params;
pub const SlhDsa = @import("slhdsa.zig").SlhDsa;

pub const SlhDsaSha2_128s = SlhDsa(.sha2_128s);
pub const SlhDsaSha2_128f = SlhDsa(.sha2_128f);
pub const SlhDsaSha2_192s = SlhDsa(.sha2_192s);
pub const SlhDsaSha2_192f = SlhDsa(.sha2_192f);
pub const SlhDsaSha2_256s = SlhDsa(.sha2_256s);
pub const SlhDsaSha2_256f = SlhDsa(.sha2_256f);

pub const SlhDsaShake_128s = SlhDsa(.shake_128s);
pub const SlhDsaShake_128f = SlhDsa(.shake_128f);
pub const SlhDsaShake_192s = SlhDsa(.shake_192s);
pub const SlhDsaShake_192f = SlhDsa(.shake_192f);
pub const SlhDsaShake_256s = SlhDsa(.shake_256s);
pub const SlhDsaShake_256f = SlhDsa(.shake_256f);

pub const SlhDsaTurboShake_128s = SlhDsa(.turboshake_128s);
pub const SlhDsaTurboShake_128f = SlhDsa(.turboshake_128f);
pub const SlhDsaTurboShake_192s = SlhDsa(.turboshake_192s);
pub const SlhDsaTurboShake_192f = SlhDsa(.turboshake_192f);
pub const SlhDsaTurboShake_256s = SlhDsa(.turboshake_256s);
pub const SlhDsaTurboShake_256f = SlhDsa(.turboshake_256f);

pub const SlhDsaSha2_Rls128 = SlhDsa(.sha2_rls_128);
pub const SlhDsaSha2_Rls192 = SlhDsa(.sha2_rls_192);
pub const SlhDsaSha2_Rls256 = SlhDsa(.sha2_rls_256);

pub const SlhDsaShake_Rls128 = SlhDsa(.shake_rls_128);
pub const SlhDsaShake_Rls192 = SlhDsa(.shake_rls_192);
pub const SlhDsaShake_Rls256 = SlhDsa(.shake_rls_256);

test {
    _ = @import("fors.zig");
    _ = @import("slhdsa.zig");
    _ = @import("test_kat.zig");
    _ = @import("wots.zig");
}
