//! SLH-DSA (FIPS 205), a signature scheme designed to stay secure against quantum computers.
//!
//! It only relies on hash functions. Keys are tiny, but signatures are large and slow to make.

pub const Params = @import("params.zig").Params;
pub const SlhDsa = @import("slhdsa.zig").SlhDsa;

pub const SlhDsaSha2_128s = SlhDsa(.sha2_128s);
pub const SlhDsaSha2_128f = SlhDsa(.sha2_128f);

test {
    _ = @import("fors.zig");
    _ = @import("slhdsa.zig");
    _ = @import("wots.zig");
}
