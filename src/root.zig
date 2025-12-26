//! SLH-DSA (FIPS 205), a signature scheme designed to stay secure against quantum computers.
//!
//! It only relies on hash functions. Keys are tiny, but signatures are large and slow to make.

test {
    _ = @import("fors.zig");
    _ = @import("slhdsa.zig");
    _ = @import("wots.zig");
}
