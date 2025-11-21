const std = @import("std");
const crypto = std.crypto;

const Address = @import("address.zig").Address;
const Params = @import("params.zig").Params;

/// The hash functions of a parameter set, bound to the public seed of a key.
pub fn HashContext(comptime p: Params) type {
    const Sha256 = crypto.hash.sha2.Sha256;

    return struct {
        const Self = @This();

        pk_seed: [p.n]u8,

        pub fn init(pk_seed: *const [p.n]u8) Self {
            return .{ .pk_seed = pk_seed.* };
        }

        pub const f = tL;

        pub fn tL(self: *const Self, adrs: Address, m: []const u8) [p.n]u8 {
            const padding: [Sha256.block_length - p.n]u8 = @splat(0);
            var hasher = Sha256.init(.{});
            hasher.update(&self.pk_seed);
            hasher.update(&padding);
            hasher.update(&adrs.compressed());
            hasher.update(m);
            return hasher.finalResult()[0..p.n].*;
        }
    };
}
