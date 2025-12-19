const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;

const Address = @import("address.zig").Address;
const Params = @import("params.zig").Params;

/// The hash functions of a parameter set, bound to the public seed of a key.
pub fn HashContext(comptime p: Params) type {
    const Sha256 = crypto.hash.sha2.Sha256;
    const Hmac = crypto.auth.hmac.Hmac(Sha256);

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

        pub fn prfMsg(sk_prf: *const [p.n]u8, opt_rand: *const [p.n]u8, m: []const []const u8) [p.n]u8 {
            var hmac = Hmac.init(sk_prf);
            hmac.update(opt_rand);
            for (m) |part| hmac.update(part);
            return hmac.finalResult()[0..p.n].*;
        }

        pub fn hMsg(self: *const Self, r: *const [p.n]u8, pk_root: *const [p.n]u8, m: []const []const u8, out: []u8) void {
            var hasher = Sha256.init(.{});
            hasher.update(r);
            hasher.update(&self.pk_seed);
            hasher.update(pk_root);
            for (m) |part| hasher.update(part);
            const seed = r.* ++ self.pk_seed ++ hasher.finalResult();

            var rest = out;
            var counter: u32 = 0;
            while (rest.len > 0) : (counter += 1) {
                var block: [Sha256.digest_length]u8 = undefined;
                Sha256.hash(&(seed ++ mem.toBytes(mem.nativeToBig(u32, counter))), &block, .{});
                const len = @min(block.len, rest.len);
                @memcpy(rest[0..len], block[0..len]);
                rest = rest[len..];
            }
        }
    };
}
