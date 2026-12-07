const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const sha2 = crypto.hash.sha2;
const sha3 = crypto.hash.sha3;

const Address = @import("address.zig").Address;
const Params = @import("params.zig").Params;

/// The hash functions of a parameter set, bound to the public seed of a key.
pub fn HashContext(comptime p: Params) type {
    return switch (p.hash_type) {
        .sha2 => Sha2Context(p),
        .shake => KeccakContext(p, sha3.Shake256),
        .turboshake => KeccakContext(p, if (p.n == 16) sha3.TurboShake128(null) else sha3.TurboShake256(null)),
    };
}

fn Sha2Context(comptime p: Params) type {
    const Sha256 = sha2.Sha256;
    const Sha2 = if (p.n == 16) Sha256 else sha2.Sha512;
    const Hmac = crypto.auth.hmac.Hmac(Sha2);

    return struct {
        const Self = @This();

        pk_seed: [p.n]u8,
        // Almost every hash starts with the padded seed, so we only process it once.
        seeded_sha256: Sha256,
        seeded_sha2: Sha2,

        pub fn init(pk_seed: *const [p.n]u8) Self {
            return .{
                .pk_seed = pk_seed.*,
                .seeded_sha256 = seeded(Sha256, pk_seed),
                .seeded_sha2 = seeded(Sha2, pk_seed),
            };
        }

        fn seeded(comptime H: type, pk_seed: *const [p.n]u8) H {
            const padding: [H.block_length - p.n]u8 = @splat(0);
            var hasher = H.init(.{});
            hasher.update(pk_seed);
            hasher.update(&padding);
            return hasher;
        }

        pub fn f(self: *const Self, adrs: Address, m: *const [p.n]u8) [p.n]u8 {
            return finish(self.seeded_sha256, adrs, m);
        }

        pub fn tL(self: *const Self, adrs: Address, m: []const u8) [p.n]u8 {
            return finish(self.seeded_sha2, adrs, m);
        }

        // explicit inline is required here, without it verifying can take 60% longer.
        inline fn finish(seeded_hasher: anytype, adrs: Address, m: []const u8) [p.n]u8 {
            const H = @TypeOf(seeded_hasher);
            const Length = if (H.block_length == 64) u64 else u128;
            const adrs_c = adrs.compressed();
            const len = adrs_c.len + m.len;

            if (len + 1 + @sizeOf(Length) <= H.block_length) { // short input -> directly process the single block
                var block: [H.block_length]u8 = @splat(0);
                block[0..adrs_c.len].* = adrs_c;
                @memcpy(block[adrs_c.len..][0..m.len], m);
                block[len] = 0x80;
                mem.writeInt(Length, block[H.block_length - @sizeOf(Length) ..], 8 * (H.block_length + len), .big);

                var hasher: H = .{ .s = seeded_hasher.s };
                hasher.update(&block);
                var state = hasher.s;
                for (&state) |*word| word.* = mem.nativeToBig(@TypeOf(word.*), word.*);
                return mem.asBytes(&state)[0..p.n].*;
            }

            var hasher = seeded_hasher;
            hasher.update(&adrs_c);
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
            var hasher = Sha2.init(.{});
            hasher.update(r);
            hasher.update(&self.pk_seed);
            hasher.update(pk_root);
            for (m) |part| hasher.update(part);
            const seed = r.* ++ self.pk_seed ++ hasher.finalResult();

            var rest = out;
            var counter: u32 = 0;
            while (rest.len > 0) : (counter += 1) {
                var block: [Sha2.digest_length]u8 = undefined;
                Sha2.hash(&(seed ++ mem.toBytes(mem.nativeToBig(u32, counter))), &block, .{});
                const len = @min(block.len, rest.len);
                @memcpy(rest[0..len], block[0..len]);
                rest = rest[len..];
            }
        }
    };
}

fn KeccakContext(comptime p: Params, comptime Xof: type) type {
    return struct {
        const Self = @This();

        pk_seed: [p.n]u8,

        pub fn init(pk_seed: *const [p.n]u8) Self {
            return .{ .pk_seed = pk_seed.* };
        }

        pub const f = tL;

        pub fn tL(self: *const Self, adrs: Address, m: []const u8) [p.n]u8 {
            var hasher = Xof.init(.{});
            hasher.update(&self.pk_seed);
            hasher.update(&adrs.bytes);
            hasher.update(m);
            var out: [p.n]u8 = undefined;
            hasher.squeeze(&out);
            return out;
        }

        pub fn prfMsg(sk_prf: *const [p.n]u8, opt_rand: *const [p.n]u8, m: []const []const u8) [p.n]u8 {
            var hasher = Xof.init(.{});
            hasher.update(sk_prf);
            hasher.update(opt_rand);
            for (m) |part| hasher.update(part);
            var out: [p.n]u8 = undefined;
            hasher.squeeze(&out);
            return out;
        }

        pub fn hMsg(self: *const Self, r: *const [p.n]u8, pk_root: *const [p.n]u8, m: []const []const u8, out: []u8) void {
            var hasher = Xof.init(.{});
            hasher.update(r);
            hasher.update(&self.pk_seed);
            hasher.update(pk_root);
            for (m) |part| hasher.update(part);
            hasher.squeeze(out);
        }
    };
}
