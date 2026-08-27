const std = @import("std");
const math = std.math;
const mem = std.mem;
const testing = std.testing;

const Address = @import("address.zig").Address;
const HashContext = @import("hash.zig").HashContext;
const Params = @import("params.zig").Params;

/// WOTS+ one-time signatures. A key must never sign two different messages.
pub fn Wots(comptime p: Params) type {
    const Digit = @Int(.unsigned, p.lg_w);
    const max_digit = math.maxInt(Digit);
    const msg_len = @divExact(8 * p.n, p.lg_w);
    const checksum_len = math.log_int(u32, max_digit + 1, msg_len * max_digit) + 1;
    const len = msg_len + checksum_len;

    return struct {
        const Hash = HashContext(p);

        pub const Signature = [len][p.n]u8;

        pub fn pkGen(ctx: *const Hash, sk_seed: *const [p.n]u8, adrs: Address) [p.n]u8 {
            const ends = signDigits(ctx, @splat(max_digit), sk_seed, adrs);
            return ctx.tL(adrs.withType(.wots_pk), @ptrCast(&ends));
        }

        pub fn sign(ctx: *const Hash, msg: *const [p.n]u8, sk_seed: *const [p.n]u8, adrs: Address) Signature {
            return signDigits(ctx, toDigits(msg), sk_seed, adrs);
        }

        pub fn pkFromSig(ctx: *const Hash, sig: *const Signature, msg: *const [p.n]u8, adrs: Address) [p.n]u8 {
            var chain_adrs = adrs;
            var ends: Signature = undefined;
            for (&ends, sig, toDigits(msg), 0..) |*end, start, digit, i| {
                chain_adrs.setChainAddress(@intCast(i));
                end.* = chain(ctx, start, digit, max_digit, chain_adrs);
            }
            return ctx.tL(adrs.withType(.wots_pk), @ptrCast(&ends));
        }

        fn signDigits(ctx: *const Hash, digits: [len]Digit, sk_seed: *const [p.n]u8, adrs: Address) Signature {
            var sk_adrs = adrs.withType(.wots_prf);
            var chain_adrs = adrs;
            var sig: Signature = undefined;
            for (&sig, digits, 0..) |*end, digit, i| {
                sk_adrs.setChainAddress(@intCast(i));
                chain_adrs.setChainAddress(@intCast(i));
                end.* = chain(ctx, ctx.f(sk_adrs, sk_seed), 0, digit, chain_adrs);
            }
            return sig;
        }

        fn chain(ctx: *const Hash, start: [p.n]u8, from: usize, to: usize, adrs: Address) [p.n]u8 {
            var hash_adrs = adrs;
            var current = start;
            for (from..to) |i| {
                hash_adrs.setHashAddress(@intCast(i));
                current = ctx.f(hash_adrs, &current);
            }
            return current;
        }

        /// Splits a message into digits, followed by a checksum.
        /// Anyone can increase the digits of a signed message, but that would require decreasing the checksum, which only the signer can do.
        fn toDigits(msg: *const [p.n]u8) [len]Digit {
            var digits: [len]Digit = undefined;
            var checksum: u32 = 0;
            for (digits[0..msg_len], 1..) |*digit, i| {
                digit.* = mem.readPackedInt(Digit, msg, 8 * p.n - i * p.lg_w, .big);
                checksum += max_digit - digit.*;
            }
            for (digits[msg_len..], 1..) |*digit, i| {
                digit.* = @truncate(checksum >> @intCast((checksum_len - i) * p.lg_w));
            }
            return digits;
        }
    };
}

test "wots checksum" {
    const W = Wots(.sha2_rls_128);
    try testing.expectEqualSlices(u2, &.{ 3, 0, 0, 0 }, W.toDigits(&@splat(0x00))[64..]);
    try testing.expectEqualSlices(u2, &.{ 0, 0, 0, 0 }, W.toDigits(&@splat(0xff))[64..]);
}
