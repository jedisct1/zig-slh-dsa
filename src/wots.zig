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
            var nodes = secrets(ctx, sk_seed, adrs);
            advance(ctx, &nodes, @splat(0), @splat(max_digit), adrs);
            return ctx.tL(adrs.withType(.wots_pk), @ptrCast(&nodes));
        }

        pub fn sign(ctx: *const Hash, msg: *const [p.n]u8, sk_seed: *const [p.n]u8, adrs: Address) Signature {
            var sig = secrets(ctx, sk_seed, adrs);
            advance(ctx, &sig, @splat(0), toDigits(msg), adrs);
            return sig;
        }

        pub fn pkFromSig(ctx: *const Hash, sig: *const Signature, msg: *const [p.n]u8, adrs: Address) [p.n]u8 {
            var nodes = sig.*;
            advance(ctx, &nodes, toDigits(msg), @splat(max_digit), adrs);
            return ctx.tL(adrs.withType(.wots_pk), @ptrCast(&nodes));
        }

        fn secrets(ctx: *const Hash, sk_seed: *const [p.n]u8, adrs: Address) Signature {
            var sk_adrs = adrs.withType(.wots_prf);
            var nodes: Signature = undefined;
            for (&nodes, 0..) |*node, i| {
                sk_adrs.setChainAddress(@intCast(i));
                node.* = ctx.f(sk_adrs, sk_seed);
            }
            return nodes;
        }

        fn advance(ctx: *const Hash, nodes: *Signature, from: [len]Digit, to: [len]Digit, adrs: Address) void {
            var hash_adrs = adrs;
            for (0..max_digit) |step| {
                hash_adrs.setHashAddress(@intCast(step));
                for (nodes, from, to, 0..) |*node, start, end, i| {
                    if (step < start or step >= end) continue;
                    hash_adrs.setChainAddress(@intCast(i));
                    node.* = ctx.f(hash_adrs, node);
                }
            }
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
