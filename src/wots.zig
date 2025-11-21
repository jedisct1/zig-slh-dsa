const std = @import("std");
const math = std.math;
const mem = std.mem;
const testing = std.testing;

const Params = @import("params.zig").Params;

/// WOTS+ one-time signatures. A key must never sign two different messages.
pub fn Wots(comptime p: Params) type {
    const Digit = u4;
    const max_digit = math.maxInt(Digit);
    const msg_len = 2 * p.n;
    const checksum_len = 3;
    const len = msg_len + checksum_len;

    return struct {
        /// Splits a message into digits, followed by a checksum.
        /// Anyone can increase the digits of a signed message, but that would require decreasing the checksum, which only the signer can do.
        fn toDigits(msg: *const [p.n]u8) [len]Digit {
            var digits: [len]Digit = undefined;
            var checksum: u32 = 0;
            for (digits[0..msg_len], 1..) |*digit, i| {
                digit.* = mem.readPackedInt(Digit, msg, 8 * p.n - i * @bitSizeOf(Digit), .big);
                checksum += max_digit - digit.*;
            }
            for (digits[msg_len..], 1..) |*digit, i| {
                digit.* = @truncate(checksum >> @intCast((checksum_len - i) * @bitSizeOf(Digit)));
            }
            return digits;
        }
    };
}

test "wots checksum" {
    const W = Wots(.sha2_128s);
    try testing.expectEqualSlices(u4, &.{ 1, 14, 0 }, W.toDigits(&@splat(0x00))[32..]);
    try testing.expectEqualSlices(u4, &.{ 0, 0, 0 }, W.toDigits(&@splat(0xff))[32..]);
}
