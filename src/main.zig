const std = @import("std");
const Io = std.Io;
const Scheme = @import("zig_slh_dsa").SlhDsaSha2_128s;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const message = "Hello, post-quantum world!";
    const kp = Scheme.KeyPair.generate(io);

    const sign_start = Io.Clock.Timestamp.now(io, .awake);
    const sig = kp.sign(message, null);
    const sign_time = sign_start.untilNow(io);

    const verify_start = Io.Clock.Timestamp.now(io, .awake);
    try sig.verify(message, kp.public_key);
    const verify_time = verify_start.untilNow(io);

    std.debug.print("SLH-DSA-SHA2-128s\n", .{});
    std.debug.print("  Public key: {} bytes\n", .{Scheme.PublicKey.encoded_length});
    std.debug.print("  Secret key: {} bytes\n", .{Scheme.SecretKey.encoded_length});
    std.debug.print("  Signature: {} bytes\n", .{Scheme.Signature.encoded_length});
    std.debug.print("  Signed in {f}\n", .{sign_time.raw});
    std.debug.print("  Verified in {f}\n", .{verify_time.raw});
}
