const std = @import("std");
const Scheme = @import("zig_slh_dsa").SlhDsaSha2_128s;

pub fn main(init: std.process.Init) !void {
    const message = "Hello, post-quantum world!";
    const kp = Scheme.KeyPair.generate(init.io);
    const sig = kp.sign(message);
    try sig.verify(message, kp.public_key);

    std.debug.print("SLH-DSA-SHA2-128s\n", .{});
    std.debug.print("  Public key: {} bytes\n", .{Scheme.PublicKey.encoded_length});
    std.debug.print("  Secret key: {} bytes\n", .{Scheme.SecretKey.encoded_length});
    std.debug.print("  Signature: {} bytes\n", .{Scheme.Signature.encoded_length});
}
