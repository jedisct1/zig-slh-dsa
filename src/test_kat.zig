const std = @import("std");
const crypto = std.crypto;
const fmt = std.fmt;
const testing = std.testing;

const Params = @import("params.zig").Params;
const SlhDsa = @import("slhdsa.zig").SlhDsa;

fn checkKat(
    comptime p: Params,
    sk_hex: []const u8,
    msg_hex: []const u8,
    ctx_hex: []const u8,
    expected_sig_sha256_hex: []const u8,
) !void {
    const S = SlhDsa(p);

    var sk_bytes: [S.SecretKey.encoded_length]u8 = undefined;
    _ = try fmt.hexToBytes(&sk_bytes, sk_hex);

    var msg_buf: [64]u8 = undefined;
    const msg = try fmt.hexToBytes(&msg_buf, msg_hex);

    var ctx_buf: [255]u8 = undefined;
    const ctx = try fmt.hexToBytes(&ctx_buf, ctx_hex);

    const kp = S.KeyPair.generateDeterministic(sk_bytes[0..S.seed_length].*);
    try testing.expectEqualSlices(u8, &sk_bytes, &kp.secret_key.bytes);

    const sig = try kp.signWithContext(msg, null, ctx);
    try sig.verifyWithContext(msg, kp.public_key, ctx);

    var digest: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash(&sig.bytes, &digest, .{});

    try testing.expectEqualStrings(expected_sig_sha256_hex, &fmt.bytesToHex(digest, .lower));
}

test "NIST ACVP SLH-DSA-SHA2-128f - tcId 2" {
    try checkKat(
        .sha2_128f,
        "96933BBFBAA46828BD4CF83A8CD2419D7863D69CF3EAFC91E47B33CED9985459C58383F7579C26AFA6FE3E607DA0D047BEAE389D9E2F9FF17A69F4E0D7F4D829",
        "2C",
        "F7EAA19141FC80ED319A842837E68FF126DB762DFE49CD5BCF11D0E66EA37EF6F72C382E9938532645E881DE9DEE35DD60DF56CF74726F2F183AC99422C6D6B37822176CC4F0D17CAAEBA06E79E69699A5F3AD4556F7180E98FC1E6AB4FD11E556FAC53387DBD00D24ACC68D8108",
        "152646f0a930621eb0717f29cdd74be06a8375839f11e61e06995d58502893d8",
    );
}

test "NIST ACVP SLH-DSA-SHA2-192f - tcId 22" {
    try checkKat(
        .sha2_192f,
        "36E86487E342F3D28422C08E9C7ADFF94C0CD8372EC9450AE588EE8D2ABD19B81F478E5C0C718434E4B0D5F71A0F4C934428154F0A67952F2454F2C8EB9B925DA5DD30FEEA04AD2392FDA9E70CF4B8100CCF6A111812460DCABB09E1A24C289D",
        "8F",
        "62AF1EAE170E37D3A244E98EF433FB6CA3CEA471E45A848355399A353C2C03FB697A6F149879E0",
        "f4a4d0fa5ee8b05a9cffe3ba0b94fcdf0e96d8e79a431144c17f417e9ea67ca7",
    );
}

test "NIST ACVP SLH-DSA-SHA2-256f - tcId 43" {
    try checkKat(
        .sha2_256f,
        "4AAEA85E37F996C4798F29FEE9D52B0A9E07975AA263382A00724504D9861FDE81A13A4B6E140C90B4C69CF742ED39386334BA7B5184F1FD5369EE4BBB69774EC207FAD93E2AB5B1B2526CBB25FF96610AFD3DA50DEC81C21B524C2DE253198953F89AE2099C2B920E35CFD1DA66D5ED6AEEDD5106BB6C9A74B1E6423A8A7F24",
        "57",
        "F602A4F044B648419EB7BA81954E310D21535CC3A1F905E208E880F14DC3F1CBE69F70BEAE0CF0B10A2A96B22529C33343DF253E",
        "24d4bc0af1adc54d91e8da579486b7eac4655097b5facdfaad2711532fef7a4f",
    );
}
