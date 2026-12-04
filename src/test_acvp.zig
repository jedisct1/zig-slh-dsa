const std = @import("std");
const Io = std.Io;
const assert = std.debug.assert;
const fmt = std.fmt;
const mem = std.mem;
const sha2 = std.crypto.hash.sha2;
const sha3 = std.crypto.hash.sha3;

const Params = @import("params.zig").Params;
const SlhDsa = @import("slhdsa.zig").SlhDsa;

const param_sets = .{
    .{ "SLH-DSA-SHA2-128s", Params.sha2_128s },
    .{ "SLH-DSA-SHA2-128f", Params.sha2_128f },
    .{ "SLH-DSA-SHA2-192s", Params.sha2_192s },
    .{ "SLH-DSA-SHA2-192f", Params.sha2_192f },
    .{ "SLH-DSA-SHA2-256s", Params.sha2_256s },
    .{ "SLH-DSA-SHA2-256f", Params.sha2_256f },
    .{ "SLH-DSA-SHAKE-128s", Params.shake_128s },
    .{ "SLH-DSA-SHAKE-128f", Params.shake_128f },
    .{ "SLH-DSA-SHAKE-192s", Params.shake_192s },
    .{ "SLH-DSA-SHAKE-192f", Params.shake_192f },
    .{ "SLH-DSA-SHAKE-256s", Params.shake_256s },
    .{ "SLH-DSA-SHAKE-256f", Params.shake_256f },
};

const prehashes = .{
    .{ "", null },
    .{ "SHA2-224", sha2.Sha224 },
    .{ "SHA2-256", sha2.Sha256 },
    .{ "SHA2-384", sha2.Sha384 },
    .{ "SHA2-512", sha2.Sha512 },
    .{ "SHA2-512/224", sha2.Sha512_224 },
    .{ "SHA2-512/256", sha2.Sha512_256 },
    .{ "SHA3-224", sha3.Sha3_224 },
    .{ "SHA3-256", sha3.Sha3_256 },
    .{ "SHA3-384", sha3.Sha3_384 },
    .{ "SHA3-512", sha3.Sha3_512 },
    .{ "SHAKE-128", sha3.Shake128 },
    .{ "SHAKE-256", sha3.Shake256 },
};

const Suite = enum { sigGen, sigVer };

const Vectors = struct {
    testGroups: []const Group,

    const Group = struct {
        parameterSet: []const u8 = "",
        signatureInterface: []const u8 = "external",
        deterministic: bool = true,
        tests: []const Case,
    };

    const Case = struct {
        tcId: u32,
        sk: []const u8 = "",
        pk: []const u8 = "",
        message: []const u8 = "",
        context: []const u8 = "",
        hashAlg: []const u8 = "",
        signature: []const u8 = "",
        testPassed: bool = false,
    };
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();

    var args = try init.minimal.args.iterateAllocator(arena);
    _ = args.skip();
    const suite = std.meta.stringToEnum(Suite, args.next() orelse "") orelse {
        std.debug.print("Tell which vectors to run: sigGen or sigVer\n", .{});
        return error.InvalidArguments;
    };
    const max_tests_per_group = if (args.next()) |arg| try fmt.parseInt(usize, arg, 10) else std.math.maxInt(usize);

    const prompt = try load(init.io, arena, suite, "prompt");
    const expected = try load(init.io, arena, suite, "expected");

    var passed: usize = 0;
    var failed: usize = 0;
    for (prompt.testGroups, expected.testGroups) |group, expected_group| {
        if (!mem.eql(u8, group.signatureInterface, "external") or !group.deterministic) continue;

        const count = @min(group.tests.len, max_tests_per_group);
        std.debug.print("{s}: {} of {} vectors\n", .{ group.parameterSet, count, group.tests.len });
        for (group.tests[0..count], expected_group.tests[0..count]) |case, expected_case| {
            assert(case.tcId == expected_case.tcId);
            if (try check(arena, suite, group.parameterSet, case, expected_case)) {
                passed += 1;
            } else {
                std.debug.print("  tcId={}: FAIL\n", .{case.tcId});
                failed += 1;
            }
        }
    }
    std.debug.print("\nResults: {} passed, {} failed\n", .{ passed, failed });
    if (failed > 0) return error.TestFailed;
}

fn load(io: Io, arena: mem.Allocator, suite: Suite, kind: []const u8) !Vectors {
    const path = try fmt.allocPrint(arena, "tmp/acvp/{t}_{s}.json", .{ suite, kind });
    const json = try Io.Dir.cwd().readFileAlloc(io, path, arena, .unlimited);
    return std.json.parseFromSliceLeaky(Vectors, arena, json, .{ .ignore_unknown_fields = true });
}

fn check(arena: mem.Allocator, suite: Suite, param_set: []const u8, case: Vectors.Case, expected: Vectors.Case) !bool {
    inline for (param_sets) |entry| {
        inline for (prehashes) |prehash| {
            if (mem.eql(u8, param_set, entry[0]) and mem.eql(u8, case.hashAlg, prehash[0])) {
                return switch (suite) {
                    .sigGen => checkSign(SlhDsa(entry[1]), prehash[1], arena, case, expected),
                    .sigVer => checkVerify(SlhDsa(entry[1]), prehash[1], arena, case, expected),
                };
            }
        }
    }
    return error.UnsupportedVector;
}

fn checkSign(comptime S: type, comptime Prehash: ?type, arena: mem.Allocator, case: Vectors.Case, expected: Vectors.Case) !bool {
    var sk: S.SecretKey = undefined;
    _ = try fmt.hexToBytes(&sk.bytes, case.sk);

    const kp: S.KeyPair = .fromSecretKey(sk);
    const msg = try unhex(arena, case.message);
    const context = try unhex(arena, case.context);

    const sig = try if (Prehash) |H| kp.signPrehashed(H, hash(H, msg), null, context) else kp.signWithContext(msg, null, context);
    return mem.eql(u8, &sig.bytes, try unhex(arena, expected.signature));
}

fn checkVerify(comptime S: type, comptime Prehash: ?type, arena: mem.Allocator, case: Vectors.Case, expected: Vectors.Case) !bool {
    if (case.signature.len != 2 * S.Signature.encoded_length) return !expected.testPassed;

    var pk: S.PublicKey = undefined;
    _ = try fmt.hexToBytes(&pk.bytes, case.pk);
    var sig: S.Signature = undefined;
    _ = try fmt.hexToBytes(&sig.bytes, case.signature);

    const msg = try unhex(arena, case.message);
    const context = try unhex(arena, case.context);

    const result = if (Prehash) |H| sig.verifyPrehashed(H, hash(H, msg), pk, context) else sig.verifyWithContext(msg, pk, context);
    const valid = if (result) true else |_| false;
    return valid == expected.testPassed;
}

fn hash(comptime H: type, msg: []const u8) [H.digest_length]u8 {
    var digest: [H.digest_length]u8 = undefined;
    H.hash(msg, &digest, .{});
    return digest;
}

fn unhex(arena: mem.Allocator, hex: []const u8) ![]u8 {
    return fmt.hexToBytes(try arena.alloc(u8, hex.len / 2), hex);
}
