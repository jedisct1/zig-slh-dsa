const std = @import("std");
const Io = std.Io;
const assert = std.debug.assert;
const fmt = std.fmt;
const mem = std.mem;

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

const Vectors = struct {
    testGroups: []const Group,

    const Group = struct {
        parameterSet: []const u8 = "",
        preHash: []const u8 = "pure",
        signatureInterface: []const u8 = "external",
        deterministic: bool = true,
        tests: []const Case,
    };

    const Case = struct {
        tcId: u32,
        sk: []const u8 = "",
        message: []const u8 = "",
        context: []const u8 = "",
        signature: []const u8 = "",
    };
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();

    const prompt = try load(init.io, arena, "prompt");
    const expected = try load(init.io, arena, "expected");

    var passed: usize = 0;
    var failed: usize = 0;
    for (prompt.testGroups, expected.testGroups) |group, expected_group| {
        if (!mem.eql(u8, group.preHash, "pure") or !mem.eql(u8, group.signatureInterface, "external") or !group.deterministic) continue;

        std.debug.print("{s}: {} vectors\n", .{ group.parameterSet, group.tests.len });
        for (group.tests, expected_group.tests) |case, expected_case| {
            assert(case.tcId == expected_case.tcId);
            if (try check(arena, group.parameterSet, case, expected_case)) {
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

fn load(io: Io, arena: mem.Allocator, kind: []const u8) !Vectors {
    const path = try fmt.allocPrint(arena, "tmp/acvp/sigGen_{s}.json", .{kind});
    const json = try Io.Dir.cwd().readFileAlloc(io, path, arena, .unlimited);
    return std.json.parseFromSliceLeaky(Vectors, arena, json, .{ .ignore_unknown_fields = true });
}

fn check(arena: mem.Allocator, param_set: []const u8, case: Vectors.Case, expected: Vectors.Case) !bool {
    inline for (param_sets) |entry| {
        if (mem.eql(u8, param_set, entry[0])) {
            return checkSign(SlhDsa(entry[1]), arena, case, expected);
        }
    }
    return error.UnknownParameterSet;
}

fn checkSign(comptime S: type, arena: mem.Allocator, case: Vectors.Case, expected: Vectors.Case) !bool {
    var sk: S.SecretKey = undefined;
    _ = try fmt.hexToBytes(&sk.bytes, case.sk);

    const sig = try S.KeyPair.fromSecretKey(sk).signWithContext(try unhex(arena, case.message), null, try unhex(arena, case.context));
    return mem.eql(u8, &sig.bytes, try unhex(arena, expected.signature));
}

fn unhex(arena: mem.Allocator, hex: []const u8) ![]u8 {
    return fmt.hexToBytes(try arena.alloc(u8, hex.len / 2), hex);
}
