const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("zig_slh_dsa", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "zig_slh_dsa",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zig_slh_dsa", .module = mod }},
        }),
    });
    b.installArtifact(exe);
    b.step("run", "Run the demo").dependOn(&b.addRunArtifact(exe).step);

    const tests = b.addTest(.{ .root_module = mod });
    b.step("test", "Run the unit tests").dependOn(&b.addRunArtifact(tests).step);

    const acvp = b.addExecutable(.{
        .name = "test_acvp",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/test_acvp.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_sig_gen = b.addRunArtifact(acvp);
    run_sig_gen.addArg("sigGen");
    run_sig_gen.addPassthruArgs();
    b.step("test-acvp", "Run the NIST ACVP sigGen vectors").dependOn(&run_sig_gen.step);

    const run_sig_ver = b.addRunArtifact(acvp);
    run_sig_ver.addArg("sigVer");
    run_sig_ver.addPassthruArgs();
    b.step("test-sigver", "Run the NIST ACVP sigVer vectors").dependOn(&run_sig_ver.step);

    const benchmark = b.addExecutable(.{
        .name = "benchmark",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tmp/benchmark.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zig_slh_dsa", .module = mod }},
        }),
    });
    const run_benchmark = b.addRunArtifact(benchmark);
    run_benchmark.addPassthruArgs();
    b.step("benchmark", "Benchmark all the parameter sets").dependOn(&run_benchmark.step);
}
