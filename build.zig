//! Defines the Zig package and its tests.

const std = @import("std");
const Module = std.Build.Module;
const module_name = "CpaceOQUAKEplus";

pub fn build(builder: *std.Build) void {
    const library = builder.addModule(module_name, .{
        .root_source_file = builder.path("src/root.zig"),
        .target = builder.standardTargetOptions(.{}),
        .optimize = builder.standardOptimizeOption(.{}),
    });

    const flatzz = builder.dependency("flatzz", .{
        .target = library.resolved_target.?,
        .optimize = library.optimize.?,
        .@"schema-tools" = true,
    });
    if (builder.graph.needed_lazy_dependencies.count() != 0) return;
    const runtime = flatzz.module("flatzz");
    const generate = builder.addRunArtifact(flatzz.artifact("flatzz"));
    generate.addArgs(&.{ "--zig", "--depfile" });
    _ = generate.addDepFileOutputArg2("protocol_schema.d", .{});
    generate.addFileArg(builder.path("schemas/cpace_oquake_plus.fbs"));
    const source = generate.captureStdOut(.{ .basename = "protocol_schema.zig" });
    library.addAnonymousImport("protocol_schema", .{
        .root_source_file = source,
        .imports = &.{.{ .name = "flatzz", .module = runtime }},
    });

    const tests = builder.step("test", "Run tests");
    const unit = withProtocol(library, "tests/zig/unit.zig");
    library.addImport("test_suites", unit);
    const run = builder.addRunArtifact(builder.addTest(.{
        .name = "test",
        .root_module = unit,
    }));
    tests.dependOn(&run.step);
}

fn withProtocol(library: *Module, source: []const u8) *Module {
    const builder = library.owner;
    return builder.createModule(.{
        .root_source_file = builder.path(source),
        .target = library.resolved_target,
        .optimize = library.optimize,
        .imports = &.{.{ .name = module_name, .module = library }},
    });
}
