//! Defines the Zig package and its tests.
//! test-reference adds an independent Python check of the Kemeleon arithmetic.

const std = @import("std");
const Module = std.Build.Module;
const Compile = std.Build.Step.Compile;
const LazyPath = std.Build.LazyPath;
const Step = std.Build.Step;
const module_name = "CpaceOQUAKEplus";
const reference_filters: []const []const u8 = &.{
    "padding interval covers",
    "sampler storage wipes",
    "padding selection matches",
    "padding subtraction propagates",
    "reduction handles q^n boundary",
    "secret polynomial inputs match the independent encoding fixture",
};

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
    library.addImport("flatzz", runtime);
    inline for (.{
        .{ .name = "protocol_schema", .path = "schemas/cpace_oquake_plus.fbs" },
        .{ .name = "handshake_schema", .path = "schemas/handshake_frame.fbs" },
    }) |schema| {
        const generate = builder.addRunArtifact(flatzz.artifact("flatzz"));
        generate.addArgs(&.{ "--zig", "--depfile" });
        _ = generate.addDepFileOutputArg2(schema.name ++ ".d", .{});
        generate.addFileArg(builder.path(schema.path));
        const source = generate.captureStdOut(.{ .basename = schema.name ++ ".zig" });
        library.addAnonymousImport(schema.name, .{
            .root_source_file = source,
            .imports = &.{.{ .name = "flatzz", .module = runtime }},
        });
    }

    const vectors = withProtocol(library, "tests/zig/test_draft04_vectors.zig");
    vectors.addImport("flatzz", runtime);
    const tests = builder.step("test", "Run tests");
    const unit = withProtocol(library, "tests/zig/unit.zig");
    library.addImport("test_suites", unit);
    const ref_step = builder.step(
        "test-reference",
        "Verify ML-BUA-sKEM with independent arithmetic",
    );
    inline for (.{
        .{ "test", unit, &.{}, .{tests} },
        .{ "ml-bua-skem-reference", unit, reference_filters, .{ref_step} },
        // Published draft-04 vectors exercise production scrypt and every message.
        .{ "draft04-vectors", vectors, &.{}, .{ tests, ref_step } },
    }) |suite| {
        const name, const root, const filters, const parents = suite;
        const run = builder.addRunArtifact(builder.addTest(.{
            .name = name,
            .root_module = root,
            .filters = filters,
        }));
        if (root == unit) run.setCwd(builder.path("."));
        inline for (parents) |step| step.dependOn(&run.step);
    }

    const source = "tests/zig/test_ml_bua_skem_cases.zig";
    const cases = addExe(library, "ml-bua-skem-reference-cases", source);
    const fixture = builder.path("tests/fixtures/ml_bua_skem-pqpake02-reconciled-v1.json");
    const reference = "tests/python/test_ml_bua_skem_reference.py";
    scriptTest(ref_step, &.{"python3"}, reference, .{ cases, fixture });
}

fn addExe(library: *Module, name: []const u8, source: []const u8) *Compile {
    const root = withProtocol(library, source);
    return library.owner.addExecutable(.{ .name = name, .root_module = root });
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

fn scriptTest(parent: *Step, argv: []const []const u8, source: []const u8, args: anytype) void {
    const builder = parent.owner;
    const run = builder.addSystemCommand(argv);
    run.addFileArg(builder.path(source));
    inline for (args) |arg| switch (@TypeOf(arg)) {
        LazyPath => run.addFileArg(arg),
        *Compile => run.addArtifactArg(arg),
        else => @compileError("expected a build path or artifact"),
    };
    parent.dependOn(&run.step);
}
