//! Builds the draft-04 library, exchange examples, and protocol tests.
//! test-reference adds an independent Python check of the Kemeleon arithmetic.

const std = @import("std");
const Module = std.Build.Module;
const Compile = std.Build.Step.Compile;
const LazyPath = std.Build.LazyPath;
const Step = std.Build.Step;
const module_name = "CpaceOQUAKEplus";
const artifact_prefix = "cpace_oquake_plus";
const python_module = artifact_prefix ++ ".py";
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
    const flatzz = flatzzFor(.schema_tools, library);
    if (builder.graph.needed_lazy_dependencies.count() != 0) return;
    const wasm32 = builder.resolveTargetQuery(.{ .cpu_arch = .wasm32, .os_tag = .freestanding });
    const wasm = releaseRoot(library, wasm32);
    const host = releaseRoot(library, builder.graph.host);
    const runtime = flatzz.module("flatzz");
    const roots = [_]*Module{ library, wasm, host };
    const runtimes = [_]*Module{
        runtime,
        flatzzFor(.runtime, wasm).module("flatzz"),
        flatzzFor(.runtime, host).module("flatzz"),
    };
    for (roots, runtimes) |root, flatzz_runtime| root.addImport("flatzz", flatzz_runtime);
    inline for (.{
        .{ .name = "protocol_schema", .path = "schemas/cpace_oquake_plus.fbs" },
        .{ .name = "handshake_schema", .path = "schemas/handshake_frame.fbs" },
    }) |schema| {
        const generate = builder.addRunArtifact(flatzz.artifact("flatzz"));
        generate.addArgs(&.{ "--zig", "--depfile" });
        _ = generate.addDepFileOutputArg2(schema.name ++ ".d", .{});
        generate.addFileArg(builder.path(schema.path));
        const source = generate.captureStdOut(.{ .basename = schema.name ++ ".zig" });
        for (roots, runtimes) |root, flatzz_runtime| root.addAnonymousImport(schema.name, .{
            .root_source_file = source,
            .imports = &.{.{ .name = "flatzz", .module = flatzz_runtime }},
        });
    }

    const native_peer = addExe(library, "ffi-peer-test", "tests/zig/wasm_peer.zig");
    const generator = addExe(host, "generate-bindings", "bindings/generate.zig");
    const generate = builder.addRunArtifact(generator);
    const header = generate.addOutputFileArg(artifact_prefix ++ ".h");
    const runtime_js = generate.addOutputFileArg("wasm-runtime.mjs");
    const python = generate.addOutputFileArg(python_module);
    addNativeBinding(library, native_peer, header, python);
    addWasmBindings(wasm, native_peer, runtime_js);

    const framed = addExe(library, artifact_prefix ++ "_flatbuffer_exchange", "examples/zig/flatbuffer_exchange.zig");
    const vectors = withProtocol(library, "tests/zig/test_draft04_vectors.zig");
    const packets = builder.createModule(.{
        .root_source_file = builder.path("tests/zig/test_packets.zig"),
    });
    for ([_]*Module{ framed.root_module, vectors }) |root| {
        root.addImport("flatzz", runtime);
        root.addImport("test_packets", packets);
    }
    vectors.addImport("flatbuffer_exchange", framed.root_module);

    const tests = builder.step("test", "Run tests");
    const raw = addExe(library, artifact_prefix ++ "_raw_exchange", "examples/zig/raw_exchange.zig");
    const peer = addExe(library, artifact_prefix ++ "_peer_exchange", "examples/zig/peer_exchange.zig");
    inline for (.{
        .{ raw, builder.step("run", "Run the draft-04 exchange") },
        .{ framed, builder.step("run-flatbuffer", "Run the exchange over FlatBuffers") },
        .{ peer, builder.step("run-peers", "Register once and run two logins") },
    }) |entry| {
        const example, const step = entry;
        builder.installArtifact(example);
        const run = builder.addRunArtifact(example);
        run.addPassthruArgs();
        step.dependOn(&run.step);
        step.dependOn(builder.getInstallStep());
        tests.dependOn(&run.step);
    }

    // Unit tests call private code through compile-time hooks in the library.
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

fn releaseRoot(library: *Module, target: std.Build.ResolvedTarget) *Module {
    return library.owner.createModule(.{
        .root_source_file = library.root_source_file,
        .target = target,
        .optimize = .ReleaseSafe,
    });
}

fn addExe(library: *Module, name: []const u8, source: []const u8) *Compile {
    const root = withProtocol(library, source);
    return library.owner.addExecutable(.{ .name = name, .root_module = root });
}

fn flatzzFor(comptime mode: enum { schema_tools, runtime }, root: *Module) *std.Build.Dependency {
    return root.owner.dependency("flatzz", .{
        .target = root.resolved_target.?,
        .optimize = root.optimize.?,
        .@"schema-tools" = mode == .schema_tools,
    });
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

fn abiRoot(library: *Module, roles: struct { client: bool, server: bool }) *Module {
    const root = withProtocol(library, "bindings/abi/c_exports.zig");
    const options = library.owner.addOptions();
    options.addOption(bool, "client", roles.client);
    options.addOption(bool, "server", roles.server);
    root.addOptions("build_options", options);
    return root;
}

fn addNativeBinding(library: *Module, peer: *Compile, header: LazyPath, python: LazyPath) void {
    const builder = library.owner;
    const artifact = builder.addLibrary(.{
        .name = artifact_prefix,
        .root_module = abiRoot(library, .{ .client = true, .server = true }),
        .linkage = .dynamic,
    });
    artifact.root_module.link_libc = true;
    artifact.installHeader(header, artifact_prefix ++ ".h");
    const install = builder.step("c-api", "Install native C and Python bindings");
    install.dependOn(&builder.addInstallArtifact(artifact, .{}).step);
    install.dependOn(&builder.addInstallFile(python, "python/" ++ python_module).step);

    const tests = builder.step("test-c-api", "Test the native API from C and Python");
    const python_cmd = &.{ "python3", "-B" };
    scriptTest(tests, python_cmd, "tests/python/test_c_api.py", .{ artifact, peer });
    scriptTest(tests, python_cmd, "tests/python/test_python_peer.py", .{ python, artifact, peer });
    const smoke = builder.createModule(.{
        .target = library.resolved_target,
        .optimize = library.optimize,
    });
    smoke.addCSourceFile(.{
        .file = builder.path("tests/c/test_c_api.c"),
        .flags = &.{ "-std=c99", "-Wall", "-Wextra", "-Werror" },
    });
    smoke.linkLibrary(artifact);
    const smoke_test = builder.addExecutable(.{ .name = "c-api-test", .root_module = smoke });
    tests.dependOn(&builder.addRunArtifact(smoke_test).step);
}

fn addWasm(library: *Module, comptime role: enum { client, server }, js_files: []const *Step) *Compile {
    const builder = library.owner;
    const target = @tagName(role);
    const name = artifact_prefix ++ "_" ++ target;
    const root = abiRoot(library, .{ .client = role == .client, .server = role == .server });
    const artifact = builder.addExecutable(.{ .name = name, .root_module = root });
    root.strip = true;
    const client = .{
        "cpace_register", "cpace_init", "cpace_advance", "cpace_finish", "cpace_take_key",
    };
    const server = .{
        "cpace_server_size",   "cpace_server_alignment", "cpace_server_register",
        "cpace_server_start",  "cpace_server_respond",   "cpace_server_advance",
        "cpace_server_finish",
    };
    root.export_symbol_names = &(switch (role) {
        .client => client,
        .server => server,
    } ++ .{"cpace_wipe"});
    artifact.entry = .disabled;
    artifact.export_memory = true;
    artifact.stack_size = 1024 * 1024;
    artifact.max_memory = 40 * 1024 * 1024;

    const install = builder.step("wasm-" ++ target, "Install the Wasm " ++ target ++ " bindings");
    install.dependOn(&builder.addInstallArtifact(artifact, .{
        .dest_dir = .{ .override = .{ .custom = "wasm" } },
    }).step);
    for (js_files) |file| install.dependOn(file);
    return artifact;
}

fn addWasmBindings(library: *Module, native_peer: *Compile, runtime: LazyPath) void {
    const builder = library.owner;
    const js_dir = artifact_prefix ++ "/";
    const shared = &builder.addInstallFile(runtime, "wasm/" ++ js_dir ++ "wasm-runtime.mjs").step;
    // Node resolves ./wasm-runtime.mjs relative to each wrapper.
    const stage = builder.addWriteFiles();
    _ = stage.addCopyFile(runtime, js_dir ++ "wasm-runtime.mjs");
    const client_js = builder.path("bindings/client.mjs");
    const server_js = builder.path("bindings/server.mjs");
    const client_install = &builder.addInstallFile(client_js, "wasm/" ++ js_dir ++ "client.mjs").step;
    const server_install = &builder.addInstallFile(server_js, "wasm/" ++ js_dir ++ "server.mjs").step;
    const client = addWasm(library, .client, &.{ shared, client_install });
    const server = addWasm(library, .server, &.{ shared, server_install });

    const test_client = stage.addCopyFile(client_js, js_dir ++ "client.mjs");
    const test_server = stage.addCopyFile(server_js, js_dir ++ "server.mjs");
    const tests = builder.step("test-wasm", "Test Wasm roles and native server interoperability");
    scriptTest(tests, &.{"node"}, "tests/javascript/test_wasm.mjs", .{
        test_client, client, native_peer,
    });
    scriptTest(tests, &.{"node"}, "tests/javascript/test_wasm_roles.mjs", .{
        test_client, test_server, client, server,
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
