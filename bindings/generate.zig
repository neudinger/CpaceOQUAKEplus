const std = @import("std");
const abi = @import("abi/c_abi.zig");
const client = @import("abi/client_api.zig");
const server = @import("abi/server_api.zig");

const records = .{
    .cpace_view = client.View,
    .cpace_packet = abi.PacketStorage,
    .cpace_workspace = abi.WorkspaceStorage,
    .cpace_inputs = client.Inputs,
    .cpace_salt = abi.Salt,
    .cpace_key = abi.Key,
    .cpace_init_state = abi.InitState,
    .cpace_continue_state = abi.ContinueState,
    .cpace_finish_state = abi.FinishState,
    .cpace_server_state = server.OpaqueState,
};

const header = renderHeader();
const wasm_runtime = definitions("export const {s} = {d};\n") ++ "\n" ++
    @embedFile("wasm-runtime.mjs.in");
const python_binding = definitions("{s} = {d}\n") ++ "\n" ++ @embedFile("cpace_oquake_plus.py.in");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 4) return error.InvalidArguments;
    const dir = std.Io.Dir.cwd();
    try dir.writeFile(init.io, .{ .sub_path = args[1], .data = header });
    try dir.writeFile(init.io, .{ .sub_path = args[2], .data = wasm_runtime });
    try dir.writeFile(init.io, .{ .sub_path = args[3], .data = python_binding });
}

fn definitions(comptime format: []const u8) []const u8 {
    var rendered: []const u8 = "";
    for (std.meta.fieldNames(@TypeOf(abi.constants))) |name| {
        rendered = rendered ++ std.fmt.comptimePrint(format, .{ name, @field(abi.constants, name) });
    }
    return rendered;
}

fn renderHeader() []const u8 {
    @setEvalBranchQuota(10000);
    var rendered: []const u8 = preamble ++ definitions("#define {s} {d}\n") ++ "\n" ++ prologue;
    for (std.meta.fieldNames(@TypeOf(records))) |name| {
        const Type = @field(records, name);
        const Layout = switch (Type) {
            abi.InitState, abi.ContinueState, abi.FinishState => abi.StateStorage(Type),
            else => Type,
        };
        if (@typeInfo(Layout) == .@"opaque") {
            rendered = rendered ++ "typedef struct " ++ name ++ " " ++ name ++ ";\n";
            continue;
        }
        const fields = @typeInfo(Layout).@"struct";
        rendered = rendered ++ "typedef struct {\n";
        for (fields.field_names, fields.field_types, fields.field_attrs) |field, Field, attrs| {
            const align_specifier = if (attrs.@"align") |alignment|
                std.fmt.comptimePrint("CPACE_ALIGNAS({d}) ", .{alignment})
            else
                "";
            const Element, const extent = switch (@typeInfo(Field)) {
                .array => |array| .{ array.child, std.fmt.comptimePrint("[{d}]", .{array.len}) },
                else => .{ Field, "" },
            };
            rendered = rendered ++ "    " ++ align_specifier ++ cType(Element) ++
                " " ++ field ++ extent ++ ";\n";
        }
        rendered = rendered ++ "} " ++ name ++ ";\n";
    }
    return rendered ++ "#undef CPACE_ALIGNAS\n\n" ++ ownership ++
        renderFunctions(client.functions) ++ renderFunctions(abi.shared_functions) ++
        "\n" ++ server_ownership ++ renderFunctions(server.functions) ++ "\n" ++ epilogue;
}

fn renderFunctions(comptime functions: anytype) []const u8 {
    var rendered: []const u8 = "";
    for (std.meta.fieldNames(@TypeOf(functions))) |name| {
        const function, const names = @field(functions, name);
        const signature = @typeInfo(std.meta.Child(@TypeOf(function))).@"fn";
        if (names.len != signature.param_types.len)
            @compileError("invalid C parameter names for " ++ name);
        rendered = rendered ++ cType(signature.return_type.?) ++ " " ++ name ++ "(";
        if (names.len == 0) rendered = rendered ++ "void";
        for (signature.param_types, 0..) |param, index| {
            if (index != 0) rendered = rendered ++ ", ";
            rendered = rendered ++ cType(param.?) ++ " " ++ names[index];
        }
        rendered = rendered ++ ");\n";
    }
    return rendered;
}

fn cType(comptime Type: type) []const u8 {
    switch (Type) {
        u8 => return "uint8_t",
        u16 => return "uint16_t",
        usize => return "size_t",
        bool => return "bool",
        void => return "void",
        ?[*]const u8 => return "const uint8_t *",
        [*]u8 => return "void *",
        else => {},
    }
    for (std.meta.fieldNames(@TypeOf(records))) |name| {
        const Record = @field(records, name);
        if (Type == Record) return name;
        if (Type == *Record) return name ++ " *";
        if (Type == *const Record) return "const " ++ name ++ " *";
    }
    @compileError("unsupported C declaration type " ++ @typeName(Type));
}

const preamble =
    \\#ifndef CPACE_OQUAKE_PLUS_H
    \\#define CPACE_OQUAKE_PLUS_H
    \\
    \\#include <stddef.h>
    \\#include <stdint.h>
    \\#include <stdbool.h>
    \\
    \\/* All sizes and alignments are in bytes. */
    \\
;

const prologue =
    \\#ifdef __cplusplus
    \\#define CPACE_ALIGNAS(n) alignas(n)
    \\extern "C" {
    \\#elif defined(_MSC_VER)
    \\#define CPACE_ALIGNAS(n) __declspec(align(n))
    \\#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L /* C11 */
    \\#define CPACE_ALIGNAS(n) _Alignas(n)
    \\#else
    \\#define CPACE_ALIGNAS(n) __attribute__((aligned(n)))
    \\#endif
    \\
    \\
;

const ownership =
    \\/* Pass valid, disjoint storage. Only an empty view may have a null pointer.
    \\ * Start each destination state at {0}; keep live states private and uncopied.
    \\ * Register and init borrow the workspace exclusively and wipe it after use.
    \\ * A packet call returns {NULL, 0} on failure. Send exactly the returned ptr
    \\ * and len before reusing out. The packet may start partway through out.
    \\ * Deliver registration over a secure channel. Init validates LoginStart
    \\ * against inputs->server. Pass {NULL, 0} for an empty secret_context.
    \\ * Advance and finish consume and wipe the pending state, including on failure.
    \\ * Take the key once. Wipe abandoned states, passwords, keys and registration
    \\ * storage after use. */
    \\
;

const server_ownership =
    \\/* Allocate cpace_server_size() zeroed bytes with cpace_server_alignment().
    \\ * Keep the state private and uncopied. Pass disjoint storage and use a null
    \\ * input pointer only with a zero length. Registration verifies both identities.
    \\ * Start resets any pending login and writes LoginStart. Respond and advance
    \\ * process msg1 and msg3 and reset the login on failure. Each of these three
    \\ * calls writes at the beginning of out and returns its length, or 0 on failure.
    \\ * Finish verifies msg5, discards the derived session key, and resets the login.
    \\ * Wipe the state with cpace_wipe before releasing its storage. */
    \\
;

const epilogue =
    \\#ifdef __cplusplus
    \\}
    \\#endif
    \\#endif
    \\
;
