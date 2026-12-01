//! Artifact entry point. The binding generator imports the signatures separately.

const std = @import("std");
const abi = @import("c_abi.zig");
const client = @import("client_api.zig");
const server = @import("server_api.zig");

fn exportFunctions(comptime functions: anytype) void {
    inline for (std.meta.fieldNames(@TypeOf(functions))) |name| {
        const function, _ = @field(functions, name);
        @export(function, .{ .name = name });
    }
}

comptime {
    exportFunctions(client.functions);
    exportFunctions(server.functions);
    exportFunctions(abi.shared_functions);
}
