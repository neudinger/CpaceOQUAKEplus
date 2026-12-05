//! Secure randomness for freestanding Wasm through the host entropy import.

const std = @import("std");
const WasmEntropy = @This();

pub const init_single_threaded: WasmEntropy = .{};
const entropy_len = 32;
const vtable = table_blk: {
    var table = std.Io.failing.vtable.*;
    table.randomSecure = randomSecure;
    break :table_blk table;
};

pub fn io(_: *WasmEntropy) std.Io {
    return .{ .userdata = null, .vtable = &vtable };
}

pub fn deinit(_: *WasmEntropy) void {}

// The host fills exactly 32 bytes using Web Crypto and returns zero on success.
extern "host" fn entropy32(out: *[entropy_len]u8) i32;

fn randomSecure(_: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
    errdefer std.crypto.secureZero(u8, buffer);
    var remaining = buffer;
    while (remaining.len >= entropy_len) : (remaining = remaining[entropy_len..]) {
        if (entropy32(remaining[0..entropy_len]) != 0) return error.EntropyUnavailable;
    }
    if (remaining.len == 0) return;
    var tail: [entropy_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &tail);
    if (entropy32(&tail) != 0) return error.EntropyUnavailable;
    @memcpy(remaining, tail[0..remaining.len]);
}
