//! Layout shared by the C exports and the binding generator.

const std = @import("std");
const builtin = @import("builtin");
const protocol = @import("CpaceOQUAKEplus");
const framing = protocol.handshake_frame;

pub const EntropySource = if (builtin.target.cpu.arch == .wasm32 and
    builtin.target.os.tag == .freestanding) @import("wasm_entropy.zig") else std.Io.Threaded;

pub const shared_functions = .{
    .cpace_wipe = .{ &wipe, .{ "ptr", "len" } },
};

fn wipe(ptr: [*]u8, len: usize) callconv(.c) void {
    std.crypto.secureZero(u8, ptr[0..len]);
}

pub const InitState = protocol.InitState;
pub const ContinueState = protocol.InitiatorContinueState;
pub const FinishState = protocol.InitiatorFinishState;
pub const PacketStorage = extern struct {
    bytes: [framing.max_packet_len]u8 align(std.meta.alignment(framing.PacketOutput)),
};
pub const WorkspaceStorage = extern struct {
    bytes: [33 * 1024 * 1024]u8 align(16),
};
pub const Salt = extern struct { bytes: protocol.RegistrationSalt };
pub const Key = extern struct { bytes: protocol.SessionKey };

pub fn StateStorage(comptime State: type) type {
    return extern struct {
        @"opaque": [@sizeOf(State) / @sizeOf(u16)]u16,
    };
}

pub const constants = .{
    .CPACE_MAX_IDENTITY_LEN = protocol.encoding.max_identity_len,
    .CPACE_MAX_SECRET_CONTEXT_LEN = protocol.oquake.max_secret_context_len,
    .CPACE_PACKET_CAPACITY = @sizeOf(@FieldType(PacketStorage, "bytes")),
    .CPACE_PACKET_ALIGNMENT = @alignOf(PacketStorage),
    .CPACE_WORKSPACE_SIZE = @sizeOf(@FieldType(WorkspaceStorage, "bytes")),
    .CPACE_WORKSPACE_ALIGNMENT = @alignOf(WorkspaceStorage),
    .CPACE_REGISTRATION_SALT_SIZE = @sizeOf(Salt),
    .CPACE_SESSION_KEY_SIZE = @sizeOf(Key),
    .CPACE_INIT_STATE_SIZE = @sizeOf(InitState),
    .CPACE_CONTINUE_STATE_SIZE = @sizeOf(ContinueState),
    .CPACE_FINISH_STATE_SIZE = @sizeOf(FinishState),
};

comptime {
    // Pin the published layouts when compiling both the host generator and target exports.
    for (.{ InitState, ContinueState, FinishState }, .{ 600, 1698, 166 }) |State, size| {
        std.debug.assert(@sizeOf(State) == size and @alignOf(State) == 2);
        std.debug.assert(@sizeOf(StateStorage(State)) == size and @alignOf(StateStorage(State)) == 2);
    }
    std.debug.assert(constants.CPACE_PACKET_CAPACITY == 1744 and
        constants.CPACE_PACKET_ALIGNMENT == 8 and @alignOf(framing.PacketStorage) == 8);
    std.debug.assert(constants.CPACE_WORKSPACE_SIZE == 33 * 1024 * 1024 and
        constants.CPACE_WORKSPACE_ALIGNMENT == 16);
    std.debug.assert(constants.CPACE_REGISTRATION_SALT_SIZE == 32 and @alignOf(Salt) == 1);
    std.debug.assert(constants.CPACE_SESSION_KEY_SIZE == 32 and @alignOf(Key) == 1);
}
