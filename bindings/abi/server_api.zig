//! CPaceOQUAKE+ responder ABI for PQPAKE draft-04 §§8.1.1.2 and 8.3.
//! The caller owns disjoint storage for the initially zeroed state and packets.
//! One state retains one registration and one login. Wipe it when closing the peer.

const std = @import("std");
const protocol = @import("CpaceOQUAKEplus");
const abi = @import("c_abi.zig");

const encoding = protocol.encoding;
const framing = protocol.handshake_frame;
const EntropySource = abi.EntropySource;
const PacketStorage = abi.PacketStorage;
const responder: protocol.peer.Responder = .{};

pub const functions = .{
    .cpace_server_size = .{ &stateSize, .{} },
    .cpace_server_alignment = .{ &stateAlignment, .{} },
    .cpace_server_register = .{ &register, .{ "state", "record", "record_len", "user", "user_len", "server", "server_len" } },
    .cpace_server_start = .{ &start, .{ "state", "out" } },
    .cpace_server_respond = .{ &respond, .{ "state", "msg1", "msg1_len", "secret_context", "secret_context_len", "out" } },
    .cpace_server_advance = .{ &advance, .{ "state", "msg3", "msg3_len", "out" } },
    .cpace_server_finish = .{ &finish, .{ "state", "msg5", "msg5_len" } },
};

fn stateSize() callconv(.c) usize {
    return @sizeOf(ServerState);
}

fn stateAlignment() callconv(.c) usize {
    return @alignOf(ServerState);
}

fn register(
    opaque_state: *OpaqueState,
    record_ptr: ?[*]const u8,
    record_len: usize,
    user_ptr: ?[*]const u8,
    user_len: usize,
    server_ptr: ?[*]const u8,
    server_len: usize,
) callconv(.c) bool {
    const state = ServerState.fromOpaque(opaque_state);
    if (state.phase != .unregistered) {
        state.clearPending();
        return false;
    }
    const user = inputBytes(user_ptr, user_len, encoding.max_identity_len) orelse return false;
    const server = inputBytes(server_ptr, server_len, encoding.max_identity_len) orelse return false;
    if (record_len != protocol.verifiers.min_encoded_len + user.len + server.len) return false;
    const packet = (record_ptr orelse return false)[0..record_len];

    // Compare the canonical empty-SID contexts to bind the registration to both IDs.
    var expected_storage: encoding.PublicContextStorage = undefined;
    const expected = encoding.encodePublicContext(&expected_storage, "", user, server) catch return false;
    var received_storage: encoding.PublicContextStorage = undefined;
    defer if (state.phase == .unregistered) protocol.wipe(&state.record);
    const received = responder.step(packet, .{ .register = .{
        .record = &state.record,
        .context_storage = &received_storage,
    } }) catch return false;
    if (!std.mem.eql(u8, expected, received)) return false;

    @memcpy(state.user[0..user.len], user);
    @memcpy(state.server[0..server.len], server);
    state.user_len = user.len;
    state.server_len = server.len;
    state.phase = .registered;
    return true;
}

fn start(opaque_state: *OpaqueState, output: *PacketStorage) callconv(.c) usize {
    const state = ServerState.fromOpaque(opaque_state);
    if (state.phase == .unregistered) return 0;
    state.clearPending();

    var entropy: EntropySource = .init_single_threaded;
    defer entropy.deinit();
    var sid: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &sid);
    entropy.io().randomSecure(&sid) catch return 0;
    const server = state.server[0..state.server_len];
    const login_start: protocol.LoginStart = .{
        .salt = &state.record.salt,
        .session_identifier = &sid,
        .server_identifier = server,
    };
    const packet = login_start.serialize(&output.bytes, .{}) catch return 0;
    const context = encoding.encodePublicContext(
        &state.pending.public_context,
        &sid,
        state.user[0..state.user_len],
        server,
    ) catch return 0;

    state.pending.public_context_len = context.len;
    state.phase = .awaiting_msg1;
    return writePacket(output, packet);
}

fn respond(
    opaque_state: *OpaqueState,
    msg1_ptr: ?[*]const u8,
    msg1_len: usize,
    secret_context_ptr: ?[*]const u8,
    secret_context_len: usize,
    output: *PacketStorage,
) callconv(.c) usize {
    const state = ServerState.fromOpaque(opaque_state);
    var advanced = false;
    defer if (!advanced) state.clearPending();
    if (state.phase != .awaiting_msg1) return 0;
    const msg1 = inputBytes(msg1_ptr, msg1_len, framing.max_packet_len) orelse return 0;
    const secret_context = inputBytes(
        secret_context_ptr,
        secret_context_len,
        protocol.oquake.max_secret_context_len,
    ) orelse return 0;

    var entropy: EntropySource = .init_single_threaded;
    defer entropy.deinit();
    const pending = &state.pending;
    const packet = responder.step(msg1, .{ .respond = .{
        .io = entropy.io(),
        .output = &output.bytes,
        .record = &state.record,
        .context = pending.public_context[0..pending.public_context_len],
        .secret_context = secret_context,
        .state = &pending.response,
    } }) catch return 0;
    std.crypto.secureZero(u8, &pending.public_context);
    pending.public_context_len = 0;
    state.phase = .awaiting_msg3;
    advanced = true;
    return writePacket(output, packet);
}

fn advance(
    opaque_state: *OpaqueState,
    msg3_ptr: ?[*]const u8,
    msg3_len: usize,
    output: *PacketStorage,
) callconv(.c) usize {
    const state = ServerState.fromOpaque(opaque_state);
    var advanced = false;
    defer if (!advanced) state.clearPending();
    if (state.phase != .awaiting_msg3) return 0;
    const msg3 = inputBytes(msg3_ptr, msg3_len, framing.max_packet_len) orelse return 0;

    var entropy: EntropySource = .init_single_threaded;
    defer entropy.deinit();
    const packet = responder.step(msg3, .{ .advance = .{
        .io = entropy.io(),
        .output = &output.bytes,
        .record = &state.record,
        .pending = &state.pending.response,
        .state = &state.pending.continuation,
    } }) catch return 0;
    state.phase = .awaiting_msg5;
    advanced = true;
    return writePacket(output, packet);
}

fn finish(opaque_state: *OpaqueState, msg5_ptr: ?[*]const u8, msg5_len: usize) callconv(.c) bool {
    const state = ServerState.fromOpaque(opaque_state);
    defer state.clearPending();
    if (state.phase != .awaiting_msg5) return false;
    const msg5 = inputBytes(msg5_ptr, msg5_len, framing.max_packet_len) orelse return false;
    var finish_state = std.mem.zeroes(protocol.ResponderFinishState);
    defer protocol.wipe(&finish_state);
    _ = responder.step(msg5, .{ .finish = .{
        .pending = &state.pending.continuation,
        .state = &finish_state,
    } }) catch return false;
    return true;
}

pub const OpaqueState = opaque {};

const Phase = enum(u8) {
    unregistered = 0,
    registered,
    awaiting_msg1,
    awaiting_msg3,
    awaiting_msg5,
};

const PendingLogin = struct {
    public_context: encoding.PublicContextStorage,
    public_context_len: usize,
    response: protocol.RespondState,
    continuation: protocol.ResponderContinueState,
};

const ServerState = struct {
    phase: Phase,
    record: protocol.RegistrationState,
    user: [encoding.max_identity_len]u8,
    server: [encoding.max_identity_len]u8,
    user_len: usize,
    server_len: usize,
    pending: PendingLogin,

    fn fromOpaque(state: *OpaqueState) *ServerState {
        return @ptrCast(@alignCast(state));
    }

    fn clearPending(self: *ServerState) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&self.pending));
        if (self.phase != .unregistered) self.phase = .registered;
    }
};

comptime {
    // Wasm callers can place the state at the start of a new memory page.
    std.debug.assert((64 * 1024) % @alignOf(ServerState) == 0);
}

fn inputBytes(ptr: ?[*]const u8, len: usize, limit: usize) ?[]const u8 {
    if (len > limit) return null;
    if (len == 0) return "";
    return (ptr orelse return null)[0..len];
}

fn writePacket(output: *PacketStorage, packet: []const u8) usize {
    // FlatBuffers builds back to front. The packet can overlap the output prefix.
    @memmove(output.bytes[0..packet.len], packet);
    return packet.len;
}
