//! CPaceOQUAKE+ client ABI. All pointers refer to valid, disjoint caller storage.
//! Start each destination state at zero. Keep live states local and uncopied.
//! A successful View borrows packet storage. A null pointer signals failure.
//! Send the returned (ptr,len) before reusing the packet buffer.
//! Register/init borrow the workspace exclusively. Keep it off the thread stack.
//! Wipe registration bytes, abandoned states, passwords and keys after use.
const std = @import("std");
const protocol = @import("CpaceOQUAKEplus");
const abi = @import("c_abi.zig");

const EntropySource = abi.EntropySource;
const Initiator = protocol.peer.Initiator;
const InitState = abi.InitState;
const ContinueState = abi.ContinueState;
const FinishState = abi.FinishState;
const framing = protocol.handshake_frame;
const continuation_peer: Initiator = .{ .user_id = "", .server_id = "" };

pub const functions = .{
    .cpace_register = .{ &register, .{ "inputs", "salt", "out" } },
    .cpace_init = .{ &init, .{ "inputs", "login_start", "secret_context", "next", "out" } },
    .cpace_advance = .{ &advance, .{ "pending", "msg2", "next", "out" } },
    .cpace_finish = .{ &finish, .{ "pending", "msg4", "next", "out" } },
    .cpace_take_key = .{ &takeKey, .{ "state", "key" } },
};

fn register(args: *const Inputs, salt: *abi.Salt, out: *abi.PacketStorage) callconv(.c) View {
    const initiator = args.peer() orelse return .{};
    var source: EntropySource = .init_single_threaded;
    defer source.deinit();
    var pool = std.heap.FixedBufferAllocator.init(&args.workspace.bytes);
    defer erase(args.workspace);
    return View.result(initiator.step(&out.bytes, .{ .register = .{
        .io = source.io(),
        .allocator = pool.allocator(),
        .password = args.password.bytes(),
        .salt_out = &salt.bytes,
    } }));
}

fn init(
    args: *const Inputs,
    login_start: View,
    secret_context: View,
    next: *InitState,
    out: *abi.PacketStorage,
) callconv(.c) View {
    const initiator = args.peer() orelse return .{};
    if (login_start.len > framing.max_packet_len or
        secret_context.len > protocol.oquake.max_secret_context_len) return .{};
    const login = framing.decodeLoginStart(login_start.bytes(), initiator.server_id) catch return .{};
    var source: EntropySource = .init_single_threaded;
    defer source.deinit();
    var pool = std.heap.FixedBufferAllocator.init(&args.workspace.bytes);
    defer erase(args.workspace);
    return View.result(initiator.step(&out.bytes, .{ .init = .{
        .io = source.io(),
        .allocator = pool.allocator(),
        .password = args.password.bytes(),
        .salt = login.salt,
        .session_identifier = login.session_identifier,
        .secret_context = secret_context.bytes(),
        .state = next,
    } }));
}

fn advance(
    pending: *InitState,
    msg2: View,
    next: *ContinueState,
    out: *abi.PacketStorage,
) callconv(.c) View {
    var source: EntropySource = .init_single_threaded;
    defer source.deinit();
    return View.result(continuation_peer.step(&out.bytes, .{ .advance = .{
        .io = source.io(),
        .packet = msg2.bytes(),
        .pending = pending,
        .state = next,
    } }));
}

fn finish(
    pending: *ContinueState,
    msg4: View,
    next: *FinishState,
    out: *abi.PacketStorage,
) callconv(.c) View {
    return View.result(continuation_peer.step(&out.bytes, .{ .finish = .{
        .packet = msg4.bytes(),
        .pending = pending,
        .state = next,
    } }));
}

fn takeKey(state: *FinishState, key: *abi.Key) callconv(.c) bool {
    defer protocol.wipe(state);
    protocol.takeKey(state, &key.bytes) catch return false;
    return true;
}

pub const View = extern struct {
    ptr: ?[*]const u8 = null,
    len: usize = 0,

    fn bytes(self: View) []const u8 {
        return if (self.len == 0) "" else self.ptr.?[0..self.len];
    }

    fn result(value: anyerror![]const u8) View {
        const packet = value catch return .{};
        return .{ .ptr = packet.ptr, .len = packet.len };
    }
};

pub const Inputs = extern struct {
    user: View,
    server: View,
    password: View,
    workspace: *abi.WorkspaceStorage,

    fn peer(self: *const Inputs) ?Initiator {
        const limit = protocol.encoding.max_identity_len;
        if (self.user.len > limit or self.server.len > limit or
            self.password.len > std.math.maxInt(u16)) return null;
        return .{ .user_id = self.user.bytes(), .server_id = self.server.bytes() };
    }
};

fn erase(ptr: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(ptr));
}
