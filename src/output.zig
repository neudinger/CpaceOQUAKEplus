const std = @import("std");
const wipe = @import("wipe.zig").wipe;

/// A literal null returns owned state. A mutable pointer selects in-place output.
pub fn Result(comptime State: type, comptime Target: type) type {
    if (Target == @TypeOf(null)) return State;

    const info = @typeInfo(Target);
    if (info != .pointer or info.pointer.size != .one or info.pointer.child != State or
        info.pointer.attrs.@"const" or info.pointer.attrs.@"volatile")
        @compileError("expected null or a mutable pointer to " ++ @typeName(State));
    return void;
}

/// The initialization mode applies only to owned storage. A caller's destination is borrowed.
pub inline fn localOrTarget(
    comptime State: type,
    target: anytype,
    comptime initialization: enum { zeroed, uninitialized },
) if (@TypeOf(target) == @TypeOf(null)) State else *State {
    if (@TypeOf(target) != @TypeOf(null)) return target;
    return switch (initialization) {
        .zeroed => std.mem.zeroes(State),
        .uninitialized => undefined,
    };
}

/// Takes the address of a localOrTarget binding. Pointer-valued bindings borrow caller storage.
pub inline fn wipeOwned(slot: anytype) void {
    switch (@typeInfo(@TypeOf(slot.*))) {
        .pointer => {},
        .array => std.crypto.secureZero(u8, slot),
        else => wipe(slot),
    }
}

/// Returns the owned value, or void for a result written into caller storage.
pub inline fn finish(
    slot: anytype,
) if (@typeInfo(@TypeOf(slot.*)) == .pointer) void else @TypeOf(slot.*) {
    if (@typeInfo(@TypeOf(slot.*)) != .pointer) return slot.*;
}
