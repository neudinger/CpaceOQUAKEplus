const std = @import("std");

/// Erases the complete caller-owned Flatzz state, including padding.
pub fn wipe(state: anytype) void {
    const pointer = @typeInfo(@TypeOf(state)).pointer;
    const State = pointer.child;
    if (pointer.size != .one or pointer.attrs.@"const" or @typeInfo(State) != .@"struct" or
        !@hasDecl(State, "Layout") or State.Layout.Value != State)
        @compileError("wipe requires a mutable pointer to a native Flatzz state");
    std.crypto.secureZero(u8, std.mem.asBytes(state));
}
