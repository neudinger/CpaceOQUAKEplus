//! Test-only packet substitution at the FlatBuffers example's delivery boundary.

const std = @import("std");
const testing = std.testing;

const PacketDelivery = struct {
    replacement: []const u8,
    count: usize = 0,
};

threadlocal var active_delivery: ?*PacketDelivery = null;

pub fn deliveredPacket(writer: *const std.Io.Writer) []const u8 {
    if (active_delivery) |delivery| {
        delivery.count += 1;
        if (delivery.count == 1) return delivery.replacement;
    }
    return writer.buffered();
}

/// Verify that the exchange returns InvalidFrame before the second delivery.
pub fn expectFirstPacketRejected(
    comptime entry: fn (std.process.Init) anyerror!void,
    replacement: []const u8,
) !void {
    try testing.expect(active_delivery == null);

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var environ_map = std.process.Environ.Map.init(testing.allocator);
    defer environ_map.deinit();

    var delivery: PacketDelivery = .{ .replacement = replacement };
    active_delivery = &delivery;
    defer active_delivery = null;

    const result = entry(.{
        .minimal = .{
            .args = .{ .vector = if (std.process.Args.Vector == void) {} else &.{} },
            .environ = .empty,
        },
        .arena = &arena,
        .gpa = testing.allocator,
        .io = testing.io,
        .environ_map = &environ_map,
        .preopens = .empty,
    });
    try testing.expectError(error.InvalidFrame, result);
    try testing.expectEqual(1, delivery.count);
}
