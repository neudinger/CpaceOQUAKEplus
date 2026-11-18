const std = @import("std");

pub fn Suite(comptime cpace_length: type) type {
    return struct {
        const writePrefix = cpace_length.writePrefix;

        test "CPace length prefixes are minimal at the three-byte boundary" {
            var buffer: [cpace_length.max_prefix_len]u8 = undefined;
            try std.testing.expectEqualSlices(u8, &.{ 0xff, 0x7f }, writePrefix(&buffer, 16_383));
            try std.testing.expectEqualSlices(u8, &.{ 0x80, 0x80, 0x01 }, writePrefix(&buffer, 16_384));
        }
    };
}
