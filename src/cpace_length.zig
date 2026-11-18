//! Minimal ULEB128 length prefixes for CPace hashing and lv_cat.
//! https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-cpace-21#appendix-A.1.1

const std = @import("std");

pub const max_prefix_len = (@bitSizeOf(usize) + 6) / 7;

pub fn prefixLen(length: usize) usize {
    const significant_bits = @bitSizeOf(usize) - @as(usize, @clz(length));
    return @max(1, (significant_bits + 6) / 7);
}

/// Returns the prefix in caller storage, which must fit prefixLen(length) bytes.
pub fn writePrefix(output: []u8, length: usize) []const u8 {
    const prefix = output[0..prefixLen(length)];
    std.leb.writeUnsignedExtended(prefix, length);
    return prefix;
}

comptime {
    if (@import("builtin").is_test) _ = @import("test_suites").cpace_length.Suite(@This());
}
