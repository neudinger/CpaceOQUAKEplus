const protocol = @import("CpaceOQUAKEplus");

pub const cpace_length = @import("test_cpace_length.zig");

comptime {
    _ = @import("test_encoding.zig");
    _ = @import("test_length_value.zig");
    // Analyze the modules that register suites exercising private declarations.
    _ = protocol;
}
