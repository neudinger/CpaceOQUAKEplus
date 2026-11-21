const protocol = @import("CpaceOQUAKEplus");

pub const cpace_length = @import("test_cpace_length.zig");
pub const ml_bua_skem = @import("test_ml_bua_skem.zig");
pub const verifiers = @import("test_verifiers.zig");

comptime {
    _ = @import("test_encoding.zig");
    _ = @import("test_length_value.zig");
    // Analyze the modules that register suites exercising private declarations.
    _ = protocol;
    _ = protocol.ml_bua_skem;
    _ = protocol.verifiers;
}
