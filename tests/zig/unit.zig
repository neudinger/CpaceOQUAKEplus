const protocol = @import("CpaceOQUAKEplus");

pub const cpace = @import("test_cpace.zig");
pub const cpace_length = @import("test_cpace_length.zig");
pub const cpace_oquake_plus = @import("test_cpace_oquake_plus.zig");
pub const ml_bua_skem = @import("test_ml_bua_skem.zig");
pub const oquake = @import("test_oquake.zig");
pub const oquake_plus = @import("test_oquake_plus.zig");
pub const verifiers = @import("test_verifiers.zig");

comptime {
    _ = @import("test_cpace_oquake.zig");
    _ = @import("test_encoding.zig");
    _ = @import("test_length_value.zig");
    // Analyze the modules that register suites exercising private declarations.
    _ = protocol;
    _ = protocol.cpace;
    _ = protocol.ml_bua_skem;
    _ = protocol.oquake;
    _ = protocol.oquake_plus;
    _ = protocol.verifiers;
}
