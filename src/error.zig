//! Error sets for draft-04 encoding and cryptographic primitives.

const std = @import("std");

pub const BufferTooSmall = error{BufferTooSmall};
pub const LengthTooLarge = error{LengthTooLarge};
pub const EncodeLengthValue = BufferTooSmall || LengthTooLarge;
pub const DecodeLengthValue = error{ TruncatedLength, LengthMismatch };
pub const EncodePublicContext = BufferTooSmall || error{ SidTooLong, IdentityTooLong };

pub const SecureEntropy = std.Io.RandomSecureError;

pub const NonCanonical = std.crypto.errors.NonCanonicalError;
/// ML-KEM uses implicit rejection for fixed-length ciphertexts.
pub const MlKemDecaps = error{};
