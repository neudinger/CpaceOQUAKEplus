//! Error sets for draft-04 encoding and cryptographic primitives.

pub const BufferTooSmall = error{BufferTooSmall};
pub const LengthTooLarge = error{LengthTooLarge};
pub const EncodeLengthValue = BufferTooSmall || LengthTooLarge;
pub const DecodeLengthValue = error{ TruncatedLength, LengthMismatch };
pub const EncodePublicContext = BufferTooSmall || error{ SidTooLong, IdentityTooLong };
