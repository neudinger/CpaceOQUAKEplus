//! Error sets for framing, registration, and the draft-04 handshake operations.

const std = @import("std");

pub const BufferTooSmall = error{BufferTooSmall};
pub const LengthTooLarge = error{LengthTooLarge};
pub const EncodeLengthValue = BufferTooSmall || LengthTooLarge;
pub const DecodeLengthValue = error{ TruncatedLength, LengthMismatch };
pub const EncodePublicContext = BufferTooSmall || error{ SidTooLong, IdentityTooLong };

pub const InvalidState = error{InvalidState};
pub const InvalidMessage = error{InvalidMessage};
pub const InvalidFrame = error{InvalidFrame};
pub const EncodeFrame = @import("flatzz").BuildError;
pub const ContextTooLong = std.crypto.errors.ContextTooLongError;
pub const SecureEntropy = std.Io.RandomSecureError;
const ContextMismatch = error{ContextMismatch};
const Authentication = error{AuthenticationError};

pub const IdentityElement = std.crypto.errors.IdentityElementError;
pub const NonCanonical = std.crypto.errors.NonCanonicalError;
/// ML-KEM uses implicit rejection for fixed-length ciphertexts.
pub const MlKemDecaps = error{};

pub const VerifierMaterial = EncodeLengthValue || std.crypto.pwhash.KdfError;
pub const VerifierRegistration = VerifierMaterial || SecureEntropy;

const CpaceInput = BufferTooSmall || InvalidMessage;
pub const CpaceStart = CpaceInput || SecureEntropy;
pub const CpaceFinish = CpaceInput || InvalidState || ContextMismatch;
pub const OquakeInit = ContextTooLong || SecureEntropy;
pub const OquakeRespond = OquakeInit || InvalidMessage || NonCanonical || LengthTooLarge;
pub const OquakeFinish = InvalidState || ContextMismatch || InvalidMessage || LengthTooLarge ||
    SecureEntropy;

pub const CpaceOquakeStart = ContextTooLong || CpaceStart || EncodeLengthValue;
pub const CpaceOquakeInitiatorFinish = CpaceFinish || OquakeRespond;

pub const Challenge = NonCanonical || IdentityElement || LengthTooLarge || SecureEntropy;
pub const RespondToChallenge = InvalidMessage || Authentication || LengthTooLarge;
pub const VerifyConfirmation = InvalidState || InvalidMessage || Authentication;

pub const OquakePlusInit = VerifierMaterial || OquakeInit;
pub const OquakePlusRespond = OquakeRespond || Challenge;
pub const OquakePlusFinish = OquakeFinish || RespondToChallenge;

pub const CpaceOquakePlusInit = VerifierMaterial || CpaceOquakeStart;
pub const ResponderContinue = OquakeFinish || Challenge;
pub const InitiatorFinish = InvalidState || RespondToChallenge;
