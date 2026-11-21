#!/usr/bin/env python3
"""Independent big-integer check for per-polynomial Kemeleon.

Python implements the per-polynomial Kemeleon arithmetic independently. The Zig
oracle supplies deterministic ML-KEM results, so no large duplicate fixture
set or second ML-KEM implementation is needed.

PQPAKE-04 Section 4.2.1: https://datatracker.ietf.org/doc/html/draft-vos-cfrg-pqpake-04#section-4.2.1
Kemeleon-02 Section 4.1: https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-kemeleon-02#section-4.1
"""

import json
import subprocess
import sys
from hashlib import shake_256
from pathlib import Path
from fractions import Fraction


Q, N, K = 3329, 256, 4
T_LEN = 1536
POLY_LEN, UT_LEN, VECTOR_BITS = 391, 1564, 3128
Q_TO_N = Q**N
MAX_VECTOR = (1 << VECTOR_BITS) - 1
PADDING_DOMAIN = b"ML-BUA-sKEM1024/Kemeleon.EncodeEk/padding"
DIFFERENTIAL_DOMAIN = b"pqpake03/ml-bua-skem/differential-key-seed"


def parse_polynomials(encoded_t):
    if len(encoded_t) != T_LEN:
        raise ValueError("invalid ML-KEM t length")
    result = []
    for start in range(0, T_LEN, T_LEN // K):
        coefficients = []
        polynomial = encoded_t[start : start + T_LEN // K]
        for offset in range(0, len(polynomial), 3):
            b0, b1, b2 = polynomial[offset : offset + 3]
            c0, c1 = b0 | (b1 & 15) << 8, b1 >> 4 | b2 << 4
            if c0 >= Q or c1 >= Q:
                raise ValueError("non-canonical ML-KEM coefficient")
            coefficients.extend((c0, c1))
        result.append(coefficients)
    return result


def serialize_polynomials(polynomials):
    encoded = bytearray()
    for coefficients in polynomials:
        for offset in range(0, N, 2):
            c0, c1 = coefficients[offset : offset + 2]
            encoded.extend((c0 & 255, c0 >> 8 | (c1 & 15) << 4, c1 >> 4))
    return bytes(encoded)


def vector_integer(coefficients):
    return sum(coefficient * Q**index for index, coefficient in enumerate(coefficients))


def decode_integer(value):
    value %= Q_TO_N
    coefficients = []
    for _ in range(N):
        value, coefficient = divmod(value, Q)
        coefficients.append(coefficient)
    return coefficients


def encode_public_key(ml_kem_public_key, key_seed):
    encoded = bytearray()
    polynomials = parse_polynomials(ml_kem_public_key[:T_LEN])
    for index, coefficients in enumerate(polynomials):
        value = vector_integer(coefficients)
        maximum_padding = (MAX_VECTOR - value) // Q_TO_N
        sample = int.from_bytes(
            shake_256(PADDING_DOMAIN + key_seed + bytes([index])).digest(72), "little"
        )
        integer = value + sample % (maximum_padding + 1) * Q_TO_N
        encoded.extend(integer.to_bytes(POLY_LEN, "little"))
    return bytes(encoded) + ml_kem_public_key[T_LEN:]


def decode_public_key(ml_bua_public_key):
    polynomials = []
    for index in range(K):
        encoded = int.from_bytes(
            ml_bua_public_key[index * POLY_LEN:(index + 1) * POLY_LEN], "little"
        )
        polynomials.append(decode_integer(encoded))
    return serialize_polynomials(polynomials) + ml_bua_public_key[UT_LEN:]


def read_oracle(path):
    cases = []
    for line in subprocess.check_output([path], text=True).splitlines():
        fields = line.split()
        expected_fields = 10 if fields[0] == "F" else 6
        if len(fields) != expected_fields:
            raise ValueError("invalid Zig oracle record")
        cases.append((fields[0], int(fields[1]), *map(bytes.fromhex, fields[2:])))
    return cases


def check_boundaries():
    quotient, remainder = divmod(MAX_VECTOR, Q_TO_N)
    sample_space = 1 << 576
    # Production accepts a prefix divisible by either interval size.
    common_multiple = quotient * (quotient + 1)
    cutoff = sample_space - sample_space % common_multiple
    assert 0 < cutoff < sample_space
    assert cutoff + common_multiple > sample_space
    assert (sample_space - cutoff) * (1 << 310) < sample_space

    # The unconditioned inputs used by deterministic fixtures retain their bias.
    sampling_distances = []
    for modulus in (quotient, quotient + 1):
        assert cutoff % modulus == 0
        residue = sample_space % modulus
        distance = Fraction(residue * (modulus - residue), modulus * sample_space)
        assert distance < Fraction(1, 1 << 447)
        sampling_distances.append(distance)
    # Exact per-polynomial encoding bias, assuming uniform input coefficients.
    byte_space = 1 << VECTOR_BITS
    residue = byte_space % Q_TO_N
    encoding_distance = Fraction(residue * (Q_TO_N - residue), Q_TO_N * byte_space)
    # Four independent polynomial encodings satisfy the draft's 2^-128 target.
    assert K * encoding_distance < Fraction(1, 1 << 132)
    combined_bound = K * (encoding_distance + max(sampling_distances))
    assert combined_bound < Fraction(1, 1 << 132)
    # The referenced pseudocode's inclusive 2^B endpoint cannot fit 391 bytes.
    assert residue + ((byte_space - residue) // Q_TO_N) * Q_TO_N == byte_space
    assert residue + ((MAX_VECTOR - residue) // Q_TO_N) * Q_TO_N <= MAX_VECTOR
    assert (MAX_VECTOR - 0) // Q_TO_N == quotient
    assert (MAX_VECTOR - remainder) // Q_TO_N == quotient
    assert (MAX_VECTOR - remainder - 1) // Q_TO_N == quotient - 1
    for value in (0, Q_TO_N - 1):
        padding = (MAX_VECTOR - value) // Q_TO_N
        assert value + padding * Q_TO_N <= MAX_VECTOR
        assert value + (padding + 1) * Q_TO_N > MAX_VECTOR
    for value, expected in (
        (0, 0),
        (Q_TO_N - 1, Q_TO_N - 1),
        (Q_TO_N, 0),
        (Q_TO_N + 1, 1),
        (MAX_VECTOR, MAX_VECTOR % Q_TO_N),
    ):
        assert vector_integer(decode_integer(value)) == expected


def verify(oracle_path, vector_path):
    document = json.loads(Path(vector_path).read_text())
    metadata = {
        "schema": "cpaceoquakeplus.ml-bua-skem.reference-vectors",
        "schema_version": 1,
        "record_version": 1,
        "profile_id": 1,
        "profile": "pqpake02-reconciled-v1",
        "status": "private-profile-arithmetic-vectors",
    }
    for field, expected in metadata.items():
        if document.get(field) != expected:
            raise ValueError(f"invalid {field}")
    vectors = document["vectors"]
    if len(vectors) != 4:
        raise ValueError("expected four full vectors")

    cases = read_oracle(oracle_path)
    expected_ids = {("F", index) for index in range(4)} | {
        ("D", index) for index in range(100)
    }
    case_ids = {(kind, index) for kind, index, *_ in cases}
    if len(cases) != len(expected_ids) or case_ids != expected_ids:
        raise ValueError("expected exactly one Zig oracle case for each of F0-F3 and D0-D99")

    for kind, index, key_seed, ml_kem_pk, ml_bua_pk, decoded_pk, *kem in cases:
        if kind == "D" and key_seed != shake_256(
            DIFFERENTIAL_DOMAIN + index.to_bytes(4, "big")
        ).digest(64):
            raise ValueError(f"D{index}: incorrect deterministic seed")
        if encode_public_key(ml_kem_pk, key_seed) != ml_bua_pk:
            raise ValueError(f"{kind}{index}: Python and Zig encodings differ")
        if decode_public_key(ml_bua_pk) != ml_kem_pk or decoded_pk != ml_kem_pk:
            raise ValueError(f"{kind}{index}: decode(encode(t)) != t")
        if kind == "F":
            record = vectors[index]
            names = (
                "ml_kem_key_seed",
                "ml_kem_public_key",
                "decoded_ml_kem_public_key",
                "encapsulation_seed",
                "ciphertext",
                "encapsulated_shared_secret",
                "decapsulated_shared_secret",
            )
            # Preserve the historical per-polynomial fixture unchanged. Only its
            # ML-KEM inputs/outputs remain applicable; Python supplies new bytes.
            values = (key_seed, ml_kem_pk, decoded_pk, *kem)
            if any(bytes.fromhex(record[name]) != value for name, value in zip(names, values)):
                raise ValueError(f"F{index}: committed vector differs from Zig")
            if kem[-2] != kem[-1]:
                raise ValueError(f"F{index}: encapsulation and decapsulation differ")

    check_boundaries()
    print("verified 104 per-polynomial seeds (4 historical ML-KEM fixtures)")


if __name__ == "__main__":
    verify(sys.argv[1], sys.argv[2])
