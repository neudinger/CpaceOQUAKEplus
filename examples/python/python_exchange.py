"""Run two Python logins using the native shared library for both peers.

Build with `zig build c-api` using the Zig version in build.zig.zon.

PYTHONPATH=zig-out/python python3 -B examples/python/python_exchange.py LIBRARY
"""

import argparse

from cpace_oquake_plus import create_initiator, create_responder


def main():
    parser = argparse.ArgumentParser(description="Register once and log in twice.")
    parser.add_argument("library", help="path to the installed native shared library")
    args = parser.parse_args()
    identities = {"user_id": b"alice", "server_id": b"bob"}
    password = bytearray(b"correct horse battery staple")
    secret_context = bytearray(b"example shared context")

    try:
        with create_responder(
            args.library, **identities, secret_context=secret_context,
        ) as responder, create_initiator(
            args.library, **identities, transport=responder,
        ) as initiator:
            initiator.register(password=password)
            for _ in range(2):
                initiator.auth(password=password, secret_context=secret_context)
    finally:
        password[:] = bytes(len(password))
        secret_context[:] = bytes(len(secret_context))

    print("Registered once. Both logins accepted.")


if __name__ == "__main__":
    main()
