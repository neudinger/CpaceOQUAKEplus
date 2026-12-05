# CPaceOQUAKE+

A password-authenticated key exchange library for stock Zig 0.17.0. It implements the preferred CPaceOQUAKE+ profile from [PQPAKE draft-04 §9.5.1](draft-vos-cfrg-pqpake-04.html#section-9.5.1). See [draft conformance](draft-conformance.md) for implementation limits and verification results.

## Install Zig 0.17.0 with zvm

On macOS or Linux, install the Zig Version Manager with its official installer. [Other installation options](https://github.com/tristanisham/zvm#installing-zvm)

```sh
curl -fsSL https://www.zvm.app/install.sh | bash
```

Open a new terminal, then install and select the project's Zig version.

```sh
zvm install 0.17.0
zvm use 0.17.0
zig version  # Expected: 0.17.0
```

## Build the bindings

```sh
zig build c-api        # Install the native library, C header and Python binding
zig build wasm-client  # Install the initiator Wasm module and JavaScript binding
zig build wasm-server  # Install the responder Wasm module and createResponder() binding
```

## Run the checks

```sh
zig build test            # Run protocol tests
zig build test-reference  # Draft vectors and independent arithmetic checks (Python 3)
zig build test-c-api      # Native C and Python integration tests (Python 3)
zig build test-wasm       # Wasm role and native interoperability tests (Node.js 22+)
```
