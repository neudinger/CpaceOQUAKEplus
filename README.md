# CPaceOQUAKE+

A password-authenticated key exchange library for stock Zig 0.17.0.

It implements the preferred CPaceOQUAKE+ profile from [PQPAKE draft-04 §9.5.1](draft-vos-cfrg-pqpake-04.html#section-9.5.1).

See [draft conformance](draft-conformance.md) for implementation limits and verification results.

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

## Run the Zig examples

```sh
zig build run-peers       # Register once and authenticate twice
zig build run             # Exchange the five raw draft messages
zig build run-flatbuffer  # Exchange the same messages in FlatBuffers
zig build                 # Install all three examples in zig-out/bin/
```

[Zig example sources](examples/zig/)

## Run the Python example

The [Python example](examples/python/python_exchange.py) registers once and logs in twice using the native library.

```sh
zig build c-api
PYTHONPATH=zig-out/python python3 examples/python/python_exchange.py zig-out/lib/libcpace_oquake_plus.dylib
```

On Linux, use `zig-out/lib/libcpace_oquake_plus.so`.

## Run the browser example

Click the preview to open the live demo.

<a href="https://neudinger.github.io/CpaceOQUAKEplus-site/">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="examples/web/demo-preview.png">
    <img src="examples/web/demo-preview.gif" alt="Open the live CPaceOQUAKE+ demo">
  </picture>
</a>

To run both roles locally, build and serve the example.

```sh
./examples/web/build.sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory examples/web
```

Open `http://127.0.0.1:8000/index.html`. The static server serves `examples/web/index.html` and its assets. Opening the file directly in Chrome blocks its JavaScript modules.

To use a Node.js responder, run `node examples/web/server.mjs` as the server and open `http://127.0.0.1:8000/?transport=http`. \
See the [web example instructions](examples/web/README.md) for the Python responder.

## Build the bindings

```sh
zig build c-api        # Install the native library, C header and Python binding
zig build wasm-client  # Install the initiator Wasm module and JavaScript binding
zig build wasm-server  # Install the responder Wasm module and createResponder() binding
```

## Run the checks

```sh
zig build test            # Zig tests, examples and published draft-04 vectors
zig build test-reference  # Draft vectors and independent arithmetic checks (Python 3)
zig build test-c-api      # Native C and Python integration tests (Python 3)
zig build test-wasm       # Wasm role and native interoperability tests (Node.js 22+)
```

Use `zig build --help` to list all steps and build options.
