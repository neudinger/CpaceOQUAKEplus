# CPaceOQUAKE+ browser demo

The demo registers once and runs two five-message logins. From the repository root, build the browser assets with stock Zig 0.17.0 via zvm:

```sh
cd examples/web
./build.sh  # Runs zig build wasm-client wasm-server and copies the assets
```

## Run with Node.js 22+

```sh
node server.mjs
```

- [In-browser exchange](http://127.0.0.1:8000/) runs both Wasm roles in the page.
- [HTTP exchange](http://127.0.0.1:8000/?transport=http) runs the initiator in the page and the responder on the Node.js HTTP server.

Select **Detailed** to see the direction and size of each message, from `LoginStart` through `msg5`.

## Run with Python 3

After building the browser assets, run these commands from `examples/web` to use the native Zig server:

```sh
(cd ../.. && zvm run 0.17.0 build c-api)
PYTHONPATH=../../zig-out/python PORT=8001 python3 -B server.py ../../zig-out/lib/libcpace_oquake_plus.dylib
```

On Linux, use `libcpace_oquake_plus.so`. Open the [Python HTTP exchange](http://127.0.0.1:8001/?transport=http). For cross-origin HTTP, set `CORS_ORIGIN` to the page origin when starting the server and enter the server origin in **HTTP server URL**.
