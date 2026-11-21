# CPaceOQUAKE+

A password-authenticated key exchange library for stock Zig 0.17.0.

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

## Run the checks

```sh
zig build test            # Run protocol tests
zig build test-reference  # Check the independent Kemeleon arithmetic (Python 3)
```
