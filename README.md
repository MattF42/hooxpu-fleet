# Hooxpu Fleet Hub

Standalone, dynamically-linked Fleet Manager hub for monitoring and managing mining rigs.

Mostly "Vibe Coded" with occasional Hooman direction and security checks

## Dependencies
- C11 compiler (`gcc` or `clang`)
- OpenSSL development headers (`libssl-dev` / `openssl-devel`)
- `make`
- `yyjson` (vendored in `yyjson/`, MIT-licensed)

## Build
```sh
make
```

This produces the `hooxpu-hub` binary dynamically linked against `libssl`, `libcrypto`, and `libpthread`.

## Usage
```sh
./hooxpu-hub --help
```
