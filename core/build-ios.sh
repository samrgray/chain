#!/bin/bash
# Builds the Rust core for iPhone and the simulator, generates the Swift
# bindings, and packages both as ios/ChainCoreFFI.xcframework. Runs on macOS.
set -euo pipefail
cd "$(dirname "$0")/.."

export IPHONEOS_DEPLOYMENT_TARGET=18.0
rustup target add aarch64-apple-ios aarch64-apple-ios-sim >/dev/null

for t in aarch64-apple-ios aarch64-apple-ios-sim; do
  cargo rustc -p chain-core --release --lib --crate-type staticlib --target "$t"
done

# Bindings come from a host build; they’re the same for every platform.
cargo build -p chain-core --release --lib
if [ -f target/release/libchain_core.dylib ]; then HOST_LIB=target/release/libchain_core.dylib; else HOST_LIB=target/release/libchain_core.so; fi
rm -rf ios/Generated && mkdir -p ios/Generated
cargo run -q -p chain-core --release --bin uniffi-bindgen -- generate --library "$HOST_LIB" \
  --language swift --out-dir target/swift-bindings --no-format
cp target/swift-bindings/chain_core.swift ios/Generated/

HEADERS=target/swift-bindings/headers
rm -rf "$HEADERS" && mkdir -p "$HEADERS"
cp target/swift-bindings/chain_coreFFI.h "$HEADERS/"
cp target/swift-bindings/chain_coreFFI.modulemap "$HEADERS/module.modulemap"

rm -rf ios/ChainCoreFFI.xcframework
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libchain_core.a -headers "$HEADERS" \
  -library target/aarch64-apple-ios-sim/release/libchain_core.a -headers "$HEADERS" \
  -output ios/ChainCoreFFI.xcframework
echo "Built ios/ChainCoreFFI.xcframework"
