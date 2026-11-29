#!/bin/bash
set -e

BUILD_DIR="build"
BUILD_TYPE="${1:-Release}"
EXTRA_ARGS="${@:2}"

echo "==> Cleaning previous build..."
rm -rf "$BUILD_DIR"

echo "==> Configuring with CMake ($BUILD_TYPE)..."
cmake -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE="$BUILD_TYPE" $EXTRA_ARGS

echo "==> Building..."
cmake --build "$BUILD_DIR" -j"$(nproc)"

echo "==> Done! Binary located at: $(realpath "$BUILD_DIR/bin/superserpent")"
