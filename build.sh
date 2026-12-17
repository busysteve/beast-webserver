#!/bin/sh
# Configure and build beast-webserver with CMake.
#
# Usage:
#   ./build.sh [release|debug|relwithdebinfo|clean] [-j N|--jobs N] [--clean]
#
# Environment variables:
#   BUILD_TYPE   CMake build type (default: Release)
#   BUILD_DIR    Build directory (default: build)
#   JOBS         Parallel build jobs (default: CPU count)
set -eu

cd "$(dirname "$0")"

BUILD_TYPE="${BUILD_TYPE:-Release}"
BUILD_DIR="${BUILD_DIR:-build}"
JOBS="${JOBS:-}"
CLEAN_ONLY=0
CLEAN_FIRST=0

usage() {
  cat <<'EOF' >&2
Usage: ./build.sh [release|debug|relwithdebinfo|clean] [-j N|--jobs N] [--clean]

Options:
  release         Build with CMAKE_BUILD_TYPE=Release (default)
  debug           Build with CMAKE_BUILD_TYPE=Debug
  relwithdebinfo  Build with CMAKE_BUILD_TYPE=RelWithDebInfo
  clean           Remove the build directory and exit
  --clean         Remove the build directory before configuring
  -j, --jobs N    Number of parallel build jobs
  -h, --help      Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    release|Release)
      BUILD_TYPE="Release"
      shift
      ;;
    debug|Debug)
      BUILD_TYPE="Debug"
      shift
      ;;
    relwithdebinfo|RelWithDebInfo)
      BUILD_TYPE="RelWithDebInfo"
      shift
      ;;
    clean)
      CLEAN_ONLY=1
      shift
      ;;
    --clean)
      CLEAN_FIRST=1
      shift
      ;;
    -j|--jobs)
      [ "$#" -ge 2 ] || { echo "build.sh: $1 requires a value" >&2; exit 2; }
      JOBS="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "build.sh: unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [ "$CLEAN_ONLY" -eq 1 ]; then
  rm -rf "$BUILD_DIR"
  echo "Removed $BUILD_DIR"
  exit 0
fi

if [ -z "$JOBS" ]; then
  if command -v nproc >/dev/null 2>&1; then
    JOBS="$(nproc)"
  elif command -v getconf >/dev/null 2>&1; then
    JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
  else
    JOBS=1
  fi
fi

case "$JOBS" in
  ''|*[!0-9]*|0)
    echo "build.sh: invalid job count: $JOBS" >&2
    exit 2
    ;;
esac

if ! command -v cmake >/dev/null 2>&1; then
  echo "build.sh: cmake not found in PATH" >&2
  exit 1
fi

if [ "$CLEAN_FIRST" -eq 1 ]; then
  rm -rf "$BUILD_DIR"
fi

cmake -S . -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE="$BUILD_TYPE"
cmake --build "$BUILD_DIR" --parallel "$JOBS"

echo "Built $BUILD_DIR/beast-webserver ($BUILD_TYPE)"
