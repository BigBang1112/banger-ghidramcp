#!/usr/bin/env sh
# Builds two versions of the fixture as x86-64 Linux ELF with DWARF debug info:
#   fixture_dwarf      (v1)
#   fixture_dwarf_v2   (v2: -DV2, see the #ifdef V2 blocks in fixture.cpp)
#
# Uses $CXX if set, else g++, clang++, or `zig c++` (cross-compiles from any OS).
# The binaries are only analyzed by Ghidra, never run, so dynamic linking is fine.
set -eu
cd "$(dirname "$0")"

if [ -n "${CXX:-}" ]; then
	cxx="$CXX"
elif command -v g++ >/dev/null 2>&1; then
	cxx="g++"
elif command -v clang++ >/dev/null 2>&1; then
	cxx="clang++"
elif command -v zig >/dev/null 2>&1; then
	cxx="zig c++ -target x86_64-linux-gnu"
else
	echo "No C++ compiler found (set CXX, or install g++, clang++ or zig)" >&2
	exit 1
fi

flags="-std=c++17 -O1 -g -fno-inline-functions -fno-omit-frame-pointer"
echo "Using: $cxx"
$cxx $flags -o fixture_dwarf fixture.cpp
$cxx $flags -DV2 -o fixture_dwarf_v2 fixture.cpp
ls -l fixture_dwarf fixture_dwarf_v2
