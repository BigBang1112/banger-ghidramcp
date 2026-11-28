#!/usr/bin/env sh
# Builds the fixture as Linux ELF with DWARF debug info:
#   fixture_dwarf      (v1, x86-64)
#   fixture_dwarf_v2   (v2, x86-64: -DV2, see the #ifdef V2 blocks in fixture.cpp)
#   fixture_dwarf_x86  (v1, 32-bit i386, for the cross-architecture tests; optional:
#                       needs zig, or g++/clang++ with 32-bit libraries (g++-multilib))
#
# Uses $CXX if set, else g++, clang++, or `zig c++` (cross-compiles from any OS).
# The binaries are only analyzed by Ghidra, never run, so dynamic linking is fine.
set -eu
cd "$(dirname "$0")"

cxx32=""
if [ -n "${CXX:-}" ]; then
	cxx="$CXX"
	cxx32="$CXX -m32"
elif command -v g++ >/dev/null 2>&1; then
	cxx="g++"
	cxx32="g++ -m32"
elif command -v clang++ >/dev/null 2>&1; then
	cxx="clang++"
	cxx32="clang++ -m32"
elif command -v zig >/dev/null 2>&1; then
	cxx="zig c++ -target x86_64-linux-gnu"
	cxx32="zig c++ -target x86-linux-gnu"
else
	echo "No C++ compiler found (set CXX, or install g++, clang++ or zig)" >&2
	exit 1
fi

flags="-std=c++17 -O1 -g -fno-inline-functions -fno-omit-frame-pointer"
echo "Using: $cxx"
$cxx $flags -o fixture_dwarf fixture.cpp
$cxx $flags -DV2 -o fixture_dwarf_v2 fixture.cpp
ls -l fixture_dwarf fixture_dwarf_v2

if $cxx32 $flags -o fixture_dwarf_x86 fixture.cpp; then
	ls -l fixture_dwarf_x86
else
	echo "No 32-bit toolchain (install g++-multilib, or use zig): the cross-architecture DWARF tests will be skipped."
fi
