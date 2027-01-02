#!/usr/bin/env python3
"""Verify API-24 legacy native libraries before packaging."""

import argparse
import pathlib
import re
import struct
import subprocess

MACHINE = {"armeabi-v7a": 40, "arm64-v8a": 183}
CLASS = {"armeabi-v7a": 1, "arm64-v8a": 2}
SYSTEM_LIBS = {
    "libc.so",
    "libm.so",
    "libdl.so",
    "liblog.so",
    "libandroid.so",
    "libz.so",
}


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--so", required=True)
    parser.add_argument("--cxx", required=True)
    parser.add_argument("--readelf", required=True)
    parser.add_argument("--abi", required=True, choices=sorted(MACHINE))
    parser.add_argument("--api-level", type=int, default=24)
    return parser.parse_args()


def elf_identity(path, abi):
    data = pathlib.Path(path).read_bytes()
    if data[:4] != b"\x7fELF":
        raise SystemExit(f"error: not an ELF file: {path}")
    ei_class, ei_data = data[4], data[5]
    endian = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
    if e_type != 3:
        raise SystemExit(f"error: expected ET_DYN shared object in {path}, got {e_type}")
    if e_machine != MACHINE[abi]:
        raise SystemExit(
            f"error: unexpected ELF machine {e_machine} in {path}, expected {MACHINE[abi]}"
        )
    if ei_class != CLASS[abi]:
        raise SystemExit(
            f"error: unexpected ELF class {ei_class} in {path}, expected {CLASS[abi]}"
        )
    if ei_class == 1:
        e_shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 0x2E)
        sh_fmt = endian + "IIIIIIIIII"
    else:
        e_shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 0x3A)
        sh_fmt = endian + "IIQQQQIIQQ"
    sections = []
    for index in range(e_shnum):
        values = struct.unpack_from(sh_fmt, data, e_shoff + index * e_shentsize)
        sections.append((values[0], values[4], values[5]))
    shstr_name, shstr_offset, shstr_size = sections[e_shstrndx]
    shstr = data[shstr_offset:shstr_offset + shstr_size]

    def section_name(offset):
        end = shstr.find(b"\0", offset)
        return shstr[offset:end].decode("ascii")

    api_level = None
    for name_offset, offset, size in sections:
        if section_name(name_offset) != ".note.android.ident":
            continue
        note = data[offset:offset + size]
        position = 0
        while position + 12 <= len(note):
            namesz, descsz, _ = struct.unpack_from(endian + "III", note, position)
            position += 12
            name = note[position:position + namesz]
            position += (namesz + 3) & ~3
            desc = note[position:position + descsz]
            position += (descsz + 3) & ~3
            if name.rstrip(b"\0") == b"Android" and descsz >= 4:
                api_level = struct.unpack_from(endian + "I", desc, 0)[0]
                break
        break
    return ei_class, e_machine, api_level


def main():
    args = parse_args()
    so = pathlib.Path(args.so)
    cxx = pathlib.Path(args.cxx)
    if not so.is_file() or so.stat().st_size == 0:
        raise SystemExit(f"error: missing native library {so}")
    if not cxx.is_file() or cxx.stat().st_size == 0:
        raise SystemExit(f"error: missing shared C++ runtime {cxx}")
    ei_class, e_machine, api_level = elf_identity(so, args.abi)
    if api_level != args.api_level:
        raise SystemExit(
            f"error: expected Android API level {args.api_level} in {so}, got {api_level}"
        )
    _, cxx_machine, cxx_api = elf_identity(cxx, args.abi)
    if cxx_api is not None and cxx_api > args.api_level:
        raise SystemExit(
            f"error: {cxx} targets API {cxx_api}, newer than requested API {args.api_level}"
        )

    readelf = args.readelf
    dynamic = subprocess.check_output([readelf, "-d", str(so)], text=True)
    needed = re.findall(r"\(NEEDED\)[^\[]*\[([^\]]+)\]", dynamic)
    if "libc++_shared.so" not in needed:
        raise SystemExit(f"error: {so} is not linked against libc++_shared.so")
    for library in needed:
        if library in SYSTEM_LIBS:
            continue
        if not (so.parent / library).is_file():
            raise SystemExit(
                f"error: {so} needs {library}, which is missing from {so.parent}"
            )
    symbols = subprocess.check_output(
        [readelf, "--dyn-syms", "--wide", str(so)], text=True
    )
    leaks = [
        line.strip()
        for line in symbols.splitlines()
        if re.search(r"@LIBC_[O-Z]\b", line)
    ]
    if leaks:
        raise SystemExit(
            "error: API-25+ versioned symbol leak(s):\n" + "\n".join(leaks)
        )
    undefined = [line for line in symbols.splitlines() if " UND " in line]
    print(
        f"LEGACY_ELF_VERIFY_OK abi={args.abi} machine={e_machine} class={ei_class} "
        f"api_level={api_level} needed={needed} cxx_api={cxx_api} "
        f"undefined_symbols={len(undefined)} api25_symbol_leaks=0"
    )


if __name__ == "__main__":
    main()
