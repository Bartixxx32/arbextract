import sys
import struct

ELF_MAGIC = b"\x7fELF"
EI_CLASS = 4
ELFCLASS64 = 2

def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <xbl_config.img>", file=sys.stderr)
        sys.exit(1)

    filepath = sys.argv[1]

    try:
        with open(filepath, "rb") as f:
            # Read ELF header
            ehdr = f.read(64)
            if len(ehdr) != 64:
                print("Failed to read ELF header", file=sys.stderr)
                sys.exit(1)

            if ehdr[:4] != ELF_MAGIC or ehdr[EI_CLASS] != ELFCLASS64:
                print("Not a valid ELF64 file", file=sys.stderr)
                sys.exit(1)

            # e_phoff at 0x20 (unsigned long long), e_phentsz at 0x36 (unsigned short), e_phnum at 0x38 (unsigned short)
            e_phoff = struct.unpack_from("<Q", ehdr, 0x20)[0]
            e_phentsz = struct.unpack_from("<H", ehdr, 0x36)[0]
            e_phnum = struct.unpack_from("<H", ehdr, 0x38)[0]

            # Locate candidate HASH segment (last non-empty PT_NULL)
            hash_off = 0
            hash_size = 0

            # Iterate backwards
            for i in range(e_phnum - 1, -1, -1):
                offset = e_phoff + (i * e_phentsz)
                f.seek(offset)
                ph_data = f.read(e_phentsz)

                # Elf64_Phdr layout:
                # p_type: 0x0 (4 bytes)
                # p_flags: 0x4 (4 bytes)
                # p_offset: 0x8 (8 bytes)
                # ...
                # p_filesz: 0x20 (8 bytes)

                # We need p_type (offset 0) and p_filesz (offset 32) and p_offset (offset 8)
                p_type = struct.unpack_from("<I", ph_data, 0)[0]
                p_filesz = struct.unpack_from("<Q", ph_data, 32)[0]
                p_offset = struct.unpack_from("<Q", ph_data, 8)[0]

                if p_type == 0 and p_filesz > 0:
                    hash_off = p_offset
                    hash_size = p_filesz
                    break

            if hash_size == 0:
                print("HASH segment not found", file=sys.stderr)
                sys.exit(1)

            # Read HASH segment
            f.seek(hash_off)
            seg = f.read(hash_size)

            if len(seg) != hash_size:
                print("Failed to read HASH segment", file=sys.stderr)
                sys.exit(1)

            # Scan for Hash Table Segment Header
            header_off = 0
            found = False

            # Scan loop
            # C: for (size_t off = 0; off + 36 <= hash_size && off < 0x1000; off += 4)
            for off in range(0, 0x1000, 4):
                if off + 36 > hash_size:
                    break

                # version, common_sz, qti_sz, oem_sz, hash_tbl_sz are all uint32
                version = struct.unpack_from("<I", seg, off)[0]
                common_sz = struct.unpack_from("<I", seg, off + 4)[0]
                qti_sz = struct.unpack_from("<I", seg, off + 8)[0]
                oem_sz = struct.unpack_from("<I", seg, off + 12)[0]
                hash_tbl_sz = struct.unpack_from("<I", seg, off + 16)[0]

                if version < 1 or version > 10:
                    continue
                if common_sz > 0x1000 or oem_sz > 0x4000 or hash_tbl_sz > 0x4000:
                    continue
                if off + 36 + common_sz + qti_sz + oem_sz > hash_size:
                    continue

                header_off = off
                found = True
                break

            if not found:
                print("Hash table header not found", file=sys.stderr)
                sys.exit(1)

            # Locate OEM Metadata
            oem_md_off = header_off + 36 + common_sz + qti_sz

            major = struct.unpack_from("<I", seg, oem_md_off)[0]
            minor = struct.unpack_from("<I", seg, oem_md_off + 4)[0]
            arb = struct.unpack_from("<I", seg, oem_md_off + 8)[0]

            print(f"OEM Metadata Major Version : {major}")
            print(f"OEM Metadata Minor Version : {minor}")
            print(f"ARB (Anti-Rollback)       : {arb}")

    except IOError as e:
        print(f"Error opening/reading file: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
