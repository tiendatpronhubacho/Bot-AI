# -*- coding: utf-8 -*-
"""Test LC_DYLD_CHAINED_FIXUPS: import table, chained pointer, bind/rebase."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import helpers  # noqa: E402

import owngate_engine as bot  # noqa: E402  (engine thật, không phải bot)


def build_binary_with_fixups(imports=("_foo", "_main"), pages=None,
                            pointer_format=6):
    """Tạo binary có blob chained fixups + ghi pointer thật vào __TEXT."""
    pages = pages or {0: 0x1000}
    blob = helpers.build_fixups_blob(imports, pages, segment_offset=0,
                                     page_size=0x1000,
                                     pointer_format=pointer_format)
    data = bytearray(helpers.build_macho64(first_section_offset=0x4000,
                                           code_size=0x400, fixups_blob=blob))
    return data, blob


def write_ptr(data, file_off, raw, width=8):
    data[file_off:file_off + width] = raw.to_bytes(width, "little")


class TestNoFixups(unittest.TestCase):
    def test_absent(self):
        data = helpers.build_macho64()
        fx = bot.parse_chained_fixups(data)
        self.assertFalse(fx["present"])
        self.assertEqual(fx["imports"], [])
        self.assertEqual(fx["fixups"], [])


class TestImports(unittest.TestCase):
    def test_import_names(self):
        data, _ = build_binary_with_fixups(imports=("_foo", "_main", "_bar"))
        fx = bot.parse_chained_fixups(bytes(data))
        self.assertTrue(fx["present"])
        self.assertEqual([i["name"] for i in fx["imports"]], ["_foo", "_main", "_bar"])

    def test_import_ordinal_and_weak(self):
        data, _ = build_binary_with_fixups(imports=("_foo", "_main"))
        fx = bot.parse_chained_fixups(bytes(data))
        self.assertEqual(fx["imports"][0]["ordinal"], 0)
        self.assertTrue(fx["imports"][0]["weak"])

    def test_no_pages(self):
        blob = helpers.build_fixups_blob(("_x",), {})
        data = helpers.build_macho64(fixups_blob=blob)
        fx = bot.parse_chained_fixups(data)
        self.assertTrue(fx["present"])
        self.assertEqual(fx["fixups"], [])
        self.assertEqual(len(fx["imports"]), 1)


class TestChain(unittest.TestCase):
    def test_two_rebases(self):
        data, _ = build_binary_with_fixups()
        write_ptr(data, 0x1000, helpers.raw_ptr64_offset(0x1234, 2))
        write_ptr(data, 0x1008, helpers.raw_ptr64_offset(0x5678, 0))
        fx = bot.parse_chained_fixups(bytes(data))
        self.assertEqual(len(fx["fixups"]), 2)
        self.assertEqual([f.file_offset for f in fx["fixups"]], [0x1000, 0x1008])
        self.assertEqual([f.target for f in fx["fixups"]], [0x1234, 0x5678])
        self.assertFalse(any(f.bind for f in fx["fixups"]))
        self.assertEqual(fx["fixups"][0].segment_name, "__TEXT")

    def test_bind_resolves_symbol(self):
        data, _ = build_binary_with_fixups(imports=("_foo", "_main"))
        write_ptr(data, 0x1000, helpers.raw_ptr64_bind(1, 5, 0))
        fx = bot.parse_chained_fixups(bytes(data))
        self.assertEqual(len(fx["fixups"]), 1)
        f = fx["fixups"][0]
        self.assertTrue(f.bind)
        self.assertEqual(f.symbol, "_main")
        self.assertEqual(f.addend, 5)

    def test_mixed_bind_and_rebase(self):
        data, _ = build_binary_with_fixups(imports=("_a", "_b"))
        write_ptr(data, 0x1000, helpers.raw_ptr64_bind(0, 0, 2))
        write_ptr(data, 0x1008, helpers.raw_ptr64_bind(1, 0, 2))
        write_ptr(data, 0x1010, helpers.raw_ptr64_offset(0xAA, 0))
        fx = bot.parse_chained_fixups(bytes(data))
        self.assertEqual(len(fx["fixups"]), 3)
        self.assertEqual([f.symbol for f in fx["fixups"]], ["_a", "_b", ""])
        self.assertEqual(fx["fixups"][2].target, 0xAA)

    def test_next_stride_is_4_for_ptr64(self):
        data, _ = build_binary_with_fixups()
        write_ptr(data, 0x1000, helpers.raw_ptr64_offset(1, 4))
        write_ptr(data, 0x1010, helpers.raw_ptr64_offset(2, 0))
        fx = bot.parse_chained_fixups(bytes(data))
        self.assertEqual([f.file_offset for f in fx["fixups"]], [0x1000, 0x1010])

    def test_page_none_skipped(self):
        blob = helpers.build_fixups_blob(("_x",), {0: 0x1000, 2: 0x10},
                                        page_size=0x1000)
        data = bytearray(helpers.build_macho64(first_section_offset=0x4000,
                                               code_size=0x3000, fixups_blob=blob))
        write_ptr(data, 0x1000, helpers.raw_ptr64_offset(0x1, 0))
        write_ptr(data, 0x2010, helpers.raw_ptr64_offset(0x2, 0))
        fx = bot.parse_chained_fixups(bytes(data))
        self.assertEqual([f.target for f in fx["fixups"]], [1, 2])

    def test_pages_counted(self):
        blob = helpers.build_fixups_blob(("_x",), {0: 0x1000})
        data = helpers.build_macho64(fixups_blob=blob)
        fx = bot.parse_chained_fixups(data)
        seg = [s for s in fx["segments"] if s][0]
        self.assertEqual(seg["pages"], 1)
        self.assertEqual(seg["pointer_format"], 6)


class TestDecoders(unittest.TestCase):
    def test_ptr64_bind(self):
        raw = helpers.raw_ptr64_bind(7, 9, 3)
        d = bot.decode_chained_pointer(raw, bot.DYLD_CHAINED_PTR_64)
        self.assertTrue(d["bind"])
        self.assertEqual(d["ordinal"], 7)
        self.assertEqual(d["addend"], 9)
        self.assertEqual(d["next"], 3)

    def test_ptr64_rebase(self):
        raw = helpers.raw_ptr64_offset(0xDEAD, 5)
        d = bot.decode_chained_pointer(raw, bot.DYLD_CHAINED_PTR_64_OFFSET)
        self.assertFalse(d["bind"])
        self.assertEqual(d["target"], 0xDEAD)
        self.assertEqual(d["next"], 5)

    def test_ptr32(self):
        raw = (1 << 31) | (3 << 26) | 0x12345
        d = bot.decode_chained_pointer(raw, bot.DYLD_CHAINED_PTR_32)
        self.assertTrue(d["bind"])
        self.assertEqual(d["next"], 3)
        self.assertEqual(d["ordinal"], 0x12345)

    def test_ptr32_cache(self):
        d = bot.decode_chained_pointer(0x1234, bot.DYLD_CHAINED_PTR_32_CACHE)
        self.assertFalse(d["bind"])
        self.assertEqual(d["target"], 0x1234)

    def test_arm64e_bind(self):
        raw = (1 << 62) | (2 << 51) | (7 << 32) | 5
        d = bot.decode_chained_pointer(raw, bot.DYLD_CHAINED_PTR_ARM64E)
        self.assertTrue(d["bind"])
        self.assertEqual(d["ordinal"], 5)
        self.assertEqual(d["addend"], 7)
        self.assertEqual(d["next"], 2)

    def test_arm64e_rebase(self):
        raw = 0x1234
        d = bot.decode_chained_pointer(raw, bot.DYLD_CHAINED_PTR_ARM64E_USERLAND)
        self.assertFalse(d["bind"])
        self.assertEqual(d["target"], 0x1234)

    def test_unknown_format(self):
        with self.assertRaises(bot.MachOError):
            bot.decode_chained_pointer(0, 999)

    def test_stride(self):
        self.assertEqual(bot._next_stride(bot.DYLD_CHAINED_PTR_ARM64E), 8)
        self.assertEqual(bot._next_stride(bot.DYLD_CHAINED_PTR_64), 4)
        self.assertEqual(bot._next_stride(bot.DYLD_CHAINED_PTR_32), 4)


class TestCorrupt(unittest.TestCase):
    def test_bad_imports_format(self):
        blob = bytearray(helpers.build_fixups_blob(("_x",), {0: 0x1000}))
        struct.pack_into("<I", blob, 20, 99)   # imports_format
        data = helpers.build_macho64(fixups_blob=bytes(blob))
        with self.assertRaises(bot.MachOError):
            bot.parse_chained_fixups(data)

    def test_bad_seg_count(self):
        blob = bytearray(helpers.build_fixups_blob(("_x",), {0: 0x1000}))
        struct.pack_into("<I", blob, 28, 1000)  # seg_count
        data = helpers.build_macho64(fixups_blob=bytes(blob))
        with self.assertRaises(bot.MachOError):
            bot.parse_chained_fixups(data)

    def test_blob_beyond_file(self):
        data = bytearray(helpers.build_macho64(fixups_blob=b"\0" * 64))
        m = bot.MachO(bytes(data))
        lc = m.find_cmd(bot.LC_DYLD_CHAINED_FIXUPS)
        struct.pack_into("<I", data, lc.offset + 8, 0xFFFFFF00)
        with self.assertRaises(bot.MachOError):
            bot.parse_chained_fixups(bytes(data))


if __name__ == "__main__":
    unittest.main()
