# -*- coding: utf-8 -*-
"""Test parser Mach-O: thin 32/64, fat, load command, section, tiện ích."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import helpers  # noqa: E402

import owngate_engine as bot  # noqa: E402  (engine thật, không phải bot)


class TestMagicDetect(unittest.TestCase):
    def test_thin64(self):
        self.assertTrue(bot.is_macho(helpers.build_macho64()))
        self.assertFalse(bot.is_fat(helpers.build_macho64()))

    def test_thin32(self):
        self.assertTrue(bot.is_macho(helpers.build_macho32()))

    def test_fat(self):
        fat = helpers.build_fat([(0x0100000C, helpers.build_macho64()),
                                 (0x01000007, helpers.build_macho64())])
        self.assertTrue(bot.is_macho(fat))
        self.assertTrue(bot.is_fat(fat))

    def test_not_macho(self):
        self.assertFalse(bot.is_macho(b"PK\x03\x04rest"))
        self.assertFalse(bot.is_macho(b""))
        self.assertFalse(bot.is_macho(b"\x00\x01"))

    def test_garbage_raises(self):
        with self.assertRaises(bot.MachOError):
            bot.parse_macho(b"NOTAMACHO" * 10)

    def test_truncated_raises(self):
        data = helpers.build_macho64()
        with self.assertRaises(bot.MachOError):
            bot.MachO(data[:10])


class TestHeader(unittest.TestCase):
    def setUp(self):
        self.data = helpers.build_macho64(dylibs=("@executable_path/OWNGATE.dylib",
                                                  "/usr/lib/libz.dylib"))
        self.m = bot.MachO(self.data)

    def test_fields(self):
        self.assertTrue(self.m.is64)
        self.assertEqual(self.m.filetype, 2)
        self.assertEqual(self.m.header_size, 32)
        self.assertEqual(self.m.arch, "arm64")
        self.assertEqual(self.m.ncmds, len(self.m.commands))

    def test_segments(self):
        names = [s.name for s in self.m.segments]
        self.assertIn("__TEXT", names)
        self.assertIn("__LINKEDIT", names)
        text = self.m.find_segment("__TEXT")
        self.assertEqual(text.sections[0].sectname, "__text")
        self.assertEqual(text.sections[0].offset, 0x4000)

    def test_dylibs(self):
        self.assertEqual(self.m.dylib_paths(),
                         ["@executable_path/OWNGATE.dylib", "/usr/lib/libz.dylib"])

    def test_header_room(self):
        self.assertEqual(self.m.header_room(), 0x4000 - (32 + self.m.sizeofcmds))

    def test_no_code_signature(self):
        self.assertIsNone(self.m.code_signature())

    def test_code_signature(self):
        m = bot.MachO(helpers.build_macho64(sig_size=64))
        cs = m.code_signature()
        self.assertIsNotNone(cs)
        self.assertEqual(cs[1], 64)

    def test_encrypted(self):
        m = bot.MachO(helpers.build_macho64(encrypted=True))
        self.assertTrue(m.is_encrypted())
        self.assertFalse(self.m.is_encrypted())

    def test_summary_keys(self):
        s = self.m.summary()
        for key in ("arch", "bits", "segments", "dylibs", "header_room",
                    "code_signature", "encrypted"):
            self.assertIn(key, s)

    def test_32bit_parse(self):
        m = bot.MachO(helpers.build_macho32())
        self.assertFalse(m.is64)
        self.assertEqual(m.arch, "arm")
        self.assertEqual(m.segments[0].name, "__TEXT")


class TestFat(unittest.TestCase):
    def test_parse_archs(self):
        fat = helpers.build_fat([(0x0100000C, helpers.build_macho64()),
                                 (0x01000007, helpers.build_macho64())])
        archs = bot.parse_fat(fat)
        self.assertEqual(len(archs), 2)
        self.assertEqual(archs[0]["cputype"], 0x0100000C)
        self.assertEqual(archs[1]["cputype"], 0x01000007)
        self.assertTrue(archs[0]["offset"] % 0x4000 == 0)

    def test_parse_macho_fat(self):
        fat = helpers.build_fat([(0x0100000C, helpers.build_macho64())])
        parsed = bot.parse_macho(fat)
        self.assertIsInstance(parsed, list)
        self.assertEqual(parsed[0].arch, "arm64")

    def test_fat64(self):
        fat = helpers.build_fat([(0x0100000C, helpers.build_macho64())], is64=True)
        archs = bot.parse_fat(fat)
        self.assertTrue(archs[0]["is64"])

    def test_bad_nfat(self):
        data = bytearray(helpers.build_fat([(0x0100000C, helpers.build_macho64())]))
        struct.pack_into(">I", data, 4, 9999)
        with self.assertRaises(bot.MachOError):
            bot.parse_fat(bytes(data))


class TestUtil(unittest.TestCase):
    def test_align_up(self):
        self.assertEqual(bot.align_up(5, 8), 8)
        self.assertEqual(bot.align_up(8, 8), 8)
        self.assertEqual(bot.align_up(9, 16), 16)
        self.assertEqual(bot.align_up(7, 1), 7)

    def test_human_size(self):
        self.assertEqual(bot.human_size(500), "500B")
        self.assertEqual(bot.human_size(2048), "2.0KB")
        self.assertIn("MB", bot.human_size(5 * 1024 * 1024))

    def test_build_load_dylib_cmd(self):
        cmd = bot.build_load_dylib_cmd("@executable_path/OWNGATE.dylib")
        c, size = struct.unpack_from("<II", cmd, 0)
        self.assertEqual(c, bot.LC_LOAD_DYLIB)
        self.assertEqual(size, len(cmd))
        self.assertEqual(size % 8, 0)
        name_off = struct.unpack_from("<I", cmd, 8)[0]
        self.assertIn(b"OWNGATE.dylib", cmd[name_off:])

    def test_load_cmd_helpers(self):
        data = helpers.build_macho64()
        m = bot.MachO(data)
        self.assertIsNotNone(m.find_cmd(bot.LC_SEGMENT_64))
        self.assertIsNone(m.find_cmd(bot.LC_UUID))
        self.assertIsNone(m.find_segment("__DATA"))


if __name__ == "__main__":
    unittest.main()
