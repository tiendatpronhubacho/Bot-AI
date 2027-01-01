# -*- coding: utf-8 -*-
"""Test inject dylib: đường có sẵn chỗ + đường mở rộng header, và vá offset."""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import helpers  # noqa: E402

import owngate_engine as bot  # noqa: E402  (engine thật, không phải bot)

DYLIB = "@executable_path/OWNGATE.dylib"


class TestInjectRoom(unittest.TestCase):
    """Trường hợp còn chỗ trống trong header: size KHÔNG đổi."""

    def test_size_unchanged(self):
        data = helpers.build_macho64()
        out, rep = bot.inject_dylib(data, DYLIB)
        self.assertEqual(rep["status"], "injected")
        self.assertEqual(rep["mode"], "header_room")
        self.assertEqual(len(out), len(data))
        self.assertEqual(rep["padded"], 0)

    def test_command_present(self):
        data = helpers.build_macho64()
        out, _ = bot.inject_dylib(data, DYLIB)
        m = bot.MachO(out)
        self.assertIn(DYLIB, m.dylib_paths())

    def test_ncmds_incremented(self):
        data = helpers.build_macho64()
        before = bot.MachO(data).ncmds
        out, _ = bot.inject_dylib(data, DYLIB)
        self.assertEqual(bot.MachO(out).ncmds, before + 1)

    def test_existing_dylibs_kept(self):
        data = helpers.build_macho64(dylibs=("/usr/lib/libz.dylib",))
        out, _ = bot.inject_dylib(data, DYLIB)
        dylibs = bot.MachO(out).dylib_paths()
        self.assertEqual(len(dylibs), 2)
        self.assertIn("/usr/lib/libz.dylib", dylibs)
        self.assertIn(DYLIB, dylibs)

    def test_code_bytes_untouched(self):
        data = helpers.build_macho64()
        out, _ = bot.inject_dylib(data, DYLIB)
        # phần code (sau header) phải y nguyên
        self.assertEqual(out[0x4000:], data[0x4000:])

    def test_idempotent(self):
        data = helpers.build_macho64()
        out, rep = bot.inject_dylib(data, DYLIB)
        out2, rep2 = bot.inject_dylib(out, DYLIB)
        self.assertEqual(rep2["status"], "already_injected")
        self.assertEqual(out2, out)
        self.assertEqual(len(bot.MachO(out2).dylib_paths()), 1)

    def test_idempotent_by_basename(self):
        data = helpers.build_macho64(dylibs=("/usr/lib/OWNGATE.dylib",))
        out, rep = bot.inject_dylib(data, DYLIB)
        self.assertEqual(rep["status"], "already_injected")


class TestInjectExpand(unittest.TestCase):
    """Trường hợp header chật: phải chèn padding và vá lại mọi offset."""

    def setUp(self):
        self.data = helpers.build_macho64(first_section_offset=None, code_size=0x80,
                                          sig_size=32, symtab=(0, 3, 0, 10))
        self.m = bot.MachO(self.data)
        self.out, self.rep = bot.inject_dylib(self.data, DYLIB)
        self.m2 = bot.MachO(self.out)

    def test_mode(self):
        self.assertEqual(self.rep["mode"], "header_expanded")
        self.assertGreater(self.rep["padded"], 0)

    def test_dylib_present(self):
        self.assertIn(DYLIB, self.m2.dylib_paths())

    def test_padding_multiple_of_16(self):
        self.assertEqual(self.rep["padded"] % 16, 0)

    def test_section_offset_shifted(self):
        old = self.m.find_segment("__TEXT").sections[0].offset
        new = self.m2.find_segment("__TEXT").sections[0].offset
        self.assertEqual(new, old + self.rep["padded"])

    def test_code_content_intact(self):
        old_off = self.m.find_segment("__TEXT").sections[0].offset
        new_off = self.m2.find_segment("__TEXT").sections[0].offset
        size = self.m.find_segment("__TEXT").sections[0].size
        self.assertEqual(self.out[new_off:new_off + size],
                         self.data[old_off:old_off + size])

    def test_linkedit_shifted(self):
        old = self.m.find_segment("__LINKEDIT").fileoff
        new = self.m2.find_segment("__LINKEDIT").fileoff
        self.assertEqual(new, old + self.rep["padded"])

    def test_code_signature_shifted_and_intact(self):
        old_off, old_size = self.m.code_signature()
        new_off, new_size = self.m2.code_signature()
        self.assertEqual(new_size, old_size)
        self.assertEqual(new_off, old_off + self.rep["padded"])
        self.assertEqual(self.out[new_off:new_off + new_size],
                         self.data[old_off:old_off + old_size])

    def test_symtab_shifted(self):
        lc = self.m2.find_cmd(bot.LC_SYMTAB)
        symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", self.out, lc.offset + 8)
        old = self.m.find_cmd(bot.LC_SYMTAB)
        o_symoff = struct.unpack_from("<I", self.data, old.offset + 8)[0]
        o_stroff = struct.unpack_from("<I", self.data, old.offset + 16)[0]
        self.assertEqual(symoff, o_symoff + self.rep["padded"])
        self.assertEqual(stroff, o_stroff + self.rep["padded"])
        self.assertEqual(nsyms, 3)

    def test_text_filesize_grew(self):
        old = self.m.find_segment("__TEXT").filesize
        new = self.m2.find_segment("__TEXT").filesize
        self.assertEqual(new, old + self.rep["padded"])

    def test_offsets_inside_file(self):
        for seg in self.m2.segments:
            if seg.fileoff:
                self.assertLessEqual(seg.fileoff + seg.filesize, len(self.out) + 16)
            for sec in seg.sections:
                self.assertLessEqual(sec.offset + sec.size, len(self.out))

    def test_no_offset_double_patch(self):
        # chèn lần 2 phải ra kết quả khác hẳn (không cộng dồn offset cũ)
        out2, _ = bot.inject_dylib(self.out, "@executable_path/SECOND.dylib")
        m3 = bot.MachO(out2)
        self.assertEqual(len(m3.dylib_paths()), 2)
        sec = m3.find_segment("__TEXT").sections[0]
        self.assertLessEqual(sec.offset + sec.size, len(out2))


class TestInjectFat(unittest.TestCase):
    def test_fat_both_slices(self):
        fat = helpers.build_fat([(0x0100000C, helpers.build_macho64()),
                                 (0x01000007, helpers.build_macho64())])
        out, rep = bot.inject_dylib(fat, DYLIB)
        self.assertEqual(rep["status"], "injected")
        self.assertTrue(bot.is_fat(out))
        for m in bot.parse_macho(out):
            self.assertIn(DYLIB, m.dylib_paths())

    def test_fat_arch_table_valid(self):
        fat = helpers.build_fat([(0x0100000C, helpers.build_macho64()),
                                 (0x01000007, helpers.build_macho64())])
        out, _ = bot.inject_dylib(fat, DYLIB)
        archs = bot.parse_fat(out)
        self.assertEqual(len(archs), 2)
        for a in archs:
            self.assertLessEqual(a["offset"] + a["size"], len(out))
            self.assertGreaterEqual(a["offset"], 8 + 2 * 20)

    def test_fat32_table(self):
        fat = helpers.build_fat([(0x0100000C, helpers.build_macho64())], is64=False)
        out, rep = bot.inject_dylib(fat, DYLIB)
        self.assertEqual(rep["mode"], "fat")
        self.assertEqual(bot.parse_fat(out)[0]["cputype"], 0x0100000C)


class TestInjectErrors(unittest.TestCase):
    def test_not_macho(self):
        with self.assertRaises(bot.InjectError):
            bot.inject_dylib(b"hello world", DYLIB)

    def test_verify_injection(self):
        data = helpers.build_macho64()
        out, _ = bot.inject_dylib(data, DYLIB)
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as fh:
            fh.write(out)
            path = fh.name
        try:
            ok, summaries = bot.verify_injection(path, DYLIB)
            self.assertTrue(ok)
            self.assertEqual(len(summaries), 1)
            ok2, _ = bot.verify_injection(path, "@executable_path/OTHER.dylib")
            self.assertFalse(ok2)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
