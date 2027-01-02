# -*- coding: utf-8 -*-
"""Test hồi quy: mọi op trong SMART_OPS phải có nhánh xử lý trong task_legacy.

Lỗi gốc trước đây: smartrouter route "ipamaster" -> op "ipa_master_crack",
SMART_OPS có map nhưng task_legacy không có nhánh -> raise V89Error("op lạ: ...").
"""
import ast
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _bot_source() -> str:
    with open(os.path.join(ROOT, "bot.py"), "r", encoding="utf-8") as f:
        return f.read()


def _smart_ops(src: str) -> dict:
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) \
                and node.target.id == "SMART_OPS":
            return ast.literal_eval(node.value)
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "SMART_OPS":
                    return ast.literal_eval(node.value)
    raise AssertionError("không thấy SMART_OPS trong bot.py")


def _handled_ops(src: str) -> set:
    handled = set(re.findall(r'if\s+op\s*==\s*"([^"]+)"', src))
    handled |= set(re.findall(r'elif\s+op\s*==\s*"([^"]+)"', src))
    for m in re.finditer(r'op\s+in\s*\(([^)]*)\)', src):
        handled |= set(re.findall(r'"([^"]+)"', m.group(1)))
    return handled


class TestSmartOpsCoverage(unittest.TestCase):
    def setUp(self):
        self.src = _bot_source()

    def test_every_smart_op_has_legacy_branch(self):
        ops = _smart_ops(self.src)
        handled = _handled_ops(self.src)
        missing = sorted({v for v in ops.values() if v not in handled})
        self.assertEqual(missing, [], f"op thiếu nhánh trong task_legacy: {missing}")

    def test_ipamaster_op_is_wired(self):
        self.assertIn('"ipamaster": "ipa_master_crack"', self.src)
        self.assertIn('if op == "ipa_master_crack":', self.src)
        self.assertIn("_ipa_master.crack", self.src)

    def test_u1_family_wired(self):
        self.assertIn('if op in ("u1", "u1net", "u1state", "u1anti"):', self.src)
        self.assertIn('if op == "u1inject":', self.src)
        self.assertIn('if op == "frida_full":', self.src)

    def test_smartrouter_routes_ipamaster(self):
        import smartrouter
        dec = smartrouter.route("crack ipa master di", has_file=True,
                                file_path="/tmp/Demo.ipa")
        self.assertEqual(dec.get("intent"), "ipamaster")
        self.assertEqual(dec.get("op"), "ipa_master_crack")


if __name__ == "__main__":
    unittest.main(verbosity=2)
