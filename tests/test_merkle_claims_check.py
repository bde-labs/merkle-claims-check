import contextlib
import copy
import io
import json
import os
import unittest
from typing import Any, Dict, List, Optional
from unittest import mock

from merkle_claims_check import cli
from merkle_claims_check.abi import bitmap_position, encode_word
from merkle_claims_check.keccak import keccak256
from merkle_claims_check.load import load_bytes
from merkle_claims_check.model import InputError
from merkle_claims_check.trees import hash_pair, oz_tree

NL = chr(10)

HERE = os.path.dirname(os.path.abspath(__file__))
T3 = ["uint256", "address", "uint256"]
UNI_ROOT = "0xbf39f2527a98b135ac6aa69491beca51014d687ea814444f545ac13684e1538c"
OZ_ROOT = "0x9b485a640becad2037d6b90f118b3e8c0befbc99d8d5a9fb1914e11cf03d9d9c"


def sample(name: str) -> str:
    return os.path.join(HERE, "..", "samples", name)


def load_sample(name: str) -> Dict[str, Any]:
    with open(sample(name), "r", encoding="utf-8") as fh:
        return json.load(fh)


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def leaf_of(types: List[str], vals: List[Any], single: bool = False) -> bytes:
    pre = b"".join(encode_word(t, v, "x")[0] for t, v in zip(types, vals))
    return keccak256(pre) if single else keccak256(keccak256(pre))


def five() -> List[List[Any]]:
    return [[i, "0x" + ("%x" % (i + 1)) * 40, (i + 1) * 1000] for i in range(5)]


def make_oz(types: List[str], vals: List[List[Any]], single: bool = False, fields: Optional[Dict[str, int]] = None,
            unsorted: bool = False) -> Dict[str, Any]:
    leaves = [leaf_of(types, v, single) for v in vals]
    n = len(vals)
    if unsorted:
        tree = [b""] * (2 * n - 1)
        for i, lf in enumerate(leaves):
            tree[len(tree) - 1 - i] = lf
        for i in range(len(tree) - 1 - n, -1, -1):
            tree[i] = hash_pair(tree[2 * i + 1], tree[2 * i + 2])
        ti = {k: len(tree) - 1 - k for k in range(n)}
    else:
        tree = oz_tree(leaves)
        order = sorted(range(n), key=lambda k: leaves[k])
        ti = {k: len(tree) - 1 - r for r, k in enumerate(order)}
    key = "leaf_types" if single else "leafEncoding"
    return {
        "kind": "oz-simple-single" if single else "oz-standard-v1",
        "dump": {"format": "standard-v1", key: types, "tree": [hx(x) for x in tree],
                 "values": [{"value": v, "treeIndex": ti[k]} for k, v in enumerate(vals)]},
        "expected_root": hx(tree[0]),
        "fields": fields or {},
    }


def run_doc(data: Dict[str, Any], text: Optional[str] = None) -> Dict[str, Any]:
    raw = (text if text is not None else json.dumps(data)).encode("utf-8")
    return cli.audit(load_bytes("mem.json", raw))


def lines(res: Dict[str, Any], check: Optional[str] = None, sev: Optional[str] = None) -> List[str]:
    return [f.locator + ": " + f.message for f in res["findings"]
            if (check is None or f.check == check) and (sev is None or f.severity == sev)]


def bad(data: Any = None, text: Optional[str] = None) -> str:
    raw = text if text is not None else json.dumps(data)
    with unittest.TestCase().assertRaises(InputError) as cm:
        load_bytes("mem.json", raw.encode("utf-8"))
    return str(cm.exception)


def run_cli(args: List[str]) -> Any:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


class KeccakTests(unittest.TestCase):
    def test_empty_input(self) -> None:
        self.assertEqual(keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_abc_input(self) -> None:
        self.assertEqual(keccak256(b"abc").hex(), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")

    def test_200_byte_input(self) -> None:
        self.assertTrue(keccak256(b"a" * 200).hex().startswith("96ea54061def936c"))


class BitmapTests(unittest.TestCase):
    def test_bitmap_positions(self) -> None:
        for index, want in ((0, (0, 0)), (255, (0, 255)), (256, (1, 0)), (1000, (3, 232)), (65536, (256, 0))):
            with self.subTest(index=index):
                self.assertEqual(bitmap_position(index), want)

    def test_bitmap_info_lines(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["claims"]["0x" + "5" * 40]["index"] = 1000
        self.assertIn("0x" + "5" * 40 + ": index 1000 is word 3 bit 232", lines(run_doc(d), "allocation", "info"))


class OzStandardTests(unittest.TestCase):
    def test_readme_tree_root(self) -> None:
        vals = [["0x" + "11" * 20, "5000000000000000000"], ["0x" + "22" * 20, "2500000000000000000"]]
        d = make_oz(["address", "uint256"], vals)
        self.assertEqual(d["expected_root"], "0xd4dee0beab2d53f2cc83e567171bd2820e49898130a22622b10ead383e90bd77")
        self.assertEqual(lines(run_doc(d), "root"), [])

    def test_five_claims_root(self) -> None:
        d = make_oz(T3, five(), fields={"index": 0, "account": 1, "amount": 2})
        self.assertEqual(d["expected_root"], OZ_ROOT)
        res = run_doc(d)
        self.assertTrue(res["summary"]["root_ok"])
        self.assertEqual(res["summary"]["sum"], 15000)

    def test_first_proof_nodes(self) -> None:
        d = load_sample("valid-oz.json")
        self.assertEqual(d["proofs"][0]["proof"], [
            "0xb00067bd837587be9e2d4fcd9b7347d2ffe501d034ae57df3af10a0e9a147033",
            "0xf0107de2063dd81dfc55326e87ccdef99b015c7b06150f16ab6acabbcf56207f",
            "0x25c686e1b640c9173e9d3df3d89989c35731087a9dc43ae40e95fe77dccaf910"])
        res = run_doc(d)
        self.assertEqual((res["summary"]["proofs_ok"], res["summary"]["proofs_total"]), (5, 5))

    def test_flipped_proof_byte_errors(self) -> None:
        d = load_sample("valid-oz.json")
        first = d["proofs"][0]["proof"][0]
        d["proofs"][0]["proof"][0] = first[:-2] + ("00" if first[-2:] != "00" else "01")
        self.assertEqual(lines(run_doc(d), "proofs", "error"), ["values[0]: proof does not reach the root"])

    def test_unsorted_variant_root(self) -> None:
        d = make_oz(T3, five(), unsorted=True)
        self.assertEqual(d["expected_root"], "0x6031e13d961dd8d856da0e5bac2979211a9e012a6e3c036d03bcc23d4a381c64")
        self.assertEqual(lines(run_doc(d), "root"), [])

    def test_changed_internal_node_errors(self) -> None:
        d = load_sample("valid-oz.json")
        d["dump"]["tree"][1] = hx(keccak256(b"changed"))
        self.assertEqual(lines(run_doc(d), "root", "error"), ["tree: tree[1] is not the hash of tree[3] and tree[4]"])

    def test_wrong_expected_root_errors(self) -> None:
        d = load_sample("valid-oz.json")
        d["expected_root"] = hx(keccak256(b"other"))
        res = run_doc(d)
        self.assertEqual(len(lines(res, "root", "error")), 1)
        self.assertIn("differs from expected_root", lines(res, "root", "error")[0])
        self.assertFalse(res["summary"]["root_ok"])

    def test_changed_value_leaf_errors(self) -> None:
        d = load_sample("valid-oz.json")
        d["dump"]["values"][2]["value"][2] = 3001
        self.assertEqual(len(lines(run_doc(d), "root", "error")), 1)
        self.assertIn("values[2]: leaf differs from tree[", lines(run_doc(d), "root", "error")[0])

    def test_repeated_tree_index_errors(self) -> None:
        d = load_sample("valid-oz.json")
        d["dump"]["values"][1]["treeIndex"] = d["dump"]["values"][0]["treeIndex"]
        self.assertTrue(any("is also used by values[0]" in m for m in lines(run_doc(d), "root", "error")))

    def test_proof_for_value_out_of_range_exits_2(self) -> None:
        d = load_sample("valid-oz.json")
        d["proofs"][0]["value_index"] = 5
        self.assertIn("out of range", bad(d))

    def test_amounts_may_be_decimal_strings(self) -> None:
        d = load_sample("valid-oz.json")
        d["dump"]["values"][0]["value"][2] = "1000"
        d["stated_total"] = "0x3a98"
        res = run_doc(d)
        self.assertEqual(lines(res, "allocation", "error"), [])


class UniswapTests(unittest.TestCase):
    def test_root_and_total(self) -> None:
        d = load_sample("valid-uniswap.json")
        self.assertEqual(d["merkleRoot"], UNI_ROOT)
        self.assertEqual(d["tokenTotal"], "0x3a98")
        res = run_doc(d)
        self.assertEqual(lines(res, None, "error"), [])
        self.assertEqual(res["summary"]["sum"], 15000)

    def test_odd_node_promoted_proof(self) -> None:
        d = load_sample("valid-uniswap.json")
        self.assertEqual(d["claims"]["0x" + "4" * 40]["proof"],
                         ["0x6f328e4199760694d58596b64a439fb3b3a6171c19f098e238d8bcae1b7dba82"])

    def test_wrong_merkle_root(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["merkleRoot"] = hx(keccak256(b"x"))
        res = run_doc(d)
        self.assertTrue(any("rebuilt root" in m and "differs from merkleRoot" in m for m in lines(res, "root", "error")))
        self.assertEqual(len(lines(res, "proofs", "error")), 5)

    def test_wrong_token_total(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["tokenTotal"] = "0x3a99"
        self.assertEqual(lines(run_doc(d), "allocation", "error"),
                         ["file: sum of amounts 15000 differs from the stated total 15001"])

    def test_decimal_token_total_is_accepted(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["tokenTotal"] = "15000"
        self.assertEqual(lines(run_doc(d), None, "error"), [])

    def test_repeated_address_key_with_other_amount(self) -> None:
        text = json.dumps(load_sample("valid-uniswap.json"), indent=1)
        a = "0x" + "1" * 40
        text = text.replace(' "' + a + '": {', ' "' + a + '": {"index": 0, "amount": "0x0002"},' + NL + ' "' + a + '": {', 1)
        res = run_doc({}, text)
        self.assertEqual(lines(res, "allocation", "error"), ["file: repeated JSON key " + json.dumps(a)])

    def test_repeated_index(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["claims"]["0x" + "3" * 40]["index"] = 2
        d["claims"]["0x" + "4" * 40]["index"] = 2
        self.assertTrue(any("repeated index 2" in m for m in lines(run_doc(d), "allocation", "error")))

    def test_zero_amount(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["claims"]["0x" + "5" * 40]["amount"] = "0x0"
        self.assertIn("0x" + "5" * 40 + ": amount must be greater than 0", lines(run_doc(d), "allocation", "error"))

    def test_sparse_indices_warn(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["claims"]["0x" + "5" * 40]["index"] = 5
        self.assertEqual(lines(run_doc(d), "allocation", "warning"), ["file: indices are not exactly 0..4"])

    def test_missing_proof_errors(self) -> None:
        d = load_sample("valid-uniswap.json")
        del d["claims"]["0x" + "2" * 40]["proof"]
        self.assertEqual(lines(run_doc(d), "proofs", "error"), ["0x" + "2" * 40 + ": claim has no proof"])

    def test_oz_shape_root_says_shape_wrong(self) -> None:
        d = load_sample("valid-uniswap.json")
        res = run_doc(d)
        leaves = [e.leaf for e in load_bytes("m", json.dumps(d).encode()).entries]
        d["merkleRoot"] = hx(oz_tree(leaves)[0])
        msgs = lines(run_doc(d), "root", "error")
        self.assertEqual(len(msgs), 1)
        self.assertIn("tree shape is wrong", msgs[0])
        self.assertEqual(lines(res, "root"), [])

    def test_repeated_account_other_case(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["claims"]["0x" + "A" * 40] = {"index": 9, "amount": 1}
        d["claims"]["0x" + "a" * 40] = {"index": 9, "amount": 1}
        msgs = lines(run_doc(d), "allocation", "error")
        self.assertTrue(any("repeated account" in m for m in msgs))
        self.assertTrue(any("repeated index 9" in m for m in msgs))
        self.assertTrue(any("repeated leaf" in m for m in msgs))


class LeafSchemeTests(unittest.TestCase):
    def forged(self) -> Dict[str, Any]:
        return make_oz(["uint256", "uint256"], [[1, 100], [2, 200], [3, 300], [4, 400]], single=True,
                       fields={"amount": 1})

    def test_single_hash_root(self) -> None:
        self.assertEqual(self.forged()["expected_root"],
                         "0xfca0b23e09c3d6c0d8b6e8d4cd4e89b3b80f73262a9170da21ba6cbcb47da0dc")

    def test_forgery_error_values(self) -> None:
        msgs = lines(run_doc(self.forged()), "leaf-scheme", "error")
        self.assertEqual(len(msgs), 1)
        for want in ("56170560972250853569470013491003140577100073961584311736185542895719002937005",
                     "60079001657432022168393562981880033140871552785822620879178621219525338272568",
                     "0x57eb02d1845741f163e34a2ffc1de95ce6c104e6ebf1a0197940c7db85cd8fb5"):
            self.assertIn(want, msgs[0])

    def test_forged_claim_really_verifies(self) -> None:
        d = self.forged()
        tree = [bytes.fromhex(x[2:]) for x in d["dump"]["tree"]]
        a, b = sorted([tree[3], tree[4]])
        forged_leaf = keccak256(a + b)
        self.assertEqual(hash_pair(forged_leaf, tree[2]), tree[0])

    def test_address_word_is_warning_only(self) -> None:
        d = make_oz(["address", "uint256"], [["0x" + "1" * 40, 1], ["0x" + "2" * 40, 2], ["0x" + "3" * 40, 3],
                                             ["0x" + "4" * 40, 4]], single=True, fields={"amount": 1})
        res = run_doc(d)
        self.assertEqual(lines(res, "leaf-scheme", "error"), [])
        self.assertEqual(len(lines(res, "leaf-scheme", "warning")), 1)

    def test_bytes32_words_are_forgeable(self) -> None:
        vals = [["0x" + ("%02x" % i) * 32, "0x" + ("%02x" % (i + 9)) * 32] for i in range(4)]
        msgs = lines(run_doc(make_oz(["bytes32", "bytes32"], vals, single=True)), "leaf-scheme", "error")
        self.assertEqual(len(msgs), 1)

    def test_two_leaf_tree_reports_empty_proof_forgery(self) -> None:
        d = make_oz(["uint256", "uint256"], [[1, 100], [2, 200]], single=True)
        res = run_doc(d)
        msgs = lines(res, "leaf-scheme", "error")
        self.assertEqual(len(msgs), 1)
        tree = [bytes.fromhex(x[2:]) for x in d["dump"]["tree"]]
        a, b = sorted([tree[1], tree[2]])
        self.assertEqual(keccak256(a + b), tree[0])
        self.assertIn(str(int.from_bytes(a, "big")), msgs[0])
        self.assertIn(str(int.from_bytes(b, "big")), msgs[0])
        self.assertIn("verify with proof []", msgs[0])
        self.assertEqual(lines(res, "leaf-scheme", "warning"), [])
        vals_b32 = [["0x" + ("%02x" % i) * 32, "0x" + ("%02x" % (i + 9)) * 32] for i in range(2)]
        msgs_b32 = lines(run_doc(make_oz(["bytes32", "bytes32"], vals_b32, single=True)), "leaf-scheme", "error")
        self.assertEqual(len(msgs_b32), 1)
        self.assertIn("verify with proof []", msgs_b32[0])

    def test_one_leaf_tree_has_no_forgery(self) -> None:
        d = make_oz(["uint256", "uint256"], [[1, 100]], single=True)
        res = run_doc(d)
        self.assertEqual(lines(res, "leaf-scheme", "error"), [])
        self.assertEqual(len(lines(res, "leaf-scheme", "warning")), 1)

    def test_double_hashed_tree_has_no_finding(self) -> None:
        d = make_oz(["uint256", "uint256"], [[1, 100], [2, 200], [3, 300], [4, 400]])
        self.assertEqual(lines(run_doc(d), "leaf-scheme"), [])

    def test_96_byte_single_hash_has_no_finding(self) -> None:
        d = make_oz(["uint256", "uint256", "uint256"], [[i, i, i] for i in range(4)], single=True)
        self.assertEqual(lines(run_doc(d), "leaf-scheme"), [])

    def test_uniswap_has_no_finding(self) -> None:
        self.assertEqual(lines(run_doc(load_sample("valid-uniswap.json")), "leaf-scheme"), [])


class InputTests(unittest.TestCase):
    def test_invalid_json(self) -> None:
        self.assertEqual(bad(text="{"), "invalid JSON")

    def test_top_level_array(self) -> None:
        self.assertEqual(bad([]), "top level must be an object")

    def test_unknown_kind(self) -> None:
        self.assertEqual(bad({"kind": "foo"}), "unknown kind")

    def test_unsupported_type_string(self) -> None:
        d = load_sample("valid-oz.json")
        d["dump"]["leafEncoding"][1] = "string"
        self.assertIn("unsupported type string", bad(d))

    def test_31_byte_node(self) -> None:
        d = load_sample("valid-oz.json")
        d["dump"]["tree"][2] = d["dump"]["tree"][2][:-2]
        self.assertIn("must be 32 bytes", bad(d))

    def test_malformed_hex(self) -> None:
        d = load_sample("valid-oz.json")
        d["dump"]["tree"][2] = "0xzz"
        self.assertIn("malformed hex", bad(d))

    def test_index_too_large(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["claims"]["0x" + "1" * 40]["index"] = 2 ** 256
        self.assertIn("between 0 and 2**256-1", bad(d))

    def test_tree_length_mismatch(self) -> None:
        d = load_sample("valid-oz.json")
        d["dump"]["tree"].pop()
        self.assertEqual(bad(d), "tree length must be 2 x values - 1")

    def test_fraction_is_rejected(self) -> None:
        text = json.dumps(load_sample("valid-uniswap.json")).replace('"index": 0', '"index": 0.5', 1)
        self.assertEqual(bad(text=text), "invalid JSON")

    def test_negative_amount_is_rejected(self) -> None:
        d = load_sample("valid-uniswap.json")
        d["claims"]["0x" + "1" * 40]["amount"] = -1
        self.assertIn("between 0 and 2**256-1", bad(d))

    def test_field_position_type_is_checked(self) -> None:
        d = load_sample("valid-oz.json")
        d["fields"]["account"] = 0
        self.assertIn("fields.account must point at a address position", bad(d))

    def test_file_over_size_limit(self) -> None:
        with self.assertRaises(InputError):
            load_bytes("mem.json", b" " * 500001)

    def test_empty_values_rejected(self) -> None:
        d = load_sample("valid-oz.json")
        d["dump"]["tree"], d["dump"]["values"] = [], []
        self.assertEqual(bad(d), "values must hold 1 to 2000 entries")

    def test_non_list_proofs_rejected(self) -> None:
        for invalid in (None, 5, True, {}, "abc"):
            with self.subTest(invalid=invalid):
                d = load_sample("valid-oz.json")
                d["proofs"] = invalid
                self.assertEqual(bad(d), "proofs must be a list")
        omitted = load_sample("valid-oz.json")
        del omitted["proofs"]
        res = run_doc(omitted)
        self.assertEqual((res["summary"]["proofs_ok"], res["summary"]["proofs_total"]), (0, 0))


class CliTests(unittest.TestCase):
    def test_unknown_flag_exits_2(self) -> None:
        code, out, err = run_cli(["--verbose", sample("valid-oz.json")])
        self.assertEqual((code, out, err), (2, "", "error: expected [--json] FILE..." + NL))

    def test_no_files_exits_2(self) -> None:
        self.assertEqual(run_cli([])[0], 2)

    def test_valid_samples_exit_0(self) -> None:
        code, out, err = run_cli([sample("valid-oz.json"), sample("valid-uniswap.json")])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("file summary: leaves=5 root=ok proofs=5/5 sum=15000 stated_total=15000", out)
        self.assertTrue(out.endswith("files: 2, errors: 0, warnings: 0" + NL))

    def test_fail_sample_exits_1(self) -> None:
        code, out, err = run_cli([sample("fail.json")])
        self.assertEqual(code, 1)
        self.assertTrue(out.endswith("files: 1, errors: 7, warnings: 1" + NL))
        self.assertIn("repeated JSON key", out)
        self.assertIn("amount must be greater than 0", out)

    def test_fail_oz_sample_exits_1(self) -> None:
        code, out, err = run_cli([sample("fail-oz.json")])
        self.assertEqual(code, 1)
        self.assertTrue(out.endswith("files: 1, errors: 2, warnings: 0" + NL))

    def test_forgery_sample_exits_1(self) -> None:
        code, out, err = run_cli([sample("forgery.json")])
        self.assertEqual(code, 1)
        self.assertIn("leaf-scheme error", out)

    def test_json_output_parses(self) -> None:
        code, out, err = run_cli(["--json", sample("valid-uniswap.json")])
        data = json.loads(out)
        self.assertEqual((code, data["errors"], data["warnings"]), (0, 0, 0))
        self.assertEqual(data["files"][0]["summary"]["leaves"], 5)
        self.assertEqual(data["files"][0]["findings"][0]["check"], "allocation")

    def test_missing_file_exits_2(self) -> None:
        code, out, err = run_cli([sample("nope.json")])
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.endswith(": cannot read the file" + NL))

    def test_all_files_are_checked_before_printing(self) -> None:
        code, out, err = run_cli([sample("fail.json"), sample("nope.json")])
        self.assertEqual((code, out), (2, ""))

    def test_keccak_self_test_failure_exits_2(self) -> None:
        with mock.patch.object(cli, "self_test", return_value=False):
            code, out, err = run_cli([sample("valid-oz.json")])
        self.assertEqual((code, out, err), (2, "", "error: keccak self-test failed" + NL))

    def test_finding_line_format(self) -> None:
        code, out, err = run_cli([sample("fail-oz.json")])
        self.assertIn(sample("fail-oz.json") + ":tree root error: tree[1] is not the hash of tree[3] and tree[4]" + NL, out)


if __name__ == "__main__":
    unittest.main()
