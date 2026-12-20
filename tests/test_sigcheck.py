import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sigcheck  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = sigcheck.main(argv)
    return code, buf.getvalue()


def findings_for(path):
    with open(path, "r", encoding="utf-8") as fh:
        return sigcheck.analyse(fh.read())


class Examples(unittest.TestCase):
    def test_vulnerable_example_is_high(self):
        fs = findings_for(os.path.join(ROOT, "examples/vulnerable/VaultFragments.sol"))
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["severity"], "HIGH")
        self.assertFalse(fs[0]["binds"]["nonce"])
        self.assertFalse(fs[0]["binds"]["deadline"])
        self.assertIn("nonce", fs[0]["missing"])

    def test_fixed_example_is_ok(self):
        fs = findings_for(os.path.join(ROOT, "examples/fixed/VaultFragments.sol"))
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["severity"], "OK")
        for key in ("nonce", "deadline", "chainid", "verifying_contract"):
            self.assertTrue(fs[0]["binds"][key], key)

    def test_strict_exits_nonzero_on_vulnerable(self):
        code, _ = run(["--strict", os.path.join(ROOT, "examples/vulnerable")])
        self.assertEqual(code, 1)

    def test_strict_exits_zero_on_fixed(self):
        code, _ = run(["--strict", os.path.join(ROOT, "examples/fixed")])
        self.assertEqual(code, 0)


class Honesty(unittest.TestCase):
    """The tool must not overstate. These are the cases where it must stay quiet."""

    def test_recovery_primitive_is_info_not_high(self):
        src = """
        library ECDSA {
            function recover(bytes32 hash, bytes memory signature) internal pure returns (address) {
                (address recovered, RecoverError err, bytes32 e) = tryRecover(hash, signature);
                require(err == RecoverError.NoError);
                return recovered;
            }
            function tryRecover(bytes32 hash, bytes memory sig) internal pure returns (address, RecoverError, bytes32) {
                return ecrecover(hash, uint8(sig[64]), bytes32(sig[0:32]), bytes32(sig[32:64]));
            }
        }
        """
        fs = sigcheck.analyse(src)
        self.assertTrue(fs)
        for f in fs:
            self.assertEqual(f["severity"], "INFO", f)

    def test_unknown_digest_is_info_not_high(self):
        src = """
        contract C {
            function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s, address expected) external view {
                address signer = ecrecover(h, v, r, s);
                require(signer == expected);
            }
        }
        """
        fs = sigcheck.analyse(src)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["severity"], "INFO")

    def test_commented_out_code_is_not_reported(self):
        src = """
        contract C {
            // address s = ecrecover(d, v, r, s2);
            /* function oldVerify(bytes32 d) internal { ecrecover(d, 27, 0, 0); } */
            function real(bytes32 d) internal pure returns (address) { return address(0); }
        }
        """
        self.assertEqual(sigcheck.analyse(src), [])

    def test_domain_separator_counts_as_chain_and_contract_binding(self):
        src = """
        contract C is EIP712 {
            function go(bytes32 id, uint256 nonce, uint256 deadline, bytes calldata sig) external {
                bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(id, nonce, deadline)));
                address signer = ECDSA.recover(digest, sig);
                require(signer == owner);
            }
        }
        """
        fs = sigcheck.analyse(src)
        self.assertEqual(fs[0]["severity"], "OK", fs[0])
        self.assertTrue(fs[0]["binds"]["chainid"])
        self.assertTrue(fs[0]["binds"]["verifying_contract"])

    def test_missing_deadline_only_is_medium_when_domain_present(self):
        src = """
        contract C is EIP712 {
            function go(bytes32 id, uint256 nonce, bytes calldata sig) external {
                bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(id, nonce)));
                address signer = ECDSA.recover(digest, sig);
                require(signer == owner);
            }
        }
        """
        fs = sigcheck.analyse(src)
        self.assertEqual(fs[0]["severity"], "MEDIUM", fs[0])


class Output(unittest.TestCase):
    def test_json_output_is_parseable(self):
        code, out = run(["--json", os.path.join(ROOT, "examples/vulnerable")])
        data = json.loads(out)
        self.assertEqual(data["high"], 1)
        self.assertEqual(len(data["findings"]), 1)
        self.assertIn("file", data["findings"][0])

    def test_no_findings_message(self):
        code, out = run([os.path.join(ROOT, "examples")])
        self.assertIn("verification site", out)


if __name__ == "__main__":
    unittest.main()


class ScannerInternals(unittest.TestCase):
    """The source scanner, tested directly.

    These functions decide what the rest of the tool is allowed to see, so a
    mistake here is invisible in a report: a comment that is not stripped hides
    a real check, and a string that is stripped removes one. Mutation testing
    found this area unguarded, which is why the tests below assert exact output
    rather than "it ran".
    """

    def test_line_comment_becomes_spaces_and_keeps_the_newline(self):
        src = 'a // hidden\nb'
        self.assertEqual(sigcheck.strip_comments(src), "a" + " " * 10 + "\nb")

    def test_block_comment_is_replaced_and_keeps_its_newlines(self):
        src = "a /* x\ny */ b"
        self.assertEqual(sigcheck.strip_comments(src), "a     \n     b")

    def test_string_contents_survive(self):
        src = 'require(x == "a // b", "no");'
        self.assertEqual(sigcheck.strip_comments(src), src)

    def test_escaped_quote_does_not_end_the_string(self):
        src = r'require(x == "a\"b // c");'
        self.assertEqual(sigcheck.strip_comments(src), src)

    def test_comment_marker_inside_a_string_is_not_a_comment(self):
        src = 'f("/* not a comment */");'
        self.assertEqual(sigcheck.strip_comments(src), src)

    def test_line_count_is_preserved(self):
        src = "one\n// two\n/* three\nfour */\nfive\n"
        self.assertEqual(sigcheck.strip_comments(src).count("\n"), src.count("\n"))

    def test_unterminated_block_comment_does_not_crash(self):
        self.assertEqual(sigcheck.strip_comments("a /* b")[0], "a")

    def test_unterminated_string_does_not_crash(self):
        self.assertEqual(sigcheck.strip_comments('f("abc')[0], "f")

    def test_backslash_at_the_end_of_a_string_does_not_crash(self):
        self.assertTrue(sigcheck.strip_comments('f("a\\').startswith("f("))

    def test_nested_braces_keep_the_whole_body(self):
        src = "function f() { if (x) { y(); } z(); }"
        bodies = list(sigcheck.find_function_bodies(src))
        self.assertEqual(len(bodies), 1)
        self.assertEqual(bodies[0][2], "{ if (x) { y(); } z(); }")

    def test_a_declaration_without_a_body_is_not_a_function(self):
        src = "function f() external returns (uint256);"
        self.assertEqual(list(sigcheck.find_function_bodies(src)), [])

    def test_an_unclosed_body_does_not_crash(self):
        src = "function f() { if (x) {"
        bodies = list(sigcheck.find_function_bodies(src))
        self.assertEqual(len(bodies), 1)

    def test_split_top_level_keeps_nested_commas_together(self):
        self.assertEqual(
            sigcheck.split_top_level("a, f(b, c), d"),
            ["a", "f(b, c)", "d"],
        )

    def test_split_top_level_ignores_a_trailing_empty_part(self):
        self.assertEqual(sigcheck.split_top_level("a, b, "), ["a", "b"])

    def test_typehash_requires_a_matching_field_name(self):
        src = 'keccak256("Order(address maker,uint256 amount)")'
        self.assertEqual(sigcheck.typehash_fields(src, ["maker", "amount"])[0],
                         "Order(address maker,uint256 amount)")
        self.assertEqual(sigcheck.typehash_fields(src, ["nothing", "here"]), (None, []))

    def test_the_highest_scoring_typehash_wins(self):
        src = ('keccak256("A(address maker)") keccak256("B(address maker,uint256 amount)")')
        text, _ = sigcheck.typehash_fields(src, ["maker", "amount"])
        self.assertEqual(text, "B(address maker,uint256 amount)")

    def test_a_tie_keeps_the_first_typehash(self):
        src = 'keccak256("A(address maker)") keccak256("B(address maker)")'
        text, _ = sigcheck.typehash_fields(src, ["maker"])
        self.assertEqual(text, "A(address maker)")

    def test_a_typehash_without_parentheses_is_skipped(self):
        src = 'keccak256("no fields here")'
        self.assertEqual(sigcheck.typehash_fields(src, ["no"]), (None, []))

    def test_line_of_counts_from_one(self):
        self.assertEqual(sigcheck.line_of("a\nb\nc", 0), 1)
        self.assertEqual(sigcheck.line_of("a\nb\nc", 2), 2)
