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
