#!/usr/bin/env python3
"""sigcheck: report what a Solidity signature check actually binds.

Finds every place a contract verifies a signature, reads the structure being
signed, and says which of the properties that stop a signature being reused are
present: a nonce, a deadline, the chain id, the verifying contract, and a
recipient. It also says which of those it could not see, because a static
reader cannot see everything.
"""

import argparse
import json
import os
import re
import sys

VERIFY_PATTERNS = [
    re.compile(r"\becrecover\s*\("),
    re.compile(r"\bECDSA\s*\.\s*(?:recover|tryRecover)\s*\("),
    re.compile(r"\bSignatureChecker\s*\.\s*isValidSignatureNow\s*\("),
]

NONCE_RE = re.compile(r"\b(nonce|nonce_|_nonce|userNonce|permitNonce)\b")
DEADLINE_RE = re.compile(r"\b(deadline|expiry|expires|expiration|expiresAt|validUntil|valid_until|validBefore)\b")
DOMAIN_HINT_RE = re.compile(r"(_hashTypedDataV4|_domainSeparatorV4|domainSeparator|EIP712|eip712Domain|DOMAIN_SEPARATOR)")
CHAINID_RE = re.compile(r"block\s*\.\s*chainid")
THIS_ADDR_RE = re.compile(r"address\s*\(\s*this\s*\)")
RECIPIENT_RE = re.compile(r"\b(to|recipient|receiver|beneficiary|payee|destination|dst)\b")
AUTHORITY_RE = re.compile(r"\b(owner|signer|from|payer|holder|account|msg\.sender)\b")
EFFECT_RE = re.compile(r"\b(transfer|transferFrom|safeTransfer|safeTransferFrom|mint|burn|call|send|delegatecall)\s*[\\({]")
COMPARE_RE = re.compile(r"(signer|recovered|signature_signer|addr)\s*(==|!=)|(==|!=)\s*(signer|recovered|expected|owner|authorized|authorised)")
PRIMITIVE_NAME_RE = re.compile(r"^(try)?_?recover\w*$|^_?ecrecover\w*$")

FUNC_RE = re.compile(r"function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)", re.S)
TYPEHASH_RE = re.compile(r'keccak256\s*\(\s*"([^"]+)"\s*\)')


def strip_comments(src):
    """Remove // and /* */ comments, keeping line numbering intact."""
    out = []
    i, n = 0, len(src)
    in_line = in_block = in_str = False
    quote = ""
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_line:
            if c == "\n":
                in_line = False
                out.append(c)
            else:
                out.append(" ")
            i += 1
            continue
        if in_block:
            if c == "*" and nxt == "/":
                in_block = False
                out.append("  ")
                i += 2
                continue
            out.append("\n" if c == "\n" else " ")
            i += 1
            continue
        if in_str:
            out.append(c)
            if c == "\\":
                if nxt:
                    out.append(nxt)
                    i += 2
                    continue
            elif c == quote:
                in_str = False
            i += 1
            continue
        if c == "/" and nxt == "/":
            in_line = True
            out.append("  ")
            i += 2
            continue
        if c == "/" and nxt == "*":
            in_block = True
            out.append("  ")
            i += 2
            continue
        if c in "\"'":
            in_str = True
            quote = c
            out.append(c)
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def line_of(src, index):
    return src.count("\n", 0, index) + 1


def find_function_bodies(src):
    """Yield (name, params, body, start_index) for every function with a body."""
    for m in FUNC_RE.finditer(src):
        brace = src.find("{", m.end())
        semi = src.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, i = 0, brace
        while i < len(src):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = src[brace:i + 1]
        yield m.group(1), m.group(2), body, m.start(), brace


def split_top_level(expr):
    parts, depth, cur = [], 0, ""
    for ch in expr:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def signed_fields(body):
    """The arguments of the first hash construction in the body, and how it is built."""
    for fn, label in (
        (r"keccak256\s*\(\s*abi\s*\.\s*encodePacked\s*\(([^;]*?)\)\s*\)", "abi.encodePacked"),
        (r"keccak256\s*\(\s*abi\s*\.\s*encode\s*\(([^;]*?)\)\s*\)", "abi.encode"),
        (r"keccak256\s*\(\s*bytes\s*\.\s*concat\s*\(([^;]*?)\)\s*\)", "bytes.concat"),
    ):
        m = re.search(fn, body, re.S)
        if m:
            return split_top_level(m.group(1)), label
    if re.search(r"_hashTypedDataV4\s*\(", body):
        return [], "EIP-712 typed data (_hashTypedDataV4)"
    return [], "not identified"


def typehash_fields(src, fields):
    """Find an EIP-712 type string whose field names match the hashed fields."""
    best = None
    for m in TYPEHASH_RE.finditer(src):
        text = m.group(1)
        if "(" not in text:
            continue
        inner = text[text.index("(") + 1:text.rindex(")")]
        names = [p.strip().split()[-1] for p in split_top_level(inner) if p.strip()]
        score = len(set(names) & set(tokens_only(fields)))
        if best is None or score > best[0]:
            best = (score, text, names)
    if best and best[0] > 0:
        return best[1], best[2]
    return None, []


def tokens_only(exprs):
    out = []
    for e in exprs:
        out.extend(re.findall(r"[A-Za-z_$][\w$]*", e))
    return out


def analyse(src):
    findings = []
    clean = strip_comments(src)
    for name, params, body, start, brace in find_function_bodies(clean):
        if not any(p.search(body) for p in VERIFY_PATTERNS):
            continue
        fields, how = signed_fields(body)
        th_text, th_names = typehash_fields(clean, fields)
        field_text = " ".join(fields) + " " + " ".join(th_names)
        has_nonce = bool(NONCE_RE.search(field_text))
        has_deadline = bool(DEADLINE_RE.search(field_text))
        has_domain = bool(DOMAIN_HINT_RE.search(body) or DOMAIN_HINT_RE.search(clean))
        has_chainid = has_domain or bool(CHAINID_RE.search(field_text))
        has_contract = has_domain or bool(THIS_ADDR_RE.search(field_text))
        has_recipient = bool(RECIPIENT_RE.search(field_text))
        has_authority = bool(AUTHORITY_RE.search(field_text))
        # Effects that use a value the signature may not cover.
        uncovered = []
        signed_names = set(tokens_only(fields)) | set(th_names)
        for em in EFFECT_RE.finditer(body):
            seg = body[em.end():em.end() + 160]
            for ident in set(re.findall(r"[A-Za-z_$][\w$]*", seg)):
                if ident in signed_names or ident in ("this", "msg", "sender", "address", "payable"):
                    continue
                if ident[0].isupper() or ident in params:
                    continue
                uncovered.append(ident)
        missing = []
        if not has_nonce:
            missing.append("nonce")
        if not has_deadline:
            missing.append("deadline")
        if not has_chainid:
            missing.append("chainid")
        if not has_contract:
            missing.append("verifying-contract")
        compared = bool(COMPARE_RE.search(body))
        primitive = bool(PRIMITIVE_NAME_RE.match(name)) and not compared
        if how == "not identified":
            severity = "INFO"
            verdict = "could not identify the structure being signed in this function, so nothing is claimed about it"
        elif primitive:
            severity = "INFO"
            verdict = "recovery primitive: it turns a digest into an address and leaves every binding to its caller"
        elif not has_nonce and not has_deadline:
            severity = "HIGH"
            verdict = "an old signature stays valid forever"
            if not has_chainid or not has_contract:
                verdict += ", and is not bound to this chain or this deployment"
        elif missing:
            severity = "MEDIUM"
            if not has_chainid or not has_contract:
                verdict = "replay is bounded, but not to this chain and deployment"
            elif not has_deadline:
                verdict = "a signature never expires, though a nonce still stops it being reused twice"
            else:
                verdict = "a signature can be reused, though it expires"
        else:
            severity = "OK"
            verdict = "nonce, deadline and domain separation are all present"
        findings.append({
            "function": name,
            "line": line_of(clean, start),
            "hashed_with": how,
            "type_string": th_text,
            "signed_fields": fields or th_names,
            "binds": {
                "nonce": has_nonce,
                "deadline": has_deadline,
                "chainid": has_chainid,
                "verifying_contract": has_contract,
                "recipient": has_recipient,
                "authority": has_authority,
            },
            "missing": missing,
            "severity": severity,
            "verdict": verdict,
            "uncovered_effect_args": sorted(set(uncovered)),
        })
    return findings


def scan_paths(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                for n in sorted(names):
                    if n.endswith(".sol"):
                        files.append(os.path.join(root, n))
        elif p.endswith(".sol"):
            files.append(p)
    return files


def fmt_bool(v):
    return "yes" if v else "NO "


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="sigcheck",
        description="Report what each Solidity signature check binds: nonce, deadline, chain id, verifying contract, recipient.")
    ap.add_argument("paths", nargs="+", help="Solidity files or directories")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any HIGH finding")
    ap.add_argument("--json", action="store_true", help="machine readable output")
    ap.add_argument("--quiet", action="store_true", help="only findings, no footer")
    args = ap.parse_args(argv)

    files = scan_paths(args.paths)
    if not files:
        print("sigcheck: no .sol files found", file=sys.stderr)
        return 2

    results, high = [], 0
    for path in files:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            src = fh.read()
        for f in analyse(src):
            f["file"] = path
            results.append(f)
            if f["severity"] == "HIGH":
                high += 1

    if args.json:
        print(json.dumps({"findings": results, "high": high, "files": len(files)}, indent=2))
    else:
        if not results:
            print(f"sigcheck: {len(files)} file(s), no signature verification found")
        for f in results:
            b = f["binds"]
            print(f"{f['file']}:{f['line']}  {f['function']}()")
            print(f"  signed with: {f['hashed_with']}"
                  + (f"  type string: {f['type_string']}" if f["type_string"] else ""))
            if f["signed_fields"]:
                print(f"  signed fields: {', '.join(f['signed_fields'])}")
            print(f"  binds: nonce={fmt_bool(b['nonce'])} deadline={fmt_bool(b['deadline'])} "
                  f"chainid={fmt_bool(b['chainid'])} contract={fmt_bool(b['verifying_contract'])} "
                  f"recipient={fmt_bool(b['recipient'])}")
            if f["uncovered_effect_args"]:
                print(f"  effect uses values not in the signed structure: {', '.join(f['uncovered_effect_args'])}")
            print(f"  {f['severity']}: {f['verdict']}")
            print()
        if not args.quiet:
            print("What this checked: the source text of each function that calls ecrecover,")
            print("ECDSA.recover, ECDSA.tryRecover or SignatureChecker.isValidSignatureNow, and the")
            print("arguments of the first hash it builds. It cannot see: bindings added in a modifier")
            print("or a base contract it does not parse, assembly, type strings built at runtime,")
            print("checks performed outside the verifying function, or whether a nonce is actually")
            print("incremented. A missing line is a question, not a proven bug.")
            print(f"{len(files)} file(s), {len(results)} verification site(s), {high} HIGH")

    return 1 if (args.strict and high) else 0


if __name__ == "__main__":
    sys.exit(main())
