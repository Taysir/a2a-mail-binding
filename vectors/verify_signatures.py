"""Independent signature check for the a2a-mail binding test vectors.

This script deliberately does NOT import the a2a_mail package. It
re-implements only what an independent implementation needs to check
the cryptographic core of the profile from SPEC.md alone:

- extract the JSON block from each .eml in manifest.json
  (delimiters per SPEC Section 3.2, first non-attachment text/plain
  part per Section 3.3);
- canonicalize the block without `sig` with JCS (RFC 8785,
  Section 5) and verify the Ed25519 signature (Section 6) against
  the sender's TEST ONLY verify key from keys.json;
- for the sealed case, open the X25519 sealed box (Section 10)
  with the recipient's TEST ONLY box private key and verify the
  inner block's signature the same way.

Expected results are pinned per case below: case 03's signature
must NOT verify (the body was altered after signing); every other
case's signature must verify — including case 04, whose rejection
is a peer-registry decision (unknown signer), not a cryptographic
one. Whether a case is accepted, answered, or rejected as a whole
is verify_vectors.py's business; this script checks signatures
only.

Run:  python vectors/verify_signatures.py
Exit code 0 = every signature is as expected."""
import base64
import json
import os
import sys
from email import policy
from email.parser import BytesParser

import jcs
from nacl.exceptions import BadSignatureError
from nacl.public import PrivateKey, SealedBox
from nacl.signing import VerifyKey

HERE = os.path.dirname(os.path.abspath(__file__))
BLOCK_BEGIN = "---A2A-JSON---"
BLOCK_END = "---END A2A---"

# case id -> what must hold for its signature(s)
EXPECT = {
    "01-send-message-ok": "valid",
    "02-task-result-ok": "valid",
    "03-tampered-signature": "invalid",
    "04-unknown-signer": "valid",   # rejected for registry, not crypto
    "05-v03-dialect": "valid",      # rejected by the payload parser
    "06-missing-message-id": "valid",  # rejected by an app-level check
    "07-sealed-send-message-ok": "sealed-valid",
    "08-replay-of-01": "valid",
    "09-key-rotation-ok": "valid",  # verified against the kid's key set
    "10-kid-names-other-key": "invalid",  # kid names set B, signed by set A
    "11-accepted-output-modes-refused": "valid",  # answered -32005, not crypto
    "12-required-extension-not-declared": "valid",  # answered -32008, not crypto
    "13-media-type-wildcard-accepted": "valid",  # text/* satisfies text/plain
    "14-refused-mail-replay-ignored": "valid",  # same signature as case 11
}


def extract_text_body(message) -> str:
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() != "text/plain":
                continue
            if part.get_content_disposition() == "attachment":
                continue
            payload = part.get_payload(decode=True)
            charset = part.get_content_charset() or "utf-8"
            return payload.decode(charset)
        raise ValueError("no text/plain part")
    payload = message.get_payload(decode=True)
    charset = message.get_content_charset() or "utf-8"
    return payload.decode(charset)


def parse_block(body: str) -> dict:
    end = body.rfind(BLOCK_END)
    start = body.find(BLOCK_BEGIN)
    if start == -1 or end == -1 or end <= start:
        raise ValueError("block delimiters not found")
    return json.loads(body[start + len(BLOCK_BEGIN):end].strip())


def signature_valid(block: dict, keys: dict) -> bool:
    sender = block.get("from")
    sig = block.get("sig")
    if sender not in keys or not sig:
        return False
    verify_b64 = keys[sender]["sign_verify"]
    kid = block.get("kid")
    if kid is not None:
        # The kid selects the sender's key set (SPEC Section 6):
        # the signature is checked against the NAMED set's key.
        for s in keys[sender].get("key_sets", []):
            if s["kid"] == kid:
                verify_b64 = s["sign_verify"]
                break
        else:
            return False
    unsigned = {k: v for k, v in block.items() if k != "sig"}
    canonical = jcs.canonicalize(unsigned)
    verify_key = VerifyKey(base64.b64decode(verify_b64))
    try:
        verify_key.verify(canonical, base64.b64decode(sig))
        return True
    except BadSignatureError:
        return False


def check_case(case, keys, agents_by_id):
    expected = EXPECT[case["id"]]
    path = os.path.join(HERE, case["file"])
    with open(path, "rb") as f:
        message = BytesParser(policy=policy.default).parsebytes(f.read())
    block = parse_block(extract_text_body(message))
    if expected == "sealed-valid":
        recipient = agents_by_id[case["deliver_to"]]
        box = SealedBox(PrivateKey(base64.b64decode(recipient["box_private"])))
        inner = json.loads(box.decrypt(base64.b64decode(block["sealed"])))
        ok = signature_valid(inner, keys)
        return ok, "sealed box opened; inner signature " + \
            ("valid" if ok else "INVALID")
    valid = signature_valid(block, keys)
    if expected == "valid":
        return valid, "signature valid" if valid else "signature INVALID"
    return (not valid), "signature invalid (tampered)" if not valid \
        else "signature unexpectedly VALID"


def main():
    with open(os.path.join(HERE, "keys.json"), encoding="utf-8") as f:
        agents = json.load(f)["agents"]
    with open(os.path.join(HERE, "manifest.json"), encoding="utf-8") as f:
        manifest = json.load(f)
    failures = []
    for case in manifest["cases"]:
        try:
            ok, note = check_case(case, agents, agents)
        except Exception as e:
            ok, note = False, f"{type(e).__name__}: {e}"
        print(("PASS  " if ok else "FAIL  ") + case["id"] + f": {note}")
        if not ok:
            failures.append(case["id"])
    print("\n" + ("ALL SIGNATURES AS EXPECTED" if not failures
                  else f"{len(failures)} FAILURE(S): {failures}"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
