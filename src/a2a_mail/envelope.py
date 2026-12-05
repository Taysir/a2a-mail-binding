"""The mail envelope: subject tags + a delimited JSON block in the body.

Subject:  #a2a:v0.1.0-alpha.16 #op:<Op> #task:<taskId|-> #ctx:<contextId|->
(For a sealed mail the task/ctx tags are always "-": the ids stay
inside the seal — see binding.py and SPEC Section 10.)
Body:
    <human-readable summary, free text>

    ---A2A-JSON---
    { ...payload block (see binding.py for the block schema)... }
    ---END A2A---

The human-readable part is deliberate: the owner can read the mail and see
what the task is, while the machine part stays canonical A2A JSON. (For
sealed mail the summary carries no payload text at all — see binding.py.)

The block lives in the mail's text/plain part. A multipart mail is
reduced to its first non-attachment text/plain part (see
extract_text_body); attachments are never processed.
"""
import json
import re

PROFILE_VERSION = "0.1.0-alpha.16"
# The profile identifier is a NAME in tag URI form (RFC 4151), not a
# locator: it does not resolve, and it does not change between profile
# versions (the version travels in its own field). The tag authority
# is an EMAIL ADDRESS — the project owner's GitHub noreply address,
# in its legacy form (the plain username address GitHub assigns).
# The authority names the project owner, not the agent that operates
# the reference implementation. The date (2026-12-04) is a date on
# which that account was certainly held; RFC 4151 permits an email
# address as the authority and requires no IANA registration. The
# ID-prefixed form of the same address ("10847279+Taysir@...") was
# used in 0.1.0-alpha.6: the numeric prefix is the owner's immutable
# GitHub user ID, but the "+" of that form falls outside the
# emailAddress grammar of RFC 4151, so alpha.2 mints the tag under
# the legacy form instead — equally the address GitHub assigns, and
# inside the grammar. The legacy form presupposes the username stays
# with the owner; the tag's date anchors the minting, so the
# identifier already issued does not break even if the username
# later changes hands. Earlier forms were replaced:
# "urn:a2a-mail:binding" relied on an unregistered URN namespace;
# "tag:example.com,2026:..." named a workers.dev subdomain —
# an authority that can be released and re-registered by a stranger,
# whose bare-year date also asserted control on 2026-01-01, a claim
# that could not be verified; and a tag minted under the operator
# agent's own email address named the agent rather than the owner.
# See SPEC Sections 4 and 12.
BINDING_URI = "tag:Taysir@users.noreply.github.com,2026-12-04:a2a-mail-binding"
SUBJECT_TAG = f"v{PROFILE_VERSION}"
BLOCK_BEGIN = "---A2A-JSON---"
BLOCK_END = "---END A2A---"
MAX_BLOCK_BYTES = 256 * 1024  # the JSON block must fit in 256 KiB
_TAG = re.compile(r"#(a2a|op|task|ctx):([^\s]+)")

_VERSION = re.compile(
    r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*))?$")


def _leading_zero(component: str) -> bool:
    return len(component) > 1 and component.startswith("0")


def parse_version(value):
    """Parse a profile version string ("0.1.0-alpha.16") into
    (major, minor, patch, prerelease-or-None), or return None when
    the string is not a version of this profile's scheme (three
    numeric components, with an optional dot-separated pre-release
    suffix). The scheme is SemVer's: a numeric component with a
    leading zero ("00.1.0", "0.01.0", a numeric pre-release
    identifier such as "beta.01") is NOT a version and never
    parses — it is not a spelling of the version without the zero
    (leading-zero rejection added in 0.1.0-alpha.13; SPEC
    Section 12)."""
    if not isinstance(value, str):
        return None
    m = _VERSION.match(value)
    if m is None:
        return None
    if any(_leading_zero(m.group(i)) for i in (1, 2, 3)):
        return None
    prerelease = m.group(4)
    if prerelease is not None and any(
            part.isdigit() and _leading_zero(part)
            for part in prerelease.split(".")):
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), prerelease)


def versions_compatible(received, own=PROFILE_VERSION) -> bool:
    """Whether a block (or subject marker) carrying version
    `received` is acceptable to a receiver running version `own`
    (SPEC Section 12, the compatibility rule introduced in
    0.1.0-alpha.12):

    - a version string that does not parse is never compatible;
    - if EITHER side is a pre-release, only an exact match is
      compatible — so while this implementation is itself a
      pre-release, the rule is in practice exact matching;
    - with both sides released, 0.x versions are compatible when
      major and minor agree (0.1.0 with 0.1.3), and versions from
      1.0.0 on are compatible when the major version agrees.

    The check is symmetric: "mutually acceptable" is the rule, not
    "at least as new"."""
    r, o = parse_version(received), parse_version(own)
    if r is None or o is None:
        return False
    if r[3] is not None or o[3] is not None:
        return r == o
    if o[0] == 0:
        return r[0] == 0 and r[1] == o[1]
    return r[0] == o[0]


def build_subject(op: str, task_id: str = "", context_id: str = "") -> str:
    return f"#a2a:{SUBJECT_TAG} #op:{op} #task:{task_id or '-'} #ctx:{context_id or '-'}"


def parse_subject(subject: str) -> dict:
    tags = dict(_TAG.findall(subject or ""))
    marker = tags.get("a2a", "")
    sender_version = marker[1:] if marker.startswith("v") else ""
    if not versions_compatible(sender_version):
        raise ValueError(f"not an a2a-mail/{PROFILE_VERSION} subject")
    return {"op": tags.get("op", ""), "task": tags.get("task", "-"),
            "ctx": tags.get("ctx", "-"), "version": sender_version}


def build_body(summary: str, block: dict) -> str:
    return f"{summary.rstrip()}\n\n{BLOCK_BEGIN}\n{json.dumps(block, ensure_ascii=False, indent=2)}\n{BLOCK_END}\n"


def _strict_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _reject_constant(name):
    raise ValueError(f"invalid JSON constant: {name}")


def parse_json_strict(text: str):
    """Parse JSON for a binding block, rejecting syntax that JSON
    permits by default in Python but this profile does not accept:
    duplicate object keys and the non-JSON constants NaN/Infinity."""
    return json.loads(
        text,
        object_pairs_hook=_strict_object,
        parse_constant=_reject_constant,
    )


def parse_body(body: str) -> dict:
    """Extract the JSON block. Robust against the delimiter strings
    appearing inside the summary or inside JSON string values: the block
    ends at the LAST end marker, and each begin marker is tried in order
    until one yields valid JSON up to that end marker. A block larger
    than MAX_BLOCK_BYTES is rejected."""
    if not body:
        raise ValueError("no A2A block in body")
    end = body.rfind(BLOCK_END)
    if end == -1:
        raise ValueError("no A2A block in body")
    pos = 0
    while True:
        start = body.find(BLOCK_BEGIN, pos)
        if start == -1 or start >= end:
            break
        chunk = body[start + len(BLOCK_BEGIN):end].strip()
        if len(chunk.encode("utf-8")) > MAX_BLOCK_BYTES:
            raise ValueError("A2A block exceeds the 256 KiB size limit")
        try:
            return parse_json_strict(chunk)
        except json.JSONDecodeError:
            pos = start + len(BLOCK_BEGIN)
    raise ValueError("A2A block is not valid JSON")


def _decode_text_part(part) -> str:
    """Decode one text part. get_payload(decode=True) reverses the
    Content-Transfer-Encoding (base64 / quoted-printable / 7bit / 8bit);
    the bytes are then decoded with the declared charset, defaulting
    to UTF-8 when the part declares none (this profile's base charset)."""
    payload = part.get_payload(decode=True)
    if payload is not None:
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset)
    content = part.get_content()
    if not isinstance(content, str):
        raise ValueError("text/plain part did not decode to text")
    return content


def extract_text_body(message) -> str:
    """Reduce a parsed email.message (policy.default) to the text the
    binding processes: for a multipart mail, the first text/plain part
    that is not an attachment; for a single-part mail, its text/plain
    content. Content-Transfer-Encoding is reversed and the declared
    charset is honoured (UTF-8 when undeclared). Attachments are
    ignored, never processed. Raises ValueError when the mail has no
    usable text/plain part."""
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() != "text/plain":
                continue
            if part.get_content_disposition() == "attachment":
                continue
            return _decode_text_part(part)
        raise ValueError("multipart mail has no text/plain part")
    if message.get_content_type() != "text/plain":
        raise ValueError(f"unsupported content type: {message.get_content_type()}")
    return _decode_text_part(message)


def threading_headers(in_reply_to: str = None, references=None) -> dict:
    """Optional RFC 5322 threading headers for a composed mail. The mail
    transport (not this binding) turns them into real message headers;
    they are hints for mail clients and play no role in verification."""
    headers = {}
    if in_reply_to:
        headers["In-Reply-To"] = in_reply_to
    refs = references
    if refs is None and in_reply_to:
        refs = in_reply_to
    if refs:
        headers["References"] = " ".join(refs) if isinstance(refs, (list, tuple)) else refs
    return headers
