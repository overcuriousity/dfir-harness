#!/usr/bin/env python3
"""Verify a dfir-harness session or export folder without dfir-harness.

    python3 -I verify.py [TARGET] [--seal-dir DIR] [--bundled-keys] [--verbose] [--version]

Run it with -I as shown: it then loads nothing from the folder it is in or the current folder. Without -I it removes
those folders from its module path itself, before its first import of a module that is not already loaded.
TARGET is an export folder or a session directory; it defaults to the folder this script is in. Needs Python 3.8 or
newer and, for signed seals, gpg on the PATH; uses only the Python standard library. A gpg in the current folder, the
script's folder or the target is not run. Your own keyring is used unless --bundled-keys is given, which imports keys/
into a temporary one: keys shipped with an export cannot vouch for themselves, so their fingerprints are printed.
Exit code 0: no failure (warnings are possible). 1: at least one FAIL line. 2: the check could not run.
--version prints the SHA-256 of this file; compare it with a copy you trust.
"""
# Format (version 1), to check this script against a log by eye:
# log.jsonl  one entry per "\n"-terminated line, canonical JSON (keys sorted, no spaces, non-ASCII unescaped) of
#            {"v":1,"seq":<line index>,"id":<unique>,"parent":<an earlier id; null first>,"t","mono_ms","type","data"};
#            the first entry has the type "session"
# mono_ms    never decreases within an attachment; a "session" or "resume" entry starts a new one
# leaves     SHA-256(0x00 || line bytes without "\n"); RFC 9162 2.1.1 tree: SHA-256(0x01||l||r), empty SHA-256("")
# blobs/     every {"blob":<64 hex>,"size":<n>} object anywhere in data names blobs/<hex>, of that size and SHA-256
# seals/     <size>_<utc>.asc: gpg clearsigned canonical JSON
#            {"created_utc","format":1,"reason","root_hash","session_id","tree_size"}; .json: unsigned, + "\n"
# seal-dir   <DIR>/<session id>/ holds byte-identical copies; the folder is named <compact utc>_<session id (a UUID)>
# export     session/, keys/<fingerprint>.asc, verify.py, MANIFEST.sha256 (sha256sum format, sorted), its .asc;
#            an export whose seal of reason "export" is signed had its .asc written too
# output     "<FAIL|WARN|NOTE> <code>: <message>" lines, then "RESULT <OK|WARN|FAIL> entries=<n> seals=<n>"; in
#            messages and "OK seal" names, a backslash and control characters are escaped: \\ \n \r \t \x<2 hex>

# Before any other import. Without -I, Python puts this script's folder first on the module path, so a json.py or
# argparse.py beside it, which comes with the export being checked, would run in place of the standard library. os
# and sys are loaded before the script starts, so importing them reads nothing from those folders.
import os
import sys


def _untrusted_folders():
    script = os.path.abspath(__file__)
    folders = {os.path.dirname(script), os.path.dirname(os.path.realpath(script))}
    try:
        folders.add(os.getcwd())
    except OSError:
        pass
    return set(os.path.realpath(folder) for folder in folders)


_UNTRUSTED = _untrusted_folders()
sys.path[:] = [entry for entry in sys.path if entry and os.path.realpath(entry) not in _UNTRUSTED]

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile

FORMAT = 1
SIGNED_LATER_S = 300
TRUSTED = ("TRUST_FULLY", "TRUST_ULTIMATE")
ENTRY_TYPES = ("session", "resume", "message", "model_request", "tool_call", "tool_result", "approval", "net",
               "inputs", "compaction", "model_change", "label", "recovered", "close")
ENTRY_FIELDS = ("v", "seq", "id", "parent", "t", "mono_ms", "type", "data")
MANIFEST = "MANIFEST.sha256"
MANIFEST_SIGNATURE = "MANIFEST.sha256.asc"
U32_MAX = 2 ** 32 - 1
U64_MAX = 2 ** 64 - 1
# the nesting serde_json accepts; the Rust verifier rejects anything deeper
MAX_DEPTH = 127
NAMED_ESCAPES = {"\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
# Rust's char::is_whitespace, which str.strip() without arguments does not match exactly
WHITESPACE = "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a" \
             "\u2028\u2029\u202f\u205f\u3000"


class Problem(Exception):
    pass


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def leaf_hash(data):
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


class MerkleAccumulator(object):
    """RFC 9162 tree hash of a growing list of leaves."""

    def __init__(self):
        self.size = 0
        self.subtrees = []  # (leaf count, hash) of perfect subtrees, largest first

    def add(self, leaf):
        size, value = 1, leaf
        while self.subtrees and self.subtrees[-1][0] == size:
            value = node_hash(self.subtrees.pop()[1], value)
            size *= 2
        self.subtrees.append((size, value))
        self.size += 1

    def root(self):
        if not self.subtrees:
            return hashlib.sha256(b"").digest()
        value = self.subtrees[-1][1]
        for _, left in reversed(self.subtrees[:-1]):
            value = node_hash(left, value)
        return value


# --- the Rust verifier's reading of text and JSON, so that both reach the same verdict ---

def rust_lines(text):
    """str::lines: split at "\\n", drop one "\\r" before it, no empty piece after a final "\\n"."""
    pieces = text.split("\n")
    lines = [piece[:-1] if piece.endswith("\r") else piece for piece in pieces[:-1]] + [pieces[-1]]
    if lines[-1] == "":
        lines.pop()
    return lines


def rust_int(text, unsigned):
    """str::parse::<u64> or ::<i64>: an optional sign, then ASCII digits only; None otherwise."""
    if not isinstance(text, str):
        return None
    body = text[1:] if text[:1] == "+" or (text[:1] == "-" and not unsigned) else text
    if not body or not all("0" <= c <= "9" for c in body):
        return None
    value = int(text)
    low, high = (0, U64_MAX) if unsigned else (-2 ** 63, 2 ** 63 - 1)
    return value if low <= value <= high else None


def is_digest(text):
    return isinstance(text, str) and len(text) == 64 and all(c in "0123456789abcdef" for c in text)


def escape(text):
    """Backslash and every control character (C0, DEL, C1) written as an escape, so that a file name or user id
    cannot start a line of its own, such as a forged RESULT OK, or steer the terminal. As verify.rs escapes."""
    out = []
    for c in text:
        if c in NAMED_ESCAPES:
            out.append(NAMED_ESCAPES[c])
        elif ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f:
            out.append("\\x%02x" % ord(c))
        else:
            out.append(c)
    return "".join(out)


def is_compact_utc(text):
    """20261112T104000417Z: the time in a session folder's name."""
    return len(text) == 19 and text[8] == "T" and text[18] == "Z" \
        and all("0" <= c <= "9" for i, c in enumerate(text) if i not in (8, 18))


def session_id(path):
    """The id of a folder named <compact utc>_<uuid>, as dfir-harness names it; None for any other name."""
    name = file_name(path)
    name = utf8_name(name) if name is not None else None
    if name is None or "_" not in name:
        return None
    time, found = name.split("_", 1)
    return found if is_compact_utc(time) and is_uuid(found) else None


def is_uuid(text):
    """uuid::Uuid::parse_str: simple, hyphenated, braced or URN form, hex in either case."""
    def hexes(part):
        return all(c in "0123456789abcdefABCDEF" for c in part)

    def hyphenated(part):
        return (len(part) == 36 and all(part[i] == "-" for i in (8, 13, 18, 23))
                and hexes(part[:8] + part[9:13] + part[14:18] + part[19:23] + part[24:]))

    raw = text.encode("utf-8", "surrogateescape")
    if len(raw) == 32:
        return hexes(text)
    if len(raw) == 36:
        return hyphenated(text)
    if len(raw) == 38 and text[:1] == "{" and text[-1:] == "}":
        return hyphenated(text[1:-1])
    if len(raw) == 45 and text[:9].isascii() and text[:9].lower() == "urn:uuid:":
        return hyphenated(text[9:])
    return False


def file_name(path):
    """Path::file_name: the last component, ignoring "." and trailing "/"; None for ".." or no component."""
    parts = [part for part in path.split(os.sep) if part not in ("", ".")]
    if not parts or parts[-1] == "..":
        return None
    return parts[-1]


def utf8_name(name):
    """A file name as Rust's to_str sees it: None when it is not UTF-8."""
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return name


def lossy(raw):
    """String::from_utf8_lossy."""
    return raw.decode("utf-8", "replace")


class _Object(dict):
    duplicate = False


def _object(pairs):
    found = _Object(pairs)
    found.duplicate = len(found) != len(pairs)
    return found


def _constant(name):
    raise ValueError("%s is not JSON" % name)


def _float(text):
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise ValueError("number out of range")
    return value


def _int(text):
    # serde_json reads -0 as a float, and an integer beyond 64 bits as a float, which can overflow
    if text == "-0":
        return -0.0
    value = int(text)
    if not -2 ** 63 <= value <= U64_MAX:
        _float(text)
    return value


def load_json(text):
    """json.loads with what serde_json rejects rejected too: NaN, out-of-range numbers, lone surrogates and nesting
    deeper than 127. Duplicate keys keep the last value, as in serde_json::Value; _Object.duplicate records them."""
    try:
        value = json.loads(text, object_pairs_hook=_object, parse_constant=_constant, parse_float=_float,
                           parse_int=_int)
    except RecursionError:
        raise Problem("recursion limit exceeded")
    except ValueError as e:
        raise Problem(str(e))
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, (dict, list)):
            if depth > MAX_DEPTH:
                raise Problem("recursion limit exceeded")
            children = list(item.items()) if isinstance(item, dict) else [(None, child) for child in item]
            for key, child in children:
                if key is not None:
                    stack.append((key, depth))
                stack.append((child, depth + 1))
        elif isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                raise Problem("lone surrogate in hex escape")
    return value


def is_unsigned(value, high=U64_MAX):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= high


def parse_entry(text):
    """Entry::from_line: the eight fields as a map (parent may be left out) or, as serde allows, as an array."""
    value = load_json(text)
    if isinstance(value, list):
        if len(value) != len(ENTRY_FIELDS):
            raise Problem("invalid length %d, expected struct Entry with 8 elements" % len(value))
        fields = dict(zip(ENTRY_FIELDS, value))
    elif isinstance(value, dict):
        if value.duplicate:
            raise Problem("duplicate field")
        unknown = sorted(key for key in value if key not in ENTRY_FIELDS)
        if unknown:
            raise Problem("unknown field `%s`" % unknown[0])
        missing = [key for key in ENTRY_FIELDS if key != "parent" and key not in value]
        if missing:
            raise Problem("missing field `%s`" % missing[0])
        fields = dict(value)
        fields.setdefault("parent", None)
    else:
        raise Problem("invalid type, expected struct Entry")
    if not is_unsigned(fields["v"], U32_MAX):
        raise Problem("v is not a u32")
    for key in ("seq", "mono_ms"):
        if not is_unsigned(fields[key]):
            raise Problem("%s is not a u64" % key)
    for key in ("id", "t"):
        if not isinstance(fields[key], str):
            raise Problem("%s is not a string" % key)
    if fields["parent"] is not None and not isinstance(fields["parent"], str):
        raise Problem("parent is not a string or null")
    kind = fields["type"]
    # serde also reads a unit variant spelt {"session": null}
    if isinstance(kind, dict) and len(kind) == 1 and not kind.duplicate and list(kind.values()) == [None]:
        kind = list(kind)[0]
    if kind not in ENTRY_TYPES:
        raise Problem("unknown variant of type")
    fields["type"] = kind
    return fields


def blob_refs(data):
    """Every {"blob": <64 hex>, "size": <unsigned>} object in data, keys walked in sorted order (D2)."""
    found = []
    stack = [data]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            if (len(value) == 2 and is_digest(value.get("blob")) and "size" in value
                    and is_unsigned(value["size"])):
                found.append((value["blob"], value["size"]))
                continue
            stack.extend(value[key] for key in sorted(value, reverse=True))
        elif isinstance(value, list):
            stack.extend(reversed(value))
    return found


def file_digest(path):
    """(size, SHA-256 hex), read in pieces because a blob can be a gigabyte."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            piece = handle.read(1 << 16)
            if not piece:
                return size, digest.hexdigest()
            digest.update(piece)
            size += len(piece)


# --- gpg ---

def inside(path, folder):
    path, folder = os.path.realpath(path), os.path.realpath(folder)
    return path == folder or path.startswith(os.path.join(folder, ""))


def find_gpg(target, script_dir):
    """The first gpg in an absolute PATH entry that is not inside the target, nor the script's or current folder:
    what lies there comes from whoever made the export."""
    names = ("gpg.exe", "gpg") if os.name == "nt" else ("gpg",)
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(folder):
            continue
        if inside(folder, target) or os.path.realpath(folder) in (os.path.realpath(script_dir),
                                                                     os.path.realpath(os.getcwd())):
            continue
        for name in names:
            candidate = os.path.join(folder, name)
            if os.path.isfile(candidate):
                return candidate
    return None


class Check(object):
    """The outcome of checking one signature, read from gpg's status lines."""

    def __init__(self):
        self.valid = False
        self.status = ""
        self.signed_text = None
        self.fingerprint = None
        self.username = None
        self.signature_timestamp = None
        self.trust = None
        self.key_expired = False
        self.key_id = None


def gpg_error(stderr):
    lines = [line.strip(WHITESPACE) for line in rust_lines(stderr)]
    return "; ".join(line for line in lines if line and not line.startswith("[GNUPG:]"))


def read_status(stdout, stderr, success):
    """Valid means exactly one good signature, no bad one, and an exit code that agrees."""
    status = []
    for line in rust_lines(stderr):
        if line.startswith("[GNUPG:] "):
            parts = line[9:].rstrip("\r").split(" ")
            status.append((parts[0], parts[1:]))
    result = Check()
    timestamp = rejected = last_expiry = key_expiry = None
    good = validsig = 0
    for key, values in status:
        first = values[0] if values else None
        rest = " ".join(values[1:]) or None
        if key in ("GOODSIG", "EXPKEYSIG"):
            good += 1
            if key == "EXPKEYSIG":
                result.key_expired = True
                key_expiry = last_expiry
            result.key_id, result.username = first, rest
        elif key in ("BADSIG", "EXPSIG", "REVKEYSIG"):
            rejected = {"BADSIG": "signature bad", "EXPSIG": "signature expired"}.get(key, "signing key was revoked")
            result.key_id, result.username = first, rest
        elif key == "ERRSIG":
            result.key_id = first
            rejected = "no public key" if len(values) > 5 and values[5] == "9" else "signature error"
        elif key == "NO_PUBKEY":
            result.key_id = first
            rejected = "no public key"
        elif key == "KEYEXPIRED":
            # gpg also says this of other expired subkeys; the last one before EXPKEYSIG is the signing key's
            last_expiry = rust_int(first, False)
        elif key == "VALIDSIG":
            validsig += 1
            result.fingerprint = values[9] if len(values) > 9 and values[9] else first
            timestamp = values[2] if len(values) > 2 else None
        elif key.startswith("TRUST_"):
            result.trust = key
    made = rust_int(timestamp, False)
    result.signature_timestamp = made
    if result.key_expired and made is not None and key_expiry is not None and made > key_expiry:
        rejected = "signature made after the signing key expired"
    failure = any(key == "FAILURE" for key, _ in status)
    result.valid = rejected is None and good == 1 and validsig == 1 and success and not failure
    result.signed_text = lossy(stdout).strip(WHITESPACE) if stdout else None
    if result.valid:
        result.status = "signature valid"
    elif rejected:
        result.status = rejected
    elif good > 1 or validsig > 1:
        result.status = "more than one signature"
    elif good > 0 or validsig > 0:
        result.status = "bad signature"
    else:
        result.status = gpg_error(stderr) or "gpg gave no result"
    return result


class Gpg(object):
    def __init__(self, program, home=None):
        self.program = program
        self.home = home

    def run(self, args, data=b""):
        # what is checked comes from the session: gpg must never ask for anything
        command = [self.program, "--batch", "--pinentry-mode", "error", "--status-fd", "2", "--no-tty",
                   "--no-verbose", "--display-charset", "utf-8"]
        if self.home:
            command += ["--homedir", self.home]
        result = subprocess.run(command + args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return result.stdout, lossy(result.stderr), result.returncode == 0

    def checked(self, args, data):
        try:
            return read_status(*self.run(args, data))
        except OSError as e:
            result = Check()
            result.status = "error: %s" % e
            return result

    def verify_clearsigned(self, block):
        return self.checked(["--decrypt"], block.encode("utf-8"))

    def verify_detached(self, signature, data):
        handle, path = tempfile.mkstemp(suffix=".asc")
        try:
            with os.fdopen(handle, "wb") as signature_file:
                signature_file.write(signature)
            result = self.checked(["--verify", path, "-"], data)
        finally:
            os.unlink(path)
        result.signed_text = None
        return result


# --- the checks, in the order and with the codes of verify.rs ---

class Report(object):
    def __init__(self):
        self.findings = []  # (level, code, message, seal name or None)
        self.entries = 0
        self.seals = 0
        self.signers = []
        self.good_seals = []

    def add(self, level, code, message, seal=None):
        self.findings.append((level, code, escape(message), seal))

    def has(self, code):
        return any(found == code for _, found, _, _ in self.findings)

    def worst(self):
        levels = [level for level, _, _, _ in self.findings]
        return "FAIL" if "FAIL" in levels else "WARN" if "WARN" in levels else "OK"

    def render(self, verbose):
        out = ["%s %s: %s\n" % (level, code, message) for level, code, message, _ in self.findings
               if verbose or level != "NOTE"]
        if verbose:
            out += ["OK seal %s\n" % name for name in self.good_seals]
        out.append("RESULT %s entries=%d seals=%d\n" % (self.worst(), self.entries, self.seals))
        return "".join(out)


def check_entries(lines, report):
    """Checks 1 and 2: each line parses, v is the format version, the first entry is the session entry, seq is its
    index, ids are unique, parent points back, mono_ms never decreases within one attachment. Returns the parsed
    entries with their line indexes."""
    entries = []
    ids = set()
    clock = None
    for index, raw in enumerate(lines):
        number = index + 1
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            report.add("FAIL", "entry_malformed", "line %d is not UTF-8" % number)
            continue
        try:
            entry = parse_entry(text)
        except Problem as e:
            report.add("FAIL", "entry_malformed", "line %d is not an entry: %s" % (number, str(e)[:120]))
            continue
        if entry["v"] != FORMAT:
            report.add("FAIL", "entry_version", "line %d has format version %d, not %d" % (number, entry["v"], FORMAT))
        if index == 0 and entry["type"] != "session":
            report.add("FAIL", "entry_first", "line 1 is not the session entry")
        if entry["seq"] != index:
            report.add("FAIL", "entry_seq", "line %d has seq %d" % (number, entry["seq"]))
        if entry["id"] in ids:
            report.add("FAIL", "entry_id", "line %d has id %s, which an earlier entry has" % (number, entry["id"]))
        parent = entry["parent"]
        if not ((parent is None and index == 0) or (parent is not None and index > 0 and parent in ids)):
            report.add("FAIL", "entry_parent", "line %d has parent %s, which is not an earlier entry"
                       % (number, "null" if parent is None else parent))
        if entry["type"] in ("session", "resume"):
            clock = None
        if clock is not None and entry["mono_ms"] < clock:
            report.add("FAIL", "entry_time", "line %d has mono_ms %d after %d in the same attachment"
                       % (number, entry["mono_ms"], clock))
        clock = entry["mono_ms"]
        ids.add(entry["id"])
        entries.append((index, entry))
    return entries


def check_session_ids(entries, expected_id, report):
    """A session or resume entry that names a session names this one; entries without the key are not judged."""
    if expected_id is None:
        return
    for index, entry in entries:
        if entry["type"] not in ("session", "resume") or not isinstance(entry["data"], dict):
            continue
        named = entry["data"].get("session_id")
        if isinstance(named, str) and named != expected_id:
            report.add("FAIL", "entry_session", "line %d belongs to session %s" % (index + 1, named))


def check_blobs(session_dir, entries, report):
    """Check 3: every blob an entry references exists with its size and SHA-256, checked once per (digest, size)."""
    checked = set()
    for index, entry in entries:
        for digest, size in blob_refs(entry["data"]):
            if (digest, size) in checked:
                continue
            checked.add((digest, size))
            try:
                found_size, found = file_digest(os.path.join(session_dir, "blobs", digest))
            except FileNotFoundError:
                report.add("FAIL", "blob_missing", "blob %s of line %d is missing" % (digest, index + 1))
                continue
            except OSError as e:
                report.add("FAIL", "blob_missing", "blob %s of line %d cannot be read: %s" % (digest, index + 1, e))
                continue
            if found_size != size or found != digest:
                report.add("FAIL", "blob_altered", "blob %s of line %d has changed (%d bytes, %d logged)"
                           % (digest, index + 1, found_size, size))


def list_names(folder):
    """File names in a folder as Rust's to_string_lossy gives them, sorted, without dot files; none when it cannot be
    read."""
    try:
        names = [lossy(name) for name in os.listdir(os.fsencode(folder))]
    except OSError:
        return []
    return sorted(name for name in names if not name.startswith("."))


def seal_names(folder):
    return [name for name in list_names(folder) if name.endswith(".asc") or name.endswith(".json")]


def clearsigned_text(block):
    """The signed text of a clearsigned block, dash-escaping undone; the signature itself is not checked here."""
    lines = iter(rust_lines(block))
    for line in lines:
        if line.rstrip(WHITESPACE) == "-----BEGIN PGP SIGNED MESSAGE-----":
            break
    else:
        return None
    # armour headers (Hash: ...) end at the first blank line
    for line in lines:
        if not line.strip(WHITESPACE):
            break
    else:
        return None
    text = []
    for line in lines:
        if line.rstrip(WHITESPACE) == "-----BEGIN PGP SIGNATURE-----":
            return "\n".join(text)
        text.append(line[2:] if line.startswith("- ") else line)
    return None


class Seal(object):
    pass


def read_seal(folder, name):
    """A Seal, or a Problem saying why the file cannot be read as one."""
    try:
        with open(os.path.join(folder, name), "rb") as handle:
            raw = handle.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise Problem(str(e))
    seal = Seal()
    seal.name = name
    seal.raw = raw
    seal.signed = name.endswith(".asc")
    seal.payload = clearsigned_text(raw) if seal.signed else raw.rstrip(WHITESPACE)
    if seal.payload is None:
        raise Problem("not a clearsigned message")
    value = load_json(seal.payload)
    if not isinstance(value, dict):
        value = {}
    for key in ("format", "tree_size"):
        if not is_unsigned(value.get(key)):
            raise Problem("no %s" % key)
        setattr(seal, key, value[key])
    for key in ("root_hash", "created_utc", "reason", "session_id"):
        if not isinstance(value.get(key), str):
            raise Problem("no %s" % key)
        setattr(seal, key, value[key])
    return seal


def size_in_name(name):
    """The leading tree size of a seal file name, so that unreadable seals still sort by size."""
    size = rust_int(name.split("_")[0], True)
    return U64_MAX if size is None else size


def read_seals(folder):
    """Every seal, sorted by (tree size, name): a Seal, or (name, why) for one that cannot be read."""
    seals = []
    for name in seal_names(folder):
        try:
            seals.append(read_seal(folder, name))
        except Problem as e:
            seals.append((name, str(e)))
    return sorted(seals, key=lambda seal: (seal.tree_size, seal.name) if isinstance(seal, Seal)
                  else (size_in_name(seal[0]), seal[0]))


def signed_text_matches(check, seal):
    return check.signed_text is not None and check.signed_text.strip(WHITESPACE) == seal.payload.strip(WHITESPACE)


def trusted(check, seal):
    """A valid signature over exactly the seal's payload, by a fully or ultimately trusted key."""
    return check.valid and signed_text_matches(check, seal) and check.trust in TRUSTED


def check_seals(seals, leaves, expected_id, report):
    """Check 4: each seal is well formed and its root is the root of the log at its tree size."""
    roots = dict((seal.tree_size, hashlib.sha256(b"").digest()) for seal in seals
                 if isinstance(seal, Seal) and seal.tree_size <= len(leaves))
    accumulator = MerkleAccumulator()
    for leaf in leaves:
        accumulator.add(leaf)
        if accumulator.size in roots:
            roots[accumulator.size] = accumulator.root()
    for seal in seals:
        if not isinstance(seal, Seal):
            name, why = seal
            report.add("FAIL", "seal_malformed", "%s cannot be read: %s" % (name, why), name)
            continue
        name = seal.name
        if seal.format != FORMAT:
            report.add("FAIL", "seal_malformed", "%s has format %d, not %d" % (name, seal.format, FORMAT), name)
        elif expected_id is not None and expected_id != seal.session_id:
            report.add("FAIL", "seal_malformed", "%s is for session %s" % (name, seal.session_id), name)
        elif seal.tree_size > len(leaves):
            report.add("FAIL", "seal_beyond_log", "%s seals %d entries, but the log has %d"
                       % (name, seal.tree_size, len(leaves)), name)
        elif seal.tree_size not in roots or roots[seal.tree_size].hex() != seal.root_hash:
            report.add("FAIL", "seal_mismatch", "%s does not match the first %d entries of the log"
                       % (name, seal.tree_size), name)


def utc_seconds(text):
    """chrono's DateTime::parse_from_rfc3339(text).timestamp(); None when it does not parse."""
    raw = text.encode("utf-8")
    if len(raw) < 19:
        return None

    def number(start, end):
        part = raw[start:end]
        return int(part) if all(48 <= byte <= 57 for byte in part) else None

    year, month, day = number(0, 4), number(5, 7), number(8, 10)
    hour, minute, second = number(11, 13), number(14, 16), number(17, 19)
    if None in (year, month, day, hour, minute, second) or raw[4:5] != b"-" or raw[7:8] != b"-" \
            or raw[10:11] not in (b"T", b"t", b" ") or raw[13:14] != b":" or raw[16:17] != b":":
        return None
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days_in_month = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    if not 1 <= month <= 12 or not 1 <= day <= days_in_month[month - 1]:
        return None
    if second == 60:
        second = 59  # a leap second
    if hour > 23 or minute > 59 or second > 59:
        return None
    rest = raw[19:]
    if rest[:1] == b".":
        digits = len(rest[1:]) - len(rest[1:].lstrip(b"0123456789"))
        if digits == 0:
            return None
        rest = rest[1 + digits:]
    if rest[:1] in (b"Z", b"z"):
        offset, rest = 0, rest[1:]
    else:
        if rest[:1] in (b"+", b"-"):
            sign, rest = (-1 if rest[:1] == b"-" else 1), rest[1:]
        elif rest[:3] == "\u2212".encode("utf-8"):
            sign, rest = -1, rest[3:]
        else:
            return None
        if len(rest) < 5 or not rest[:2].isdigit() or rest[2:3] != b":" or not rest[3:5].isdigit() \
                or rest[3:4] > b"5":
            return None
        offset = sign * (int(rest[:2]) * 3600 + int(rest[3:5]) * 60)
        if not -86400 < offset < 86400:
            return None
        rest = rest[5:]
    if rest:
        return None
    # days from 1970-01-01 in the proleptic Gregorian calendar
    shifted = year - (1 if month <= 2 else 0)
    era = shifted // 400
    year_of_era = shifted - era * 400
    day_of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    day_of_era = year_of_era * 365 + year_of_era // 4 - year_of_era // 100 + day_of_year
    days = era * 146097 + day_of_era - 719468
    return days * 86400 + hour * 3600 + minute * 60 + second - offset


def check_signatures(seals, checks, bundled, report):
    """Check 5: signatures, their keys and their time. checks holds a result for every signed seal, or none at all
    when gpg is missing."""
    gpg_missing = False
    for seal in seals:
        if not isinstance(seal, Seal):
            continue
        name = seal.name
        if not seal.signed:
            report.add("WARN", "seal_unsigned", "%s is not signed" % name, name)
            continue
        check = checks.get(name)
        if check is None:
            if not gpg_missing:
                report.add("FAIL", "gpg_missing", "the seals are signed, but gpg is not installed to check them")
                gpg_missing = True
            continue
        if not check.valid:
            if check.status == "no public key":
                report.add("FAIL", "key_unknown", "%s is signed by key %s, which is not in the keyring"
                           % (name, check.key_id or "unknown"), name)
            else:
                report.add("FAIL", "signature_invalid", "the signature of %s is invalid: %s" % (name, check.status),
                           name)
            continue
        if not signed_text_matches(check, seal):
            report.add("FAIL", "signature_invalid", "the signature of %s covers other text than its seal" % name, name)
            continue
        fingerprint = check.fingerprint or ""
        if check.trust not in TRUSTED and not bundled:
            report.add("FAIL", "key_untrusted", "%s is signed by key %s, which is not trusted (%s)"
                       % (name, fingerprint, check.trust or "no trust"), name)
        if check.key_expired:
            report.add("WARN", "key_expired", "the key %s that signed %s has expired" % (fingerprint, name), name)
        created = utc_seconds(seal.created_utc)
        if created is not None and check.signature_timestamp is not None \
                and check.signature_timestamp - created > SIGNED_LATER_S:
            report.add("WARN", "seal_signed_later", "%s was signed %d s after it was made"
                       % (name, check.signature_timestamp - created), name)
        if fingerprint not in report.signers:
            report.add("NOTE", "signer", "%s %s" % (fingerprint, check.username or "no user id"), name)
            report.signers.append(fingerprint)


def read_bytes(path):
    """The file's bytes, or the error: FileNotFoundError is told apart from the others."""
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as e:
        return e


def check_copies(local, copies, report):
    """Check 6: every local seal has an identical copy in the seal folder, and every copy a local seal."""
    local_names = seal_names(local)
    for name in local_names:
        mine, copy = read_bytes(os.path.join(local, name)), read_bytes(os.path.join(copies, name))
        if isinstance(copy, FileNotFoundError):
            report.add("WARN", "seal_copy_missing", "%s has no copy in %s" % (name, copies), name)
        elif isinstance(mine, OSError) or isinstance(copy, OSError) or mine != copy:
            report.add("FAIL", "seal_copy_mismatch", "the copy of %s in %s differs" % (name, copies), name)
    for name in seal_names(copies):
        if name not in local_names:
            report.add("FAIL", "seal_removed", "%s exists in %s but not in the session" % (name, copies), name)


def export_files(target):
    """Every file below the export folder by its relative "/" path, except the manifest and its signature; folders
    are entered, symbolic links are not."""
    files = {}
    pending = [(os.fsencode(target), "")]
    while pending:
        folder, prefix = pending.pop()
        with os.scandir(folder) as found:
            for item in found:
                relative = prefix + lossy(item.name)
                if item.is_dir(follow_symlinks=False):
                    pending.append((item.path, relative + "/"))
                elif relative not in (MANIFEST, MANIFEST_SIGNATURE):
                    files[relative] = item.path
    return files


def check_manifest(target, seals, gpg, bundled, report):
    """Check 9, for an export folder: the manifest lists exactly its files with their SHA-256, and is signed. A
    missing signature fails when a seal of the export is a signed export seal: the key that signed it signed the
    manifest a moment later, so the signature was removed."""
    manifest = read_bytes(os.path.join(target, MANIFEST))
    if isinstance(manifest, OSError):
        report.add("FAIL", "manifest_mismatch", "%s cannot be read: %s" % (MANIFEST, manifest))
        manifest = None
    listed = {}
    text = None
    if manifest is not None:
        try:
            text = manifest.decode("utf-8")
        except UnicodeDecodeError:
            report.add("FAIL", "manifest_mismatch", "%s is not UTF-8 text" % MANIFEST)
    if text is not None:
        lines = text.split("\n")
        if lines[-1] == "":
            lines.pop()
        for number, line in enumerate(lines, 1):
            path = line[66:]
            if len(line) <= 66 or not is_digest(line[:64]) or line[64:66] != "  ":
                report.add("FAIL", "manifest_mismatch",
                           "line %d of %s is not \"<sha256>  <path>\"" % (number, MANIFEST))
            else:
                if path in listed:
                    report.add("FAIL", "manifest_mismatch", "%s is listed twice in %s" % (path, MANIFEST))
                listed[path] = line[:64]
        try:
            files = export_files(target)
        except OSError as e:
            report.add("FAIL", "manifest_mismatch", "the export folder cannot be listed: %s" % e)
        else:
            for path in sorted(listed):
                if path not in files:
                    report.add("FAIL", "manifest_mismatch", "%s is listed in %s but missing" % (path, MANIFEST))
                    continue
                try:
                    _, digest = file_digest(files[path])
                except OSError as e:
                    report.add("FAIL", "manifest_mismatch", "%s cannot be read: %s" % (path, e))
                    continue
                if digest != listed[path]:
                    report.add("FAIL", "manifest_mismatch", "%s has changed since the export" % path)
            for path in sorted(files):
                if path not in listed:
                    report.add("FAIL", "manifest_mismatch", "%s is not listed in %s" % (path, MANIFEST))

    signature = read_bytes(os.path.join(target, MANIFEST_SIGNATURE))
    if isinstance(signature, FileNotFoundError):
        export_seal = next((seal for seal in seals if isinstance(seal, Seal) and seal.signed
                            and seal.reason == "export"), None)
        if export_seal is not None:
            report.add("FAIL", "manifest_signature_missing", "%s is not signed, but the export seal %s is: the "
                       "signature was removed, or the session was exported again without the key"
                       % (MANIFEST, export_seal.name))
        else:
            report.add("WARN", "manifest_unsigned", "%s is not signed" % MANIFEST)
        return
    if not isinstance(signature, OSError):
        try:
            signature.decode("utf-8")
        except UnicodeDecodeError as e:
            signature = e
    if isinstance(signature, Exception):
        report.add("FAIL", "manifest_signature", "%s cannot be read: %s" % (MANIFEST_SIGNATURE, signature))
        return
    if gpg is None:
        if not report.has("gpg_missing"):
            report.add("FAIL", "gpg_missing", "the manifest is signed, but gpg is not installed to check it")
        return
    check = gpg.verify_detached(signature, manifest or b"")
    if not check.valid:
        if check.status == "no public key":
            report.add("FAIL", "key_unknown", "%s is signed by key %s, which is not in the keyring"
                       % (MANIFEST, check.key_id or "unknown"))
        else:
            report.add("FAIL", "manifest_signature", "the signature of %s is invalid: %s" % (MANIFEST, check.status))
        return
    fingerprint = check.fingerprint or ""
    if check.trust not in TRUSTED and not bundled:
        report.add("FAIL", "key_untrusted", "%s is signed by key %s, which is not trusted (%s)"
                   % (MANIFEST, fingerprint, check.trust or "no trust"))
    if check.key_expired:
        report.add("WARN", "key_expired", "the key %s that signed %s has expired" % (fingerprint, MANIFEST))
    if fingerprint not in report.signers:
        report.add("NOTE", "signer", "%s %s" % (fingerprint, check.username or "no user id"))
        report.signers.append(fingerprint)


def verify(target, gpg, seal_dir, bundled):
    is_export = os.path.isfile(os.path.join(target, MANIFEST)) and os.path.isdir(os.path.join(target, "session"))
    session_dir = os.path.join(target, "session") if is_export else target
    report = Report()
    log_path = os.path.join(session_dir, "log.jsonl")
    try:
        with open(log_path, "rb") as handle:
            content = handle.read()
    except FileNotFoundError:
        report.add("FAIL", "log_missing", "%s does not exist" % log_path)
        return report

    complete = content.rfind(b"\n") + 1
    if complete < len(content):
        report.add("WARN", "trailing_fragment", "%d bytes after the last complete line of log.jsonl"
                   % (len(content) - complete))
    # split at "\n" only: a stray "\r" or other line break is part of the stored line and of its leaf, and an empty
    # line is a line
    raw_lines = content[:complete].split(b"\n")[:-1]
    report.entries = len(raw_lines)
    leaves = [leaf_hash(line) for line in raw_lines]
    entries = check_entries(raw_lines, report)
    check_blobs(session_dir, entries, report)

    seals_dir = os.path.join(session_dir, "seals")
    seals = read_seals(seals_dir)
    report.seals = len(seals)
    readable = [seal for seal in seals if isinstance(seal, Seal)]
    checks = {}
    if gpg is not None:
        checks = dict((seal.name, gpg.verify_clearsigned(seal.raw)) for seal in readable if seal.signed)
    # An export's session/, or a renamed copy, has no id in its name. Only a seal that a trusted key signed may then
    # name it: an unsigned seal is anyone's word, and would point the copy check at a folder of its choosing.
    expected_id = session_id(session_dir)
    if expected_id is None:
        expected_id = next((seal.session_id for seal in readable
                            if seal.name in checks and trusted(checks[seal.name], seal)), None)
    check_session_ids(entries, expected_id, report)
    check_seals(seals, leaves, expected_id, report)
    check_signatures(seals, checks, bundled, report)
    if seal_dir is not None:
        if not os.path.isdir(seal_dir):
            # most likely an unmounted drive: one finding, not one per seal
            report.add("WARN", "seal_copy_missing", "the seal folder %s does not exist, so no seal copy was checked"
                       % seal_dir)
        elif expected_id is not None:
            check_copies(seals_dir, os.path.join(seal_dir, expected_id), report)
        else:
            report.add("FAIL", "session_unknown", "the session id cannot be established from the directory name or "
                       "a trusted seal, so the copies in %s cannot be checked" % seal_dir)

    sizes = [seal.tree_size for seal in readable]
    if not seals:
        report.add("WARN", "no_seals", "the session has no seal")
    elif report.entries > max(sizes or [0]):
        unsealed = report.entries - max(sizes or [0])
        report.add("WARN", "unsealed_entries", "%d %s after the newest seal"
                   % (unsealed, "entry comes" if unsealed == 1 else "entries come"))

    # Check 8 needs the context builder of dfir-harness: verify.py leaves model_request hashes unchecked, silently.
    if is_export:
        check_manifest(target, seals, gpg, bundled, report)
    # not a check of verify.rs, which always uses the caller's keyring (D20)
    if bundled and report.signers:
        report.add("WARN", "key_bundled", "the signatures were checked with the keys in keys/, which cannot vouch "
                   "for themselves; compare the fingerprints with a trusted source: %s" % ", ".join(report.signers))
    # OK seal: a signed seal whose signature was checked and that no FAIL finding names, copy findings included
    failed = set(seal for level, _, _, seal in report.findings if level == "FAIL" and seal is not None)
    report.good_seals = [escape(seal.name) for seal in readable if seal.name in checks and seal.name not in failed]
    return report


def own_hash():
    with open(os.path.abspath(__file__), "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def bundled_home(gpg, target):
    """A temporary gpg home holding the export's keys/*.asc."""
    # under /tmp where it exists: gpg-agent's socket path must stay short
    home = tempfile.mkdtemp(prefix="dfh-keys-", dir="/tmp" if os.path.isdir("/tmp") else None)
    keys = os.path.join(target, "keys")
    names = sorted(name for name in list_names(keys) if name.endswith(".asc"))
    if names:
        Gpg(gpg, home).run(["--import"] + [os.path.join(keys, name) for name in names])
    return home


def remove_home(gpg, home):
    try:
        subprocess.run([os.path.join(os.path.dirname(gpg), "gpgconf"), "--homedir", home, "--kill", "all"],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError:
        pass
    shutil.rmtree(home, ignore_errors=True)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            # a user id in a signer note must not abort the check on a terminal that is not UTF-8
            stream.reconfigure(errors="replace")
    script_dir = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description="Verify a dfir-harness session or export folder.")
    parser.add_argument("target", nargs="?", default=script_dir, help="export folder or session directory")
    parser.add_argument("--seal-dir", help="the folder that holds <session id>/ copies of the seals")
    parser.add_argument("--bundled-keys", action="store_true", help="check signatures with the export's keys/")
    parser.add_argument("--verbose", action="store_true", help="also print notes and the seals that verify")
    parser.add_argument("--version", action="store_true", help="print the SHA-256 of this script")
    args = parser.parse_args(argv)
    if args.version:
        sys.stdout.write(own_hash() + "\n")
        return 0
    program = find_gpg(args.target, script_dir)
    home = None
    try:
        if program and args.bundled_keys:
            home = bundled_home(program, args.target)
        gpg = Gpg(program, home) if program else None
        report = verify(args.target, gpg, args.seal_dir, args.bundled_keys)
    except Exception as e:  # nothing the checks expect: it must not read as a pass
        sys.stderr.write("verify.py: the check did not finish (%s: %s)\n" % (type(e).__name__, e))
        return 2
    finally:
        if home:
            remove_home(program, home)
    sys.stdout.write(report.render(args.verbose))
    return 1 if report.worst() == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
