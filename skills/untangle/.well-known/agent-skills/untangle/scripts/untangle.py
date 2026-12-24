#!/usr/bin/env python3
"""Raise untangle hypotheses from a code-review-graph database.

Reads the SQLite graph that code-review-graph builds (.code-review-graph/
graph.db) and prints JSON. Standard library only; Python 3.10+.

    untangle.py check --db GRAPH
    untangle.py hypotheses --db GRAPH [--baseline-db GRAPH] [--top N]

With --baseline-db the run is in diff mode: only the functions the change
added or touched (and the dependencies it added) are judged. Without it the
whole repository is judged: the N best-ranked hypotheses of each type (20
unless --top says otherwise) are kept for verification and the rest are listed
as unverified candidates.

The output only raises hypotheses. Every one of them still has to survive a
verifier before it counts.
"""

import argparse
import difflib
import json
import keyword
import math
import os
import re
import sqlite3
import subprocess
import sys
from collections import defaultdict

# The code-review-graph schema these queries were written against
# (code-review-graph 2.4.x). Other versions may rename or drop columns.
SUPPORTED_SCHEMA = 15

TYPES = ("dead", "indirection", "dependency", "reimplementation", "block")
ID_PREFIX = {"dead": "D", "indirection": "I", "dependency": "O",
             "reimplementation": "R", "block": "B"}

# Edge kinds that make one node depend on another.
USE_EDGES = ("CALLS", "REFERENCES", "INHERITS", "IMPLEMENTS")
DEP_EDGES = USE_EDGES + ("IMPORTS_FROM",)

# Decorators that don't register a function anywhere.
PLAIN_DECORATORS = {"staticmethod", "classmethod", "functools.wraps", "wraps",
                    "override", "typing.override", "functools.cache",
                    "functools.lru_cache", "cache", "lru_cache"}
# Decorators that make a method an attribute or a declaration, never called.
SKIP_DECORATORS = ("property", "abstractmethod", "abc.abstractmethod",
                   "cached_property", "functools.cached_property", "overload",
                   "typing.overload")
ENTRY_NAMES = {"main", "constructor", "init", "setup", "teardown", "run"}
# Go methods that satisfy a standard-library interface by name: the caller is
# the standard library (fmt, encoding/json, net/http, database/sql, sort, io),
# and Go records no edge for an implicit interface.
GO_INTERFACE_METHODS = {
    "String", "GoString", "Error", "Format", "Unwrap", "Is", "As",
    "MarshalJSON", "UnmarshalJSON", "MarshalYAML", "UnmarshalYAML",
    "MarshalText", "UnmarshalText", "MarshalBinary", "UnmarshalBinary",
    "ServeHTTP", "Scan", "Value", "Read", "Write", "Close", "Seek",
    "ReadFrom", "WriteTo", "Len", "Less", "Swap", "Push", "Pop",
    "LogValue", "Handle", "Enabled", "WithAttrs", "WithGroup", "RoundTrip",
}

# Names a file-routed web framework (Astro, Next.js, SvelteKit, Remix) calls
# when a module under its pages/routes/app directory exports them.
ROUTE_EXPORTS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ALL",
                 "getStaticPaths", "getServerSideProps", "getStaticProps",
                 "generateStaticParams", "generateMetadata", "loader", "action", "load"}

# Directories that hold code meant for reuse.
SHARED_DIRS = {"lib", "libs", "util", "utils", "common", "shared", "helpers",
               "platform", "pkg", "core", "support"}

# Fixture directories hold code that tools read as text, never call.
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "testing", "e2e",
             "testdata", "fixtures", "__fixtures__", "__mocks__"}
TEST_FILE = re.compile(
    r"(^test_.*|.*_test\.[a-z0-9]+$|.*\.(test|spec)\.[a-z0-9]+$|.*Tests?\.[a-z0-9]+$|^conftest\.py$)"
)

# Definitions that share a name in one file (overloads, nested helpers) get a
# ":S<hash>" suffix on every qualified name after the first.
COLLISION_SUFFIX = re.compile(r":S[0-9a-f]{12}(?::\d+)?(?![0-9A-Za-z_])")

# Generated code, by where it is or by what its header comment says. The header
# has to say it of the file itself: a generator, or a comment on auto-generated
# values, mentions the same words.
GENERATED_DIRS = {"generated", "__generated__", "_generated"}
GENERATED_FILE = re.compile(r".*(?:\.pb(?:\.\w+)?|_pb2(?:_grpc)?|\.generated|\.min)\.\w+$|^zz_generated.*")
GENERATED_HEADER = re.compile(
    r"@generated\b"
    r"|^(?:(?:warning|note|notice|attention)\W+)?(?:"
    r"code generated\b.*\bdo not edit"
    r"|(?:this|the) (?:file|code|module|source)(?: file)? (?:is|was|has been) (?:auto-?|automatically )?generated\b"
    r"|this is (?:an? )?(?:auto-?|automatically )?generated (?:code|file|module)\b"
    r"|(?:auto-?|automatically )generated (?:code|file|by|from|with|using)\b"
    r"|(?:auto-?|automatically )?generated\b.*\bdo not (?:edit|modify|change))", re.I)

COMMENT_LINE = re.compile(r"^\s*(#|//|/\*|\*|--|;)")
TRAILING_COMMENT = re.compile(r"\s+(?://|#)\s[^\"'`]*$")
CLOSER_LINE = re.compile(r"^\s*[\]\})]*[;,]?\s*$|^\s*end\s*$")
TOKEN = re.compile(
    r'[A-Za-z_$][A-Za-z0-9_$]*|\d+(?:\.\d+)?|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`[^`]*`|\S'
)
KEYWORDS = set(keyword.kwlist) | {
    "function", "func", "fn", "var", "let", "const", "new", "this", "self",
    "null", "nil", "undefined", "true", "false", "switch", "case", "default",
    "throw", "throws", "catch", "public", "private", "protected", "static",
    "void", "int", "string", "bool", "boolean", "float", "double", "struct",
    "impl", "match", "mut", "pub", "go", "defer", "chan", "select", "range",
    "typeof", "instanceof", "do", "end", "then", "elif", "unless", "begin",
}


def fail(message, code=2):
    print("untangle: " + message, file=sys.stderr)
    sys.exit(code)


def is_test_path(path):
    parts = path.replace("\\", "/").split("/")
    if any(p.lower() in TEST_DIRS for p in parts[:-1]):
        return True
    # Test-helper packages: testutil and the like, and Go's httptest convention.
    for p in parts[:-1]:
        p = p.lower()
        if re.fullmatch(r"test(util|utils|helpers?|support)", p) or \
                parts[-1].endswith(".go") and p.endswith("test") and p not in ("latest", "contest"):
            return True
    return bool(TEST_FILE.match(parts[-1]))


def module_of(path):
    head = os.path.dirname(path)
    return head or "."


def plain(text):
    """`text` with the collision suffixes of any qualified names removed."""
    return COLLISION_SUFFIX.sub("", text)


def bare(name):
    """The last component of a qualified name or dotted call target."""
    tail = plain(name).rsplit("::", 1)[-1]
    return re.split(r"[.#:]", tail)[-1]


def says_generated(lines):
    """Whether the comments that open a file say that a tool wrote it."""
    closing = None  # what ends the block comment the line is in
    for line in lines[:40]:
        text = line.strip()
        if closing is None:
            opened = re.match(r"/\*|<!--|\"\"\"|'''", text)
            if opened:
                closing = {"/*": "*/", "<!--": "-->"}.get(opened.group(0), opened.group(0))
                text = text[len(opened.group(0)):]
            elif text and not COMMENT_LINE.match(text):
                return False  # the code starts here
        if GENERATED_HEADER.search(re.sub(r"^\W+(?<!@)", "", text)):
            return True
        if closing and closing in text:
            closing = None
    return False


def generated_files(root, paths):
    """{path: how it was recognised} for the files a tool wrote."""
    found, attribute = {}, {}
    try:
        out = subprocess.run(["git", "-C", root, "check-attr", "-z", "--stdin", "linguist-generated"],
                             input="\0".join(paths), capture_output=True, text=True, check=True).stdout
        fields = out.split("\0")
        attribute = dict(zip(fields[0::3], fields[2::3]))
    except (OSError, subprocess.CalledProcessError):
        pass
    for path in paths:
        parts = path.split("/")
        if attribute.get(path) in ("unset", "false"):
            continue  # .gitattributes says it isn't
        if attribute.get(path) in ("set", "true"):
            found[path] = ".gitattributes"
        elif set(parts[:-1]) & GENERATED_DIRS or GENERATED_FILE.match(parts[-1]):
            found[path] = "its path"
        else:
            try:
                with open(os.path.join(root, path), encoding="utf-8", errors="replace") as fh:
                    if says_generated([fh.readline() for _ in range(40)]):
                        found[path] = "its header"
            except OSError:
                pass
    return found


def own_files(root):
    """A pattern for untangle's own files in the repository at `root`: the
    folder this script runs from, when that is inside the repository, and any
    copy installed as a skill of the same name for an agent (.claude/skills/
    untangle, .agents/skills/untangle and the like). They're the auditor, not
    the code under audit."""
    skill = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
    patterns = [r"(?:.*/)?\.[^/]+/skills/%s/" % re.escape(os.path.basename(skill))]
    here = os.path.relpath(skill, os.path.realpath(root)).replace(os.sep, "/")
    if here != "." and here.split("/")[0] != "..":
        patterns.append(re.escape(here) + "/")
    return re.compile("|".join(patterns))


def load_json(text):
    try:
        value = json.loads(text or "{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


class Graph:
    """One graph.db, with every path made relative to its repository root."""

    def __init__(self, path, own=None):
        if not os.path.isfile(path):
            fail("no graph database at %s" % path)
        try:
            conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
            meta = dict(conn.execute("SELECT key, value FROM metadata"))
        except sqlite3.DatabaseError as exc:
            fail("%s is not a readable code-review-graph database (%s)" % (path, exc))
        version = meta.get("schema_version")
        if str(version) != str(SUPPORTED_SCHEMA):
            older = str(version).isdigit() and int(version) < SUPPORTED_SCHEMA
            if older:
                fix = ("An older code-review-graph built it. Upgrade with `pipx "
                       "upgrade code-review-graph` or `uv tool install "
                       "code-review-graph@latest`, then run `code-review-graph build` (an "
                       "`update` keeps the old rows).")
            else:
                fix = ("A newer code-review-graph built it, and these queries may read "
                       "the wrong columns. Update untangle, or install "
                       "code-review-graph 2.4.x, delete the graph's folder and build "
                       "again.")
            fail("%s has code-review-graph schema version %s, but this script reads "
                 "version %d (code-review-graph 2.4.x). %s"
                 % (path, version, SUPPORTED_SCHEMA, fix))
        self.meta = meta
        self.root = (meta.get("repo_root") or "").rstrip("/") + "/"
        self.head = meta.get("git_head_sha")
        self.own = own or own_files(self.root)
        self.own_found = set()  # untangle's own files that the graph holds
        self.nodes = {}
        self.by_name = defaultdict(list)
        self.by_file = defaultdict(list)
        self.by_identity = defaultdict(list)  # qualified name, suffix removed -> nodes
        self.files = set()
        rows = conn.execute(
            "SELECT kind, name, qualified_name, file_path, line_start, line_end, "
            "parent_name, is_test, language, extra FROM nodes"
        )
        for kind, name, qn, fpath, start, end, parent, is_test, lang, extra in rows:
            fpath = self.rel(fpath)
            if self.own.match(fpath):
                self.own_found.add(fpath)
                continue
            extra = load_json(extra)
            if kind == "File":
                if "config_format" not in extra:  # JSON and YAML files aren't code
                    self.files.add(fpath)
                continue
            node = {
                "kind": kind,
                "name": name,
                "qn": self.rel(qn),
                "file": fpath,
                "start": start or 0,
                "end": end or start or 0,
                "parent": parent,
                "test": bool(is_test) or kind == "Test" or is_test_path(fpath),
                "generated": False,  # the auditor marks them
                "lang": lang or "",
                "go_kind": extra.get("go_kind"),
                "decl": str(extra.get("go_kind") or extra.get("typescript_kind") or ""),
                "decorators": [re.sub(r"\s+#[^'\"]*$", "", str(d))
                               for d in extra.get("decorators", []) or []],
            }
            self.nodes[node["qn"]] = node
            self.by_name[name].append(node)
            self.by_file[fpath].append(node)
            self.by_identity[plain(node["qn"])].append(node)
        self.edges = []
        rows = conn.execute(
            "SELECT kind, source_qualified, target_qualified, file_path, line, "
            "confidence, confidence_tier, target_resolution, extra FROM edges "
            "WHERE kind != 'CONTAINS'"
        )
        for kind, src, dst, fpath, line, conf, tier, res, extra in rows:
            if self.own.match(self.rel(fpath) or ""):
                continue
            extra = load_json(extra)
            self.edges.append({
                "kind": kind,
                "src": self.rel(src),
                "dst": self.rel(dst),
                "file": self.rel(fpath),
                "line": line or 0,
                "confidence": conf if conf is not None else 1.0,
                "tier": tier or "EXTRACTED",
                "resolution": res,
                # A call to a name several definitions in one file share: the
                # target is stored as a bare name, the definitions listed here.
                "shared": [self.rel(t) for t in extra.get("ambiguous_targets") or []]
                if "collision_endpoint" in extra else [],
            })
        conn.close()
        self._index()

    def rel(self, path):
        if path and self.root != "/" and path.startswith(self.root):
            return path[len(self.root):]
        return path

    def _index(self):
        self.incoming = defaultdict(list)   # target qn -> edges
        self.outgoing = defaultdict(list)   # source qn -> edges
        self.bare_calls = defaultdict(list)  # bare target name -> unresolved CALLS
        for e in self.edges:
            self.outgoing[e["src"]].append(e)
            if e["dst"] in self.nodes:
                self.incoming[e["dst"]].append(e)
            elif any(t in self.nodes for t in e["shared"]):
                for t in e["shared"]:
                    self.incoming[t].append(e)
            elif e["kind"] == "IMPORTS_FROM" and "::" in e["dst"]:
                self.incoming[e["dst"]].append(e)
            elif e["kind"] in ("CALLS", "REFERENCES") and "::" not in e["dst"]:
                self.bare_calls[bare(e["dst"])].append(e)
        # Subclasses: INHERITS/IMPLEMENTS targets are often bare names.
        self.children = defaultdict(list)
        self.bases = defaultdict(list)
        for e in self.edges:
            if e["kind"] not in ("INHERITS", "IMPLEMENTS"):
                continue
            base = self.resolve_class(e["dst"], e["file"])
            self.bases[e["src"]].append(base["qn"] if base else e["dst"])
            if base:
                self.children[base["qn"]].append(e["src"])

    def resolve_class(self, target, from_file):
        if target in self.nodes:
            return self.nodes[target]
        name = bare(target)
        found = [n for n in self.by_name.get(name, []) if n["kind"] in ("Class", "Type")]
        same = [n for n in found if n["file"] == from_file]
        if same:
            return same[0]
        return found[0] if len(found) == 1 else None

    def source_is_test(self, edge):
        node = self.nodes.get(edge["src"])
        if node:
            return node["test"]
        return is_test_path(edge["file"])

    def same(self, node):
        """This graph's nodes for a definition of another graph. A suffix can
        appear or change between two builds, so fall back to the plain name."""
        if node["qn"] in self.nodes:
            return [self.nodes[node["qn"]]]
        return self.by_identity.get(plain(node["qn"]), [])

    def users_of(self, node):
        return [u for n in self.same(node) for u in self.usage(n)["users"]]

    def functions(self):
        """The functions under audit: neither tests nor generated code."""
        return [n for n in self.nodes.values()
                if n["kind"] == "Function" and not n["test"] and not n["generated"]]

    def usage(self, node):
        """Who uses `node`: resolved users split by test/non-test, plus possible
        users through unresolved calls that only name it."""
        users, tests, refs = [], [], []
        for e in self.incoming.get(node["qn"], []):
            if e["src"] == node["qn"]:
                continue  # recursion
            if e["kind"] not in USE_EDGES + ("IMPORTS_FROM",):
                continue
            where = "%s:%d" % (e["file"], e["line"])
            if self.source_is_test(e):
                tests.append(where)
            else:
                users.append({"by": e["src"], "at": where, "kind": e["kind"],
                              "confidence": e["confidence"], "tier": e["tier"]})
                if e["kind"] == "REFERENCES":
                    refs.append(where)
        possible = [
            "%s:%d" % (e["file"], e["line"])
            for e in self.bare_calls.get(node["name"], [])
            if e["src"] != node["qn"] and not self.source_is_test(e)
        ]
        return {"users": users, "tests": tests, "references": refs, "possible": possible}

    def overrides(self, node):
        """Base classes of the node's class that are outside the repo, and
        whether an in-repo ancestor defines a method with the same name."""
        if not node.get("parent"):
            return False, []
        cls = [n for n in self.by_file.get(node["file"], [])
               if n["kind"] in ("Class", "Type") and n["name"] == node["parent"]]
        if not cls:
            return False, []
        external, seen, todo = [], set(), [cls[0]["qn"]]
        while todo:
            qn = todo.pop()
            if qn in seen:
                continue
            seen.add(qn)
            for base in self.bases.get(qn, []):
                if base in self.nodes:
                    base_node = self.nodes[base]
                    for m in self.by_file.get(base_node["file"], []):
                        if m["kind"] == "Function" and m["name"] == node["name"] \
                                and m["parent"] == base_node["name"]:
                            return True, external
                    todo.append(base)
                else:
                    external.append(base)
        return False, external


class Source:
    """Reads function bodies from the working tree."""

    def __init__(self, root):
        self.root = root
        self.cache = {}

    def lines(self, node):
        path = os.path.join(self.root, node["file"])
        if path not in self.cache:
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    self.cache[path] = fh.read().splitlines()
            except OSError:
                self.cache[path] = []
        return self.cache[path][max(node["start"] - 1, 0):node["end"]]

    def body(self, node):
        """Statement lines of the body: signature, docstring, comments, blank
        lines and lone closing brackets removed."""
        lines = self.lines(node)
        if not lines:
            return []
        if len(lines) == 1:
            return [lines[0].strip()]
        # Skip the signature: up to the first line that opens the body.
        start = 0
        for i, line in enumerate(lines):
            text = line.split("#")[0].split("//")[0].rstrip()
            if text.endswith((":", "{", "=>", "=", " do", " then")) or text.endswith(") ->"):
                start = i + 1
                break
            if i > 10:
                start = 1
                break
        else:
            start = 1
        out, in_doc = [], None
        for line in lines[start:]:
            text = line.strip()
            if in_doc:
                if in_doc in text:
                    in_doc = None
                continue
            if not out and text[:3] in ('"""', "'''"):
                quote = text[:3]
                if text.count(quote) == 1:
                    in_doc = quote
                continue
            if not text or COMMENT_LINE.match(text) or CLOSER_LINE.match(text):
                continue
            out.append(text)
        return out

    def numbered(self, node):
        """(line number, text) of the body, closing brackets included; no
        signature, comments or blank lines."""
        lines, body = self.lines(node), self.body(node)
        if len(lines) < 2 or not body:
            return []
        start = next((i for i, t in enumerate(lines) if i and t.strip() == body[0]), 1)
        return [(node["start"] + i, TRAILING_COMMENT.sub("", t.expandtabs(4)))
                for i, t in enumerate(lines[start:], start) if t.strip() and not COMMENT_LINE.match(t)]

    def literals(self, node):
        """The long string literals of the body, whitespace folded: SQL,
        templates, messages."""
        return {re.sub(r"\s+", " ", t) for t in TOKEN.findall("\n".join(self.body(node)))
                if t[0] in "\"'`" and len(t) > 32}

    def tokens(self, node):
        return self.normal("\n".join(self.body(node)))

    @staticmethod
    def normal(text):
        """The tokens of `text` with local names folded into one."""
        result = []
        toks = TOKEN.findall(text)
        for i, tok in enumerate(toks):
            nxt = toks[i + 1] if i + 1 < len(toks) else ""
            prev = toks[i - 1] if i else ""
            if tok[0] in "\"'`":
                result.append(tok if len(tok) <= 32 else "STR")
            elif re.match(r"[A-Za-z_$]", tok):
                if tok in KEYWORDS or nxt == "(" or prev == ".":
                    result.append(tok)
                else:
                    result.append("ID")
            else:
                result.append(tok)
        return result


def changed_lines(root, baseline_sha):
    """Lines of the working tree that differ from the baseline commit, per file."""
    try:
        out = subprocess.run(
            ["git", "-C", root, "diff", "-U0", "--no-color", "--no-ext-diff",
             baseline_sha, "--"],
            capture_output=True, text=True, check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        fail("git diff against the baseline %s failed: %s" % (baseline_sha, exc))
    touched, current = defaultdict(set), None
    for line in out.splitlines():
        if line.startswith("+++ "):
            current = None if line[4:] == "/dev/null" else line[6:]
        elif line.startswith("@@") and current:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            start, count = int(m.group(1)), int(m.group(2) or 1)
            if count == 0:
                touched[current].update({max(start, 1), start + 1})
            else:
                touched[current].update(range(start, start + count))
    return touched


def name_similarity(a, b):
    a = re.sub(r"[^a-z0-9]", "", a.lower())
    b = re.sub(r"[^a-z0-9]", "", b.lower())
    return difflib.SequenceMatcher(None, a, b).ratio()


def jaccard(a, b):
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def rarity(sets):
    """Weights that count what few functions share for more than what most do:
    error handling and response writing are in half the handlers, the query a
    handler runs is not."""
    seen = defaultdict(int)
    for items in sets:
        for item in items:
            seen[item] += 1
    return {item: math.log(1 + len(sets) / n) for item, n in seen.items()}


def overlap(a, b, weight):
    """Jaccard similarity of two sets with weighted members."""
    union = sum(weight[x] for x in a | b)
    return sum(weight[x] for x in a & b) / union if union else 0.0


def shingles(tokens, k=3):
    return {tuple(tokens[i:i + k]) for i in range(max(len(tokens) - k + 1, 0))}


STRING_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`[^`\n]*`')
WORD = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
# Prose, and untangle's own reports, name symbols without using them.
PROSE_EXT = (".md", ".mdx", ".rst", ".txt", ".adoc")
# In data files a bare word is a key or a value, not a use of a function.
DATA_EXT = (".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".lock", ".sum", ".mod", ".css", ".svg")
# Languages that can call each other's functions by name. A file in one family
# can't use a function of another; SQL is the exception, called from strings.
FAMILY = {lang: "web" for lang in ("javascript", "typescript", "tsx", "jsx", "astro", "vue", "svelte")}
FAMILY.update({lang: "jvm" for lang in ("java", "kotlin", "scala", "groovy")})
FAMILY.update({lang: "c" for lang in ("c", "cpp", "objc")})
# Languages where a method is always called through a receiver.
RECEIVER = {"go", "python", "rust", "web"}
# A line that opens a block of declarations: Go and TypeScript types.
TYPE_BLOCK = re.compile(r"^(\s*)(?:export\s+)?(?:type|interface)\b.*\{\s*$|^(\s+)\w+\s+(?:struct|interface)\s*\{\s*$")
IMPORT_LINE = re.compile(r"^\s*(?:import|from|use|export)\s+[\w.*{\"'@]|\brequire\(|^\s*(?:\w+\s+)?\"[\w.~/-]+\"\s*$")


# A type or a function handed over under a name, to be reached by that name: an
# entry of a literal (`"Client": lib.NewClient`), or an argument of a call that
# says it registers, binds or exposes something.
REGISTRATION = re.compile(r"""(?:^|[\s{,(\[])(["'`])[\w$./:-]+\1\s*:(?!=)"""
                          r"""|(?:[Rr]egister|[Ee]xpose|[Bb]ind)[A-Z_]?\w*\s*\(""")
REGISTERS = re.compile(r"""["'`]\s*:|[Rr]egister|[Ee]xpose|[Bb]ind""")


def family(lang):
    return FAMILY.get(lang, lang)


class TextUses:
    """Where a function's name is used as code in any file git doesn't ignore,
    the files the graph doesn't parse included: called (`name(`, in SQL inside
    strings too), rendered (`<Name`), or passed or reached as a value.

    The graph misses calls through interface fields and function values, and
    everything a template or a SQL trigger does, so a function the graph gives
    no callers but the text uses may well be reached. The same word can name
    something else, though. A match doesn't count when it is a declaration, a
    key, a type or a field, when the graph resolved that call to another
    definition, or when the function couldn't be reached by that spelling."""

    def __init__(self, graph, names):
        self.g = graph
        self.source = Source(graph.root)
        self.uses = defaultdict(list)    # name -> [(file, line, kind, qualifier)]
        self.imports = defaultdict(set)  # file -> words on its import lines
        self.fields = defaultdict(set)   # language family -> declared field names
        self.mentions = defaultdict(list)  # name -> [(file, line)], in any text but code comments
        self.registered = []             # (file, line, qualifier, name) handed over under a name
        self.packages = defaultdict(set)  # Go directory -> the package names in it
        self.prose = []                  # (file, lines) of the documentation
        self.paths = []                  # every file git doesn't ignore
        self.types = {n["name"] for n in graph.nodes.values() if n["kind"] in ("Class", "Type")}
        self.lang = {path: family(nodes[0]["lang"]) for path, nodes in graph.by_file.items() if nodes}
        self.starts = {(n["file"], n["start"], n["name"]) for n in graph.nodes.values()}
        self.calls = defaultdict(set)    # (file, line, name) -> definitions called there
        for e in graph.edges:
            if e["kind"] == "CALLS" and e["dst"] in graph.nodes:
                self.calls[(e["file"], e["line"], bare(e["dst"]))].add(e["dst"])
        self.patterns = {}               # name -> compiled (call, value) patterns
        self.ok = True
        root = graph.root.rstrip("/")
        try:
            out = subprocess.run(["git", "-C", root, "ls-files", "-z",
                                  "--cached", "--others", "--exclude-standard"],
                                 capture_output=True, check=True).stdout
        except (OSError, subprocess.CalledProcessError):
            self.ok = False
            return
        for path in out.decode("utf-8", "replace").split("\0"):
            if not path or path.startswith("untangle/") or graph.own.match(path):
                continue
            self.paths.append(path)
            full = os.path.join(root, path)
            try:
                if os.path.getsize(full) > 2_000_000:
                    continue
                with open(full, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\0" in raw[:8192]:
                continue
            lines = raw.decode("utf-8", "replace").splitlines()
            if path.lower().endswith(PROSE_EXT):
                self.prose.append((path, lines))
            if path.lower().endswith(PROSE_EXT + DATA_EXT):
                self.skim(path, lines, names)
            else:
                self.scan(path, lines, names)

    def skim(self, path, lines, names):
        """Names in documentation and data files. In prose a plain word is
        just a word: it counts in backquotes, called, or spelled like code."""
        prose = path.lower().endswith(PROSE_EXT)
        for i, line in enumerate(lines, 1):
            if not prose and COMMENT_LINE.match(line):
                continue
            for name in set(WORD.findall(line)) & names:
                if not prose or re.search(r"_|[a-z][A-Z]", name) or \
                        re.search(r"(?:`|\.)%s\b|\b%s(?:`|\()" % (re.escape(name), re.escape(name)), line):
                    self.mentions[name].append((path, i))

    def mentioned(self, node):
        """Lines that name the function, its own definition and body aside."""
        return [(path, line) for path, line in self.mentions.get(node["name"], [])
                if path != node["file"] or not node["start"] <= line <= node["end"]]

    def scan(self, path, lines, names):
        block = None  # indentation of the type declaration the line is in
        known, tests = names | self.types, is_test_path(path)
        for i, line in enumerate(lines, 1):
            if COMMENT_LINE.match(line):
                continue
            cut = re.search(r"(?<![:\"'])//", line)
            if cut:
                line = line[:cut.start()]
            if IMPORT_LINE.search(line):
                self.imports[path].update(WORD.findall(line))
            words = set(WORD.findall(line))
            for name in words & names:
                self.mentions[name].append((path, i))
            package = re.match(r"package\s+(\w+)", line) if path.endswith(".go") else None
            if package and not tests:
                self.packages[module_of(path)].add(package.group(1))
            if known & words and REGISTERS.search(line) and not tests and \
                    not re.match(r"\s*(?:export\s+)?(?:async\s+)?(?:func|function|def|fn|class)\b", line):
                for m in REGISTRATION.finditer(line):
                    value = STRING_LITERAL.sub('""', line[m.end():])
                    self.registered += [(path, i, v.group(1), v.group(2)) for v in re.finditer(
                        r"(?<![\w$.])(?:([\w$]+)\.)?([A-Za-z_$][\w$]*)(?!\s*[\w$.(])", value)
                        if v.group(2) in names or v.group(2) in self.types]
            if block is not None:
                if re.match(r"\s{0,%d}\}" % block, line):
                    block = None
                else:
                    m = re.match(r"\s*(?:readonly\s+)?(\w+(?:\s*,\s*\w+)*)\??\s*(?=[\w:*\[{])", line)
                    self.fields[self.lang.get(path)].update(WORD.findall(m.group(1)) if m else ())
                    continue  # declares members, uses none
            opened = TYPE_BLOCK.match(line)
            if opened:
                block = len(opened.group(1) or opened.group(2) or "")
            found = words & names
            if not found:
                continue
            code = STRING_LITERAL.sub('""', line)
            for name in found:
                if name not in self.patterns:
                    n = r"(?:([\w$]*)[)\]]?\??(?:\.|->|::))?(?<![\w$])" + re.escape(name)
                    self.patterns[name] = (re.compile(n + r"\s*\("),
                                           re.compile(n + r"(?![\w$])(?!\s*(?:\(|:[^:]))"))
                call_of, value_of = self.patterns[name]
                calls, values = list(call_of.finditer(line)), list(value_of.finditer(code))
                if (path, i, name) in self.starts:  # the definition itself, not a use
                    calls, values = (calls[1:], values) if calls else (calls, values[1:])
                for kind, found_here, text in (("call", calls, line), ("value", values, code)):
                    for m in found_here:
                        if kind == "call" and re.search(r"\b(?:func|function|def|fn)\s+$", text[:m.start()]):
                            continue
                        qualifier = m.group(1)
                        if qualifier and self.lang.get(path) == "go" and text[:m.start()].endswith("."):
                            qualifier = ""  # `c.scope.name`: a field, not the package scope
                        if kind == "value" and text[:m.end() - len(name)].endswith("<"):
                            kind_here, qualifier = "render", None
                        else:
                            kind_here = kind
                        self.uses[name].append((path, i, kind_here, qualifier))

    def could_be(self, node, use):
        """Whether a match of node's name could be a use of node itself."""
        path, line, kind, qualifier = use
        name, lang, here = node["name"], family(node["lang"]), self.lang.get(path)
        if path == node["file"] and node["start"] <= line <= node["end"] and lang != "sql":
            return False  # calls itself (in SQL the graph's end runs into the triggers below)
        if here and here != lang and lang != "sql":
            return False  # another language's word
        called = self.calls.get((path, line, name), ())
        if qualifier is None and lang in RECEIVER:
            # A bare `name(` can't be a method nor, in Go, another package's
            # function, so a resolution that says so is a wrong guess.
            called = [qn for qn in called if not self.g.nodes[qn].get("parent") and (
                lang != "go" or module_of(self.g.nodes[qn]["file"]) == module_of(path))]
        if called and node["qn"] not in called:
            return False  # the graph knows which definition this calls
        if not here or lang not in RECEIVER:
            return True
        if not node.get("parent") and qualifier in self.imports[path] and qualifier in (
                os.path.splitext(os.path.basename(node["file"]))[0],
                os.path.basename(module_of(node["file"]))):
            return True  # `module.name`, whatever else is called name
        if qualifier is None and lang == "go" and not node.get("parent"):
            return module_of(path) == module_of(node["file"])  # a bare name is no field
        names_type = name in self.types and (lang != "go" or qualifier in self.imports[path])
        if kind == "value" and (names_type or name in self.fields[here]) \
                and not (node.get("parent") and self.on_itself(path, line, qualifier, node["parent"])):
            return False  # reads the field or names the type
        if node.get("parent"):
            return qualifier is not None and not (lang == "go" and qualifier in self.imports[path])
        if qualifier is None:
            return True
        # A plain function reached as `x.name`: x has to be a module.
        return qualifier in self.imports[path]

    def on_itself(self, path, line, qualifier, parent):
        """Whether the line is in a method of the class `parent` and
        `qualifier` is that method's own object."""
        for n in self.g.by_file.get(path, []):
            if n["parent"] == parent and n["start"] <= line <= n["end"]:
                return qualifier in ("self", "cls", "this") or bool(re.match(
                    r"func\s*\(\s*%s\s" % re.escape(qualifier or " "), self.source.lines(n)[0]))
        return False

    def ruled_out(self, node):
        """Lines that reach the name through some object (`x.name`) but were
        taken for a field or a type: a verifier should look at them first."""
        return sorted({"%s:%d" % u[:2] for u in self.uses.get(node["name"], [])
                       if u[2] == "value" and u[3] and not is_test_path(u[0])
                       and self.lang.get(u[0]) == family(node["lang"])
                       and not self.could_be(node, u)})

    def of(self, node, exclude_files=()):
        """Places outside the given files that could use node."""
        return ["%s:%d (%s)" % u[:3] for u in self.uses.get(node["name"], [])
                if u[0] not in exclude_files and self.could_be(node, u)]


class PublicApi:
    """Which functions other repositories could use, so that no use in this one
    proves nothing. That depends on what the repository is: a function is
    public when its language lets another project import it, and the repository
    offers itself for import, in its documentation or by being nothing else
    (no program to run). An application or a private package has no public API,
    however many names it exports."""

    def __init__(self, auditor):
        self.a = auditor
        self.root = auditor.g.root
        self.text = auditor.text_uses()
        self.manifests = defaultdict(dict)  # file name -> folder -> text
        for path in self.text.paths:
            name = path.rsplit("/", 1)[-1]
            if name in ("go.mod", "package.json", "pyproject.toml", "setup.py", "setup.cfg") \
                    and not is_test_path(path) and "node_modules/" not in path:
                try:
                    with open(os.path.join(self.root, path), encoding="utf-8", errors="replace") as fh:
                        self.manifests[name][module_of(path)] = fh.read()
                except OSError:
                    pass
        self.modules = {}  # folder of a go.mod -> module path
        for folder, text in self.manifests["go.mod"].items():
            m = re.search(r"^module\s+(\S+)", text, re.M)
            if m:
                self.modules[folder] = m.group(1).strip('"')
        self.documented = {}  # Go package folder -> the line that shows its import
        for folder, module in self.modules.items():
            shown = re.compile(r'(?:"|go get\s(?:.*\s)?)%s((?:/[\w.-]+)*)(?![\w/])' % re.escape(module))
            for path, lines in self.text.prose:
                for i, line in enumerate(lines, 1):
                    for m in shown.finditer(line):
                        package = os.path.normpath(os.path.join(folder, m.group(1).lstrip("/")))
                        if self.importable(package):
                            self.documented.setdefault(package, "%s:%d" % (path, i))

    def importable(self, folder):
        names = self.text.packages.get(folder, set())
        return bool(names) and "main" not in names and "internal" not in folder.split("/")

    def nearest(self, name, path):
        """The folder of the closest manifest above `path`."""
        folder = module_of(path)
        while True:
            if folder in self.manifests[name]:
                return folder
            if folder == ".":
                return None
            folder = module_of(folder)

    def go(self, node):
        folder = self.nearest("go.mod", node["file"])
        module = self.modules.get(folder)
        if not module or "." not in module.split("/")[0] or not self.importable(module_of(node["file"])):
            return None
        if node.get("parent") and not node["parent"].lstrip("*")[:1].isupper():
            return None
        inside = [d for d in self.text.packages
                  if self.nearest("go.mod", d + "/x") == folder]
        shown = next((line for d, line in sorted(self.documented.items()) if d in inside), None)
        if shown:
            return "the documentation offers this module for import (%s)" % shown
        if not any("main" in self.text.packages[d] for d in inside):
            return "the module has no main package: importing it is its only use"
        return None

    def web(self, node):
        folder = self.nearest("package.json", node["file"])
        package = load_json(self.manifests["package.json"].get(folder))
        entry = next((k for k in ("exports", "main", "module", "types", "browser") if package.get(k)), None)
        if package.get("private") or not package.get("name") or not entry:
            return None
        return "%s publishes a package with `%s`" % (os.path.normpath(os.path.join(folder, "package.json")), entry)

    def python(self, node):
        for name in ("pyproject.toml", "setup.py", "setup.cfg"):
            folder = self.nearest(name, node["file"])
            if folder is None:
                continue
            text = self.manifests[name][folder]
            parts = os.path.relpath(node["file"], folder).replace(os.sep, "/").split("/")
            parts = parts[1:] if parts[0] == "src" else parts
            if "Private ::" in text or any(p.startswith("_") and p != "__init__.py" for p in parts) \
                    or name == "pyproject.toml" and not re.search(r"^\[(?:project|tool\.poetry)\]", text, re.M):
                return None
            top = re.escape(os.path.splitext(parts[0])[0])
            shown = re.compile(r"^[\s>.]*(?:from|import)\s+%s\b" % top)
            for path, lines in self.text.prose:
                for i, line in enumerate(lines, 1):
                    if shown.match(line):
                        return "the documentation offers it for import (%s:%d)" % (path, i)
            if not re.search(r"scripts\]|entry_points|console_scripts", text):
                return "%s packages it and declares no command to run" % os.path.normpath(os.path.join(folder, name))
            return None
        return None

    def why(self, node):
        """Why the function is public API, or None."""
        kind = {"go": self.go, "python": self.python, "web": self.web}.get(family(node["lang"]))
        return kind(node) if kind and self.a.exported(node) else None


class Exposed:
    """Functions reached by name from outside the code the graph sees: the
    methods of a type that is registered under a name, itself or through its
    constructor, and what generated bindings of another language list. A
    scripting engine, an RPC server or a template calls those by reflection."""

    def __init__(self, auditor, api):
        self.a, self.g, self.text, self.api = auditor, auditor.g, auditor.text_uses(), api
        self.aliases = {}  # Go file -> import name -> folder in this repository
        self.members = defaultdict(list)  # (folder, type) -> its methods
        self.types = defaultdict(set)     # folder -> type names
        self.bound = defaultdict(list)    # (class, name) -> where generated code declares it
        for n in self.g.nodes.values():
            if n["kind"] in ("Class", "Type"):
                self.types[module_of(n["file"])].add(n["name"])
            elif n["kind"] == "Function" and n["generated"]:
                self.bound[(n["parent"], n["name"])].append(n)
            elif n["kind"] == "Function" and n["parent"]:
                self.members[(module_of(n["file"]), n["parent"])].append(n)
        self.where = {}  # (folder, type) -> the line that registers it
        todo = []
        for path, line, qualifier, name in self.text.registered:
            for folder in self.folders(path, qualifier, name):
                at = "%s:%d" % (path, line)
                if name in self.types[folder]:
                    todo.append((folder, name, at))
                for made in self.made_by(folder, name):
                    todo.append((folder, made, at))
        while todo:
            folder, name, at = todo.pop()
            if (folder, name) in self.where:
                continue
            self.where[(folder, name)] = at
            for m in self.members[(folder, name)]:  # what its methods return is in reach too
                if self.a.exported(m):
                    after = (self.a.src.lines(m) or [""])[0].split(m["name"], 1)[-1]
                    inner = balanced(after, after.find("(")) if "(" in after else None
                    returned = after[inner[1] + 1:] if inner else ""
                    todo += [(folder, w, at) for w in WORD.findall(returned) if w in self.types[folder]]

    def folders(self, path, qualifier, name):
        """The folders whose `name` a line of `path` could mean."""
        if not path.endswith(".go"):
            files = {n["file"] for n in self.g.by_name.get(name, [])}
            here = [f for f in files if f == path]
            near = [f for f in files if os.path.splitext(os.path.basename(f))[0] in self.text.imports[path]
                    or name in self.text.imports[path]]
            return {module_of(f) for f in here or near or files} if len(here or near or files) == 1 else set()
        if not qualifier:
            return {module_of(path)}
        if path not in self.aliases:
            known = {}
            try:
                with open(os.path.join(self.g.root, path), encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                text = ""
            for m in re.finditer(r'^\s*(?:import\s+)?(?:([\w.]+)\s+)?"([^"\s]+)"\s*(?://.*)?$', text, re.M):
                for folder, module in self.api.modules.items():
                    if m.group(2) == module or m.group(2).startswith(module + "/"):
                        target = os.path.normpath(os.path.join(folder, m.group(2)[len(module):].lstrip("/")))
                        known[m.group(1) or re.sub(r"/v\d+$", "", m.group(2)).rsplit("/", 1)[-1]] = target
            self.aliases[path] = known
        folder = self.aliases[path].get(qualifier)
        return {folder} if folder else set()

    def made_by(self, folder, name):
        """The types a constructor called `name` in `folder` builds."""
        if not re.match(r"(?i)(?:new|create|make|build)", name):
            return set()
        body = "\n".join("\n".join(self.a.src.lines(n)) for n in self.g.by_name.get(name, [])
                         if n["kind"] == "Function" and module_of(n["file"]) == folder)
        return {t for t in self.types[folder] if name.lower().endswith(t.lower())
                and re.search(r"\b%s\s*[{(]" % re.escape(t), body)}

    def of(self, node):
        """(evidence key, line) for the place that exposes the function."""
        if not self.a.exported(node):
            return None
        at = node.get("parent") and self.where.get((module_of(node["file"]), node["parent"]))
        if at:
            return "type_registered_by_name", at
        for n in self.bound.get((node["parent"], node["name"]), []):
            if family(n["lang"]) != family(node["lang"]):
                return "listed_in_generated_bindings", "%s:%d" % (n["file"], n["start"])
        return None


def balanced(text, i):
    """The text inside the bracket that opens at text[i], or None."""
    depth = 0
    for j in range(i, len(text)):
        if text[j] in "([{":
            depth += 1
        elif text[j] in ")]}":
            depth -= 1
            if depth == 0:
                return text[i + 1:j], j
    return None


def split_top(text):
    parts, depth, cur = [], 0, ""
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def param_names(lines, name):
    """The parameter names of the definition of `name` in `lines`, in order, or
    None when they can't be read (destructuring, no parenthesised list)."""
    text = "\n".join(lines[:12])
    m = re.search(r"(?<![\w$])%s\s*(?:=\s*(?:async\s+)?(?:function\s*)?)?(?:<[^>()]*>|\[[^\]()]*\])?\s*\("
                  % re.escape(name), text)
    if not m:
        return None
    inner = balanced(text, m.end() - 1)
    if inner is None:
        return None
    names = []
    for part in split_top(inner[0]):
        part = part.lstrip(".*&")
        if part[:1] in "{[":
            return None
        w = WORD.match(part)
        if not w:
            return None
        if w.group(0) not in ("self", "cls", "this"):
            names.append(w.group(0))
    return names


class Auditor:
    def __init__(self, graph, baseline=None):
        self.g = graph
        self.base = baseline
        self.src = Source(graph.root)
        self.notes = []
        self.scope = self.touched = None
        generated = generated_files(graph.root.rstrip("/"), sorted(graph.files | set(graph.by_file)))
        for node in graph.nodes.values():
            node["generated"] = node["file"] in generated
        self.generated = generated
        if generated:
            count = sum(n["generated"] and n["kind"] == "Function" for n in graph.nodes.values())
            self.notes.append(
                "%d generated files with %d functions were skipped: nothing is raised about their "
                "code, but what they use counts as used. Recognised by %s; the first ones: %s" % (
                    len(generated), count,
                    ", ".join("%s (%d)" % (how, list(generated.values()).count(how))
                              for how in sorted(set(generated.values()))),
                    ", ".join(sorted(generated)[:5])))
        if baseline:
            if not baseline.head:
                fail("the baseline graph records no git commit (metadata.git_head_sha)")
            touched = changed_lines(graph.root.rstrip("/"), baseline.head)
            self.touched = touched
            scope = set()
            for node in graph.nodes.values():
                if node["kind"] not in ("Function", "Class", "Type"):
                    continue
                if not baseline.same(node):
                    scope.add(node["qn"])
                elif touched.get(node["file"], set()) & set(range(node["start"], node["end"] + 1)):
                    scope.add(node["qn"])
            self.scope = scope

    def in_scope(self, node):
        return self.scope is None or node["qn"] in self.scope

    # -- dead or underused -------------------------------------------------

    def skip_reason(self, node):
        if node["name"].startswith("__") and node["name"].endswith("__"):
            return "dunder"
        if node["name"] in ENTRY_NAMES:
            return "entry point name"
        if node["lang"] == "go" and node.get("parent") and node["name"] in GO_INTERFACE_METHODS:
            return "satisfies a standard-library interface by name"
        if node["name"] in ROUTE_EXPORTS and \
                set(node["file"].split("/")[:-1]) & {"pages", "routes", "app", "api"}:
            return "a route handler the web framework calls by its exported name"
        for d in node["decorators"]:
            if d.split("(")[0].split(".")[-1] in {s.split(".")[-1] for s in SKIP_DECORATORS} \
                    or d.endswith((".setter", ".getter", ".deleter")):
                return "decorated @%s" % d
        if self.g.overrides(node)[0]:
            return "overrides an in-repo base method"
        return None

    def registration_hints(self, node):
        hints = []
        for d in node["decorators"]:
            if d.split("(")[0] not in PLAIN_DECORATORS:
                hints.append("decorated @%s" % d)
        _, external = self.g.overrides(node)
        if external:
            hints.append("method of a class extending %s (outside the repo)" % ", ".join(sorted(set(external))))
        return hints

    def text_uses(self):
        if not hasattr(self, "_text"):
            self._text = TextUses(self.g, {n["name"] for n in self.g.functions()})
            if not self._text.ok:
                self.notes.append("git ls-files failed, so dead-code candidates were not "
                                  "checked against the text of the repository")
        return self._text

    def file_has_production_users(self, path):
        if not hasattr(self, "_prod_files"):
            self._prod_files = set()
            for e in self.g.edges:
                if e["kind"] not in USE_EDGES + ("IMPORTS_FROM",) or self.g.source_is_test(e):
                    continue
                target = self.g.nodes.get(e["dst"])
                tfile = target["file"] if target else e["dst"].split("::")[0]
                if tfile != e["file"]:
                    self._prod_files.add(tfile)
            text = self.text_uses()
            # Callers the graph missed; a name defined twice wouldn't say whose.
            for node in self.g.functions():
                if node["file"] not in self._prod_files and len(self.g.by_name[node["name"]]) == 1 and any(
                        not is_test_path(u.split(":")[0]) for u in text.of(node, (node["file"],))):
                    self._prod_files.add(node["file"])
        return path in self._prod_files

    def dead(self):
        out = []
        text = self.text_uses()
        api = PublicApi(self)
        exposed = Exposed(self, api)
        demoted = single_callers = reached = 0
        for node in self.g.functions():
            if self.skip_reason(node):
                continue
            use = self.g.usage(node)
            hints = self.registration_hints(node)
            users = use["users"]
            demote, seen = False, []
            # Diff mode: a function the change left without callers.
            orphaned = bool(self.base and not users and self.base.users_of(node))
            if not self.in_scope(node) and not orphaned:
                continue
            size = len(self.src.body(node))
            ev = {"callers_outside_tests": len(users), "test_callers": use["tests"][:5],
                  "possible_callers_by_name": use["possible"][:5], "body_lines": size}
            if hints:
                ev["registration_hints"] = hints
            if not users:
                uses = text.of(node)
                seen = [u for u in uses if not is_test_path(u.split(":")[0])]
                if orphaned:
                    kind = "orphaned"
                    claim = ("`%s` had callers at the baseline and the change removed "
                             "the last one; nothing outside tests calls it now." % node["qn"])
                elif use["tests"] or uses and not seen:
                    kind = "test-only"
                    ev["test_callers"] = ev["test_callers"] or uses[:5]
                    claim = "`%s` is called only from tests; no production code calls it." % node["qn"]
                else:
                    kind = "no-callers"
                    claim = "`%s` has no callers, inside or outside tests." % node["qn"]
                # By how unlikely a use is, not by length, which only breaks
                # ties: a name found nowhere else, then one only tests have,
                # then one the text has, then one something may reach by name.
                named = [u for u in text.mentioned(node)]
                outside = ["%s:%d" % u for u in named if not is_test_path(u[0])]
                tier = 3 if outside else 4 if named or kind == "test-only" else 5
                ev["name_elsewhere"] = outside[:3] or ("only in tests" if tier == 4 else "nowhere")
                public = api.why(node)
                if public:
                    ev["public_api"] = public
                    shown = api.documented.get(module_of(node["file"]))
                    if shown:
                        ev["package_documented_at"] = shown
                        tier = 1
                if use["possible"]:
                    tier = min(tier, 2)
                if hints:
                    tier = min(tier, 1)
                if orphaned:
                    tier = 6
                rank = 1000 * tier - (500 if public else 0) + min(size, 400)
                reach = None if orphaned else exposed.of(node)
                if reach:
                    ev[reach[0]] = reach[1]
                    rank -= 10000
                    reached += 1
                    demote = True
                if kind == "test-only" and not self.file_has_production_users(node["file"]):
                    # Every function in the file serves tests alone: it's
                    # test support placed outside a test directory.
                    ev["file_used_only_by_tests"] = True
                    rank -= 20000
                    demote = True
            elif len(users) == 1 and not use["references"]:
                user = users[0]
                user_file = user["at"].rsplit(":", 1)[0]
                if user_file == node["file"] or size <= 2 or use["possible"]:
                    continue  # same-file decomposition; tiny ones are indirection's
                if os.path.splitext(os.path.basename(node["file"]))[0] == node["name"]:
                    continue  # the unit its file is named after (a component per file)
                if not self.base:
                    # Whole-repo mode: a unit with one caller is how code is
                    # split, and verifiers have refuted every one; count it.
                    single_callers += 1
                    continue
                if self.base.same(node) and len(self.base.users_of(node)) <= 1:
                    continue  # it had one caller or none before: not this change's doing
                kind = "single-caller"
                claim = ("`%s` lives in %s but has one caller, `%s`, in another file."
                         % (node["qn"], module_of(node["file"]), user["by"]))
                ev["only_caller"] = user
                rank = size / 10.0 - (100 if hints else 0)
                # One caller is suspicious for a generic helper in a shared
                # module; for a module's own API it is how modules are used.
                shared = set(node["file"].lower().split("/")[:-1]) & SHARED_DIRS
                ev["in_shared_module"] = bool(shared)
                if not shared:
                    rank -= 200
                seen = [u for u in text.of(node, exclude_files=(node["file"], user_file))
                        if not is_test_path(u.split(":")[0])]
            else:
                continue
            if seen:
                # The text uses it where the graph sees nothing: most likely a
                # call the graph didn't resolve. Keep it, below every other.
                ev["text_uses"] = seen[:3]
                # Under a name others share, the text may mean one of them.
                ev["definitions_of_that_name"] = len(self.g.by_name[node["name"]])
                if not orphaned:  # the change took its last known caller: always verify
                    rank -= 30000 if ev["definitions_of_that_name"] > 1 else 40000
                    demoted += 1
                    demote = True
            elif not users and text.ruled_out(node):
                ev["taken_for_a_field_or_type"] = text.ruled_out(node)[:5]
            h = self.hyp("dead", kind, node, claim, ev, rank)
            if demote:
                h["demoted"] = True  # never among the hypotheses sent to verifiers
            out.append(h)
        # The same name in several places and a caller for none: something
        # outside the repository asks for it (an interface, a build tag, a tool).
        unused = defaultdict(list)
        for h in out:
            if h["kind"] in ("no-callers", "test-only"):
                unused[bare(h["symbol"])].append(h)
        for name, hs in unused.items():
            files = {n["file"] for n in self.g.by_name[name] if n["kind"] == "Function" and not n["test"]}
            if len(hs) > 2 and len({h["location"] for h in hs}) >= len(files):
                for h in hs:
                    h["evidence"]["same_name_unused_elsewhere"] = len(hs) - 1
                    h["rank"] = min(h["rank"], 1000 + h["evidence"]["body_lines"])
        if reached:
            self.notes.append(
                "%d functions with no caller were set aside as unverified: their type is registered "
                "under a name, or generated bindings list them, so something calls them by name "
                "(`type_registered_by_name`, `listed_in_generated_bindings`)" % reached)
        if single_callers:
            self.notes.append(
                "%d functions with one caller in another file were not raised: in "
                "whole-repo mode that's ordinary decomposition, raised only in diff mode"
                % single_callers)
        if demoted:
            self.notes.append(
                "%d dead-code candidates were set aside as unverified: the text has what "
                "looks like a use of them where the graph records no edge (a template, a "
                "function value, an interface call, SQL). `text_uses` gives the lines; the "
                "ones whose name other definitions share come first" % demoted)
        return out

    # -- needless indirection ------------------------------------------------

    def exported(self, node):
        if node["lang"] == "go":
            return node["name"][:1].isupper()
        if node["lang"] == "python":
            return not node["name"].startswith("_")
        first = (self.src.lines(node) or [""])[0]
        return bool(re.search(r"\bexport\b|\bpublic\b|\bpub\b", first))

    def forwards(self, node, target):
        """Whether node's body is one call to `target` with node's own parameters,
        in order and unchanged, and nothing else: no defaults filled in, no
        conversion, no other statement. A call through a member (`s.inner.f(x)`)
        is delegation that keeps the member private, so it doesn't count."""
        lines = self.src.lines(node)
        params = param_names(lines, node["name"])
        if params is None:
            return False
        if len(lines) == 1:
            m = re.search(r"(?<![\w$])%s\s*(?:=\s*(?:async\s+)?(?:function\s*)?)?(?:<[^>()]*>|\[[^\]()]*\])?\s*\("
                          % re.escape(node["name"]), lines[0])
            closed = m and balanced(lines[0], m.end() - 1)
            if not closed:
                return False
            rest = lines[0][closed[1] + 1:]
            opener = re.search(r"\{|=>", rest) or re.search(r":", rest)
            if not opener:
                return False
            statement = rest[opener.end():].strip().rstrip(";").rstrip("}").strip()
        else:
            body = self.src.body(node)
            if len(body) != 1:
                return False
            statement = body[0]
        statement = statement.rstrip(";").strip()
        calls = list(re.finditer(r"(?<![\w$])%s\s*\(" % re.escape(target), statement))
        if len(calls) != 1:
            return False
        m = calls[0]
        inside = balanced(statement, m.end() - 1)
        if not inside or statement[inside[1] + 1:].strip(" ;"):
            return False
        args = [re.sub(r"\.\.\.$", "", a.lstrip(".*")).strip() for a in split_top(inside[0])]
        if args != params:
            return False
        prefix = statement[:m.start()]
        chain = re.search(r"(?:[\w$]+\??\.)*$", prefix).group(0)
        if not re.fullmatch(r"\s*(return\s+)?(await\s+)?", prefix[:len(prefix) - len(chain)]):
            return False
        return len([s for s in chain.split(".") if s.strip("?")]) <= 1

    def indirection(self):
        out = []
        for node in self.g.functions():
            if not self.in_scope(node) or self.skip_reason(node):
                continue
            use = self.g.usage(node)
            users = use["users"]
            if not users or use["references"] or self.registration_hints(node):
                continue
            calls = [e for e in self.g.outgoing.get(node["qn"], []) if e["kind"] == "CALLS"]
            resolved = [e for e in calls if e["dst"] in self.g.nodes]
            if len(calls) != 1 or not resolved:
                continue
            target = resolved[0]["dst"]
            forward = self.forwards(node, bare(target))
            if not forward:
                continue
            tnode = self.g.nodes[target]
            # The graph misses callers, so the text's calls count too.
            where = {u["at"].rsplit(":", 1)[0] for u in users} | {
                u.split(":")[0] for u in self.text_uses().of(node)
                if u.endswith("(call)") and not is_test_path(u.split(":")[0])}
            # What can reach a private target: its package in Go, its file elsewhere.
            reach = (lambda f: module_of(f) == module_of(tnode["file"])) if tnode["lang"] == "go" \
                else (lambda f: f == tnode["file"])
            outside = sorted(f for f in where if not reach(f))
            ev = {"callers_the_graph_found": [u["at"] for u in users[:5]],
                  "caller_files": sorted(where)[:8], "body": self.src.body(node)[:2],
                  "calls": target, "target_exported": self.exported(tnode)}
            if not self.exported(tnode) and outside:
                ev["callers_outside_targets_reach"] = outside[:5]
                claim = ("`%s` only passes its own arguments, unchanged, to the private `%s`, "
                         "which some of its callers can't reach; the two could be one "
                         "function under `%s`'s name." % (node["qn"], target, node["name"]))
            else:
                claim = ("`%s` only passes its own arguments, unchanged, to `%s`; its callers "
                         "could call that directly." % (node["qn"], target))
            # A wrapper with few callers is the likelier leftover; an exported
            # one with many is likelier a deliberate name for an API.
            rank = 20 + 10.0 / len(users) - (5 if self.exported(node) else 0)
            out.append(self.hyp("indirection", "pass-through", node, claim, ev, rank))
        # Abstractions with a single implementation.
        for qn, kids in self.g.children.items():
            base = self.g.nodes[qn]
            if base["test"] or base["generated"] or base.get("go_kind") == "struct":
                continue  # Go records struct embedding as INHERITS: reuse, not abstraction
            all_kids = [k for k in set(kids) if k in self.g.nodes]
            kids = [k for k in all_kids if not self.g.nodes[k]["test"]]
            if len(kids) != 1 or len(all_kids) > 1 or self.g.nodes[kids[0]]["generated"]:
                continue  # tests implementing it too make it a seam
            if "interface" in self.g.nodes[kids[0]]["decl"]:
                continue  # an interface extending another is a wider type, not an implementation
            if self.scope is not None and qn not in self.scope and kids[0] not in self.scope:
                continue
            made = [e for e in self.g.incoming.get(qn, [])
                    if e["kind"] == "CALLS" and not self.g.source_is_test(e)]
            if made:
                continue  # the base is instantiated itself, so it isn't only an abstraction
            claim = "`%s` has a single implementation, `%s`." % (qn, kids[0])
            ev = {"implementation": kids[0], "type_references": len(self.g.incoming.get(qn, []))}
            out.append(self.hyp("indirection", "single-implementation", base, claim, ev, 15))
        return out

    # -- odd dependencies ----------------------------------------------------

    def file_edges(self, graph):
        """(source file, target file) -> example locations, in-repo only."""
        edges = defaultdict(list)
        for e in graph.edges:
            if e["kind"] not in DEP_EDGES or is_test_path(e["file"]) or e["file"] in self.generated:
                continue
            target = e["dst"].split("::")[0]
            if target not in graph.files or target == e["file"]:
                continue
            edges[(e["file"], target)].append("%s:%d (%s)" % (e["file"], e["line"], e["kind"]))
        return edges

    def dependency(self):
        out = []
        cur = self.file_edges(self.g)
        base = self.file_edges(self.base) if self.base else {}
        base_files = self.base.files if self.base else set()
        base_mods = {module_of(f) for f in base_files}

        def mod_edges(fe):
            m = defaultdict(list)
            for (a, b), where in fe.items():
                if module_of(a) != module_of(b):
                    m[(module_of(a), module_of(b))].extend(where)
            return m

        cur_mod, base_mod = mod_edges(cur), mod_edges(base)

        def cycles(edges, baseline_edges, level):
            found = []
            for comp in strongly_connected(edges):
                if len(comp) < 2:
                    continue
                inside = {k: v for k, v in edges.items() if k[0] in comp and k[1] in comp}
                fresh = [k for k in inside if k not in baseline_edges]
                if self.base and not fresh:
                    continue  # the cycle already existed at the baseline
                members = sorted(comp)
                claim = "%s cycle: %s." % (level, " <-> ".join(members))
                ev = {"edges": {"%s -> %s" % k: v[:3] for k, v in sorted(inside.items())}}
                if self.base:
                    ev["edges_new_since_baseline"] = ["%s -> %s" % k for k in sorted(fresh)]
                found.append((set(members), claim, ev, members))
            return found

        file_cycles = cycles(cur, base, "File")
        for members, claim, ev, names in file_cycles:
            out.append(self.hyp("dependency", "cycle", {"qn": names[0], "file": names[0], "start": 0},
                                claim, ev, 100 + len(names)))
        covered = [{module_of(f) for f in m} for m, _, _, _ in file_cycles]
        for members, claim, ev, names in cycles(cur_mod, base_mod, "Module"):
            if members in covered:
                continue
            if nested(names):
                # A directory and its own subdirectories using each other, with
                # no cycle between files, is one area split into folders.
                self.notes.append("not raised: %s, a cycle between a directory and its own "
                                  "subdirectories with no cycle between files (%s)"
                                  % (claim.rstrip("."), "; ".join(ev["edges"])))
                continue
            out.append(self.hyp("dependency", "cycle", {"qn": names[0], "file": names[0], "start": 0},
                                claim, ev, 90 + len(names)))
        if self.base:
            for (a, b), where in sorted(cur_mod.items()):
                if (a, b) in base_mod:
                    continue
                new_module = a not in base_mods or b not in base_mods
                claim = ("New dependency from module %s to module %s, which had no edge "
                         "between them at the baseline." % (a, b))
                ev = {"edges": where[:5], "count": len(where), "involves_new_module": new_module}
                first = where[0].split(" ")[0]
                path, _, line = first.rpartition(":")
                loc = {"qn": "%s -> %s" % (a, b), "file": path, "start": int(line or 0)}
                out.append(self.hyp("dependency", "new-module-edge", loc, claim, ev,
                                    (10 if not new_module else 0) + 1.0 / len(where)))
        return out

    # -- reimplementation ----------------------------------------------------

    def reimplementation(self, threshold=0.5, min_lines=5):
        data, same = {}, defaultdict(list)
        for n in self.g.functions():
            if self.skip_reason(n) or len(self.src.body(n)) < min_lines:
                continue  # accessors and one-loop projections: too short to be logic
            tokens = tuple(self.src.tokens(n))
            same[tokens].append(n["qn"])
            data[n["qn"]] = {
                "node": n, "tokens": tokens, "shingles": shingles(tokens),
                "literals": self.src.literals(n),
                "callees": {bare(e["dst"]) for e in self.g.outgoing.get(n["qn"], []) if e["kind"] == "CALLS"},
                "callers": {e["src"] for e in self.g.incoming.get(n["qn"], []) if e["kind"] in USE_EDGES},
                "uses": {e["dst"] for e in self.g.outgoing.get(n["qn"], [])}}
        shingle_weight = rarity([d["shingles"] for d in data.values()])
        callee_weight = rarity([d["callees"] for d in data.values()])
        scores = {}

        def compare(x, y):
            """Similarity of two functions, with its parts; zero for a pair
            that can't be copies."""
            key = (x, y) if x < y else (y, x)
            if key in scores:
                return scores[key]
            a, b = data[x], data[y]
            na, nb = a["node"], b["node"]
            nested_text = na["file"] == nb["file"] and (
                na["start"] <= nb["start"] and nb["end"] <= na["end"]
                or nb["start"] <= na["start"] and na["end"] <= nb["end"])
            if nested_text or y in a["uses"] or x in b["uses"]:
                scores[key] = (0.0, {})  # one contains or uses the other: not a copy
                return scores[key]
            code = overlap(a["shingles"], b["shingles"], shingle_weight)
            calls = overlap(a["callees"], b["callees"], callee_weight) \
                if a["callees"] or b["callees"] else code
            callers = jaccard(a["callers"], b["callers"])
            names = name_similarity(na["name"], nb["name"])
            score = 0.45 * code + 0.30 * calls + 0.15 * names + 0.10 * callers
            # Long literals (SQL, templates) carry what such a function does:
            # the same code around different ones does different work.
            differ = bool(a["literals"] and b["literals"] and not a["literals"] & b["literals"])
            if differ:
                score *= 0.6
            scores[key] = (score, {
                "code_similarity": round(code, 2), "shared_callees": round(calls, 2),
                "shared_callers": round(callers, 2), "name_similarity": round(names, 2),
                "long_literals_differ": differ})
            return scores[key]

        # Block on shared rare shingles so the whole repo isn't compared pairwise.
        index = defaultdict(list)
        for qn, d in data.items():
            for s in d["shingles"]:
                index[s].append(qn)
        cap = max(25, len(data) // 100)
        pairs = set()
        for qn in data:
            if not self.in_scope(data[qn]["node"]):
                continue
            shared = defaultdict(int)
            for s in data[qn]["shingles"]:
                if len(index[s]) <= cap:
                    for other in index[s]:
                        shared[other] += 1
            for other in {o for o, count in shared.items() if count >= 2} | set(same[data[qn]["tokens"]]):
                if other != qn and compare(qn, other)[0] >= threshold:
                    pairs.add((qn, other) if qn < other else (other, qn))
        # Copies of one thing are one hypothesis. A group grows only while each
        # member resembles every other: A like B and B like C isn't A like C.
        group = {}
        for x, y in sorted(pairs, key=lambda p: (-compare(*p)[0], p)):
            a, b = group.setdefault(x, [x]), group.setdefault(y, [y])
            if a is not b and all(compare(m, n)[0] >= threshold for m in a for n in b):
                a.extend(b)
                for m in b:
                    group[m] = a
        beyond = defaultdict(set)  # similar functions that didn't fit the group
        for x, y in pairs:
            if group[x] is not group[y]:
                beyond[id(group[x])].add(y)
                beyond[id(group[y])].add(x)
        self._groups = [set(g) for g in group.values()]
        out = []
        place = lambda m: "%s:%d" % (data[m]["node"]["file"], data[m]["node"]["start"])
        for members in {id(g): g for g in group.values()}.values():
            if len(members) < 2:
                continue
            key = id(members)
            members = sorted(members, key=lambda m: (data[m]["node"]["file"], data[m]["node"]["start"]))
            within = [compare(m, n) for i, m in enumerate(members) for n in members[i + 1:]]
            best, weakest = max(within, key=lambda c: c[0]), min(within, key=lambda c: c[0])
            names = {m: plain(m) for m in members}
            if len(set(names.values())) < len(names):  # one name defined twice in a file
                names = {m: "%s (line %d)" % (plain(m), data[m]["node"]["start"]) for m in members}
            quote = lambda ms: ", ".join("`%s`" % names[m] for m in ms)
            identical = len({data[m]["tokens"] for m in members}) == 1
            claim = "%s have %s and could be one function." % (
                quote(members), "the same code, variable names aside," if identical else "similar code")
            added = [m for m in members if self.scope is not None and m in self.scope]
            if added:
                claim += " Added or changed by the change: %s." % (
                    "all of them" if len(added) == len(members) else quote(added))
            ev = {"copies": [place(m) for m in members], "score": round(best[0], 2),
                  "weakest_score": round(weakest[0], 2)}
            ev.update(weakest[1])
            if beyond[key]:
                ev["also_similar_to_some"] = sorted(place(m) for m in beyond[key])[:5]
            out.append(self.hyp("reimplementation", "group" if len(members) > 2 else "pair",
                                data[(added or members)[0]]["node"], claim, ev,
                                best[0] + 0.01 * (len(members) - 2)))
        return out

    # ------------------------------------------------------------------------

    # -- repeated blocks -----------------------------------------------------

    def block(self, min_lines=5, max_names=5):
        """Runs of whole statements repeated in functions that otherwise
        differ, each as long as its copies allow."""
        inner = defaultdict(dict)  # file -> line -> the innermost function there
        for n in sorted(self.g.functions(), key=lambda n: n["start"] - n["end"]):
            for i in range(n["start"], n["end"] + 1):
                inner[n["file"]][i] = n
        rows = {}  # function -> its lines: (number, indent, normalised tokens, text)
        for n in self.g.functions():
            own = [(i, t) for i, t in self.src.numbered(n) if inner[n["file"]].get(i) is n]
            if len(own) >= min_lines:
                rows[n["qn"]] = [(i, len(t) - len(t.lstrip()), tuple(self.src.normal(t)), t) for i, t in own]
        seen_in = defaultdict(set)
        for qn, ls in rows.items():
            for row in ls:
                seen_in[row[2]].add(qn)
        total = len(rows)
        common = max(10, total // 100)  # a line in more functions than this elsewhere is scaffolding

        def closer(row):
            return bool(CLOSER_LINE.match(row[3]))

        def trim(qn, a, b):
            """The longest part of rows a..b that is whole statements."""
            ls = rows[qn]
            while a < b and closer(ls[a]):
                a += 1
            base = ls[a][1] if a < b else 0
            best = a
            depth = 0
            for i in range(a, b):
                if ls[i][1] < base:
                    break
                code = STRING_LITERAL.sub('""', ls[i][3])
                depth += sum(code.count(c) for c in "([{") - sum(code.count(c) for c in ")]}")
                if depth < 0:
                    break
                after = ls[i + 1] if i + 1 < len(ls) else None
                if depth == 0 and (after is None or after[1] <= base and not re.match(
                        r"\s*(?:else|elif|except|finally|rescue|ensure|catch|case|when)\b", after[3])):
                    best = i + 1
            return a, best

        def names_of(rs):
            return [w for r in rs for w in WORD.findall(STRING_LITERAL.sub('""', r[3])) if w not in KEYWORDS]

        def measure(qn, a, b):
            """Names the block takes from the function, names it hands back,
            and every name local to the function at that point."""
            ls, block = rows[qn], rows[qn][a:b]
            node = self.g.nodes[qn]
            text = "\n".join(STRING_LITERAL.sub('""', r[3]) for r in block)
            used = set(re.findall(r"(?<![\w$.])[A-Za-z_$][\w$]*", text)) - KEYWORDS
            head = set(names_of([(0, 0, 0, t) for t in self.src.lines(node)[:ls[0][0] - node["start"]]]))
            declared = head | set(names_of(ls[:a]))
            assigned, bound = set(), set()
            for r in block:
                m = re.match(r"([^=]*?)(?::=|=(?![=>])|\bin\b|\bof\b)", r[3])
                bound |= set(WORD.findall(m.group(1))) if m else set()
                m = re.match(r"\s*(?:const|let|var)?\s*([\w$,\s\[\]{}*]+?)\s*(?::=|=(?!=))", r[3])
                if m and "(" not in m.group(1):
                    assigned |= set(WORD.findall(m.group(1))) - KEYWORDS - {"_"}
            back = set()
            for name in assigned:
                use = next((r[3] for r in ls[b:] if name in WORD.findall(r[3])), None)
                if use and not re.search(r"(?<![\w$.])%s\b[\w$,\s]*(?::=|=(?!=))" % re.escape(name), use):
                    back.add(name)  # read after the block before it's set again
            return used & declared, back, declared | bound

        def leaves_a_loop(block):
            """A break or continue whose loop starts before the block."""
            for i, r in enumerate(block):
                if re.search(r"\b(?:break|continue)\b", r[3]) and not any(
                        o[1] < r[1] and re.match(r"\s*(?:\w+:\s*)?(?:for|while|loop|do|switch|select)\b", o[3])
                        for o in block[:i]):
                    return True
            return False

        def differences(blocks, local):
            """Values the copies don't share and a function would have to be
            given: long texts, and names that aren't local ones."""
            columns = zip(*[TOKEN.findall("\n".join(r[3] for r in b)) for b in blocks])
            return len({c for c in columns if len(set(c)) > 1 and not all(
                WORD.fullmatch(t) and t in names for t, names in zip(c, local))})

        windows = defaultdict(list)  # min_lines consecutive rows -> where they start
        for qn, ls in rows.items():
            for a in range(len(ls) - min_lines + 1):
                windows[tuple(r[2] for r in ls[a:a + min_lines])].append((qn, a))
        found = {}
        for places in windows.values():
            if len({qn for qn, _ in places}) < 2:
                continue
            a = b = 0  # rows the copies share before and after the window
            first = places[0]
            at = lambda p, k: rows[p[0]][p[1] + k][2] if 0 <= p[1] + k < len(rows[p[0]]) else None
            while at(first, -a - 1) is not None and all(at(p, -a - 1) == at(first, -a - 1) for p in places):
                a += 1
            while at(first, min_lines + b) is not None and \
                    all(at(p, min_lines + b) == at(first, min_lines + b) for p in places):
                b += 1
            spans = []
            for qn, s in places:
                x, y = trim(qn, s - a, s + min_lines + b)
                spans.append((qn, x, y))
            size = min(y - x for _, x, y in spans)
            if size > 0:
                found[tuple(sorted(spans))] = size
        groups = getattr(self, "_groups", [])
        kept = []
        for spans in found:
            ls = [rows[qn][x:y] for qn, x, y in spans]
            if len({tuple(r[2] for r in l) for l in ls}) > 1:
                continue
            block = [r for r in ls[0] if not closer(r)]
            fns = {qn for qn, _, _ in spans}
            own = {r[2] for r in block if len(seen_in[r[2]] - fns) <= common}
            if len(block) < min_lines or len(own) < 3:
                continue
            if len(fns) < 2 or any(fns <= g for g in groups):
                continue
            if any(r[1] == ls[0][0][1] and r[3].rstrip().endswith(",") for r in ls[0]) or leaves_a_loop(ls[0]):
                continue  # items of a list or a literal, or a jump out: no function could hold it
            io = [measure(*s) for s in spans]
            takes = max(len(i) for i, _, _ in io) + differences(ls, [names for _, _, names in io])
            gives = max(len(o) for _, o, _ in io)
            if takes > max_names or gives > 2:
                continue
            weight = sum(math.log(1 + total / len(seen_in[r[2]])) for r in block) / math.log(1 + total / 2)
            saved = (len(fns) - 1) * weight - takes - gives
            if saved > 0:  # else the call would cost what the block does
                kept.append((saved, spans, len(block), takes, gives))
        kept.sort(key=lambda k: (-k[0], k[1]))
        taken, out = defaultdict(set), []
        for rank, spans, size, takes, gives in kept:
            lines = {(self.g.nodes[qn]["file"], r[0]) for qn, x, y in spans for r in rows[qn][x:y]}
            if any(l in taken for l in lines):
                continue  # part of a better block, or overlapping one
            places = sorted((self.g.nodes[qn]["file"], rows[qn][x][0], rows[qn][y - 1][0], qn) for qn, x, y in spans)
            if self.scope is not None and not any(
                    qn in self.scope and (not self.base.same(self.g.nodes[qn]) or
                                          self.touched.get(f, set()) & set(range(s, e + 1)))
                    for f, s, e, qn in places):
                continue
            for l in lines:
                taken[l] = True
            claim = "The same %d statement lines are in %d functions and could be one function: %s." % (
                size, len({p[3] for p in places}),
                ", ".join("`%s` (%s:%d-%d)" % (bare(qn), f, s, e) for f, s, e, qn in places))
            h = self.hyp("block", "block", self.g.nodes[places[0][3]], claim, {
                "copies": ["%s:%d-%d" % p[:3] for p in places], "statement_lines": size,
                "names_taken": takes, "names_handed_back": gives}, rank)
            h["location"] = "%s:%d" % places[0][:2]
            out.append(h)
        return out

    # ------------------------------------------------------------------------

    def hyp(self, type_, kind, node, claim, evidence, rank):
        loc = "%s:%d" % (node["file"], node.get("start", 0)) if node.get("start") else node["file"]
        # Readers get the names the source uses, not the graph's suffixes.
        evidence = json.loads(plain(json.dumps(evidence)))
        return {"type": type_, "kind": kind, "symbol": plain(node["qn"]), "location": loc,
                "claim": plain(claim), "evidence": evidence, "rank": round(rank, 3)}


def nested(dirs):
    """Whether the directories all lie on one path, each inside the next."""
    chain = sorted(dirs, key=len)
    return all(b.startswith(a.rstrip("/") + "/") or a == "." for a, b in zip(chain, chain[1:]))


def strongly_connected(edges):
    """Tarjan's algorithm over {(a, b): ...}; returns lists of members."""
    adj = defaultdict(set)
    for a, b in edges:
        adj[a].add(b)
        adj.setdefault(b, set())
    index, low, on, stack, comps, counter = {}, {}, set(), [], [], [0]
    for root in list(adj):
        if root in index:
            continue
        work = [(root, iter(sorted(adj[root])))]
        index[root] = low[root] = counter[0]
        counter[0] += 1
        stack.append(root)
        on.add(root)
        while work:
            v, it = work[-1]
            advanced = False
            for w in it:
                if w not in index:
                    index[w] = low[w] = counter[0]
                    counter[0] += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, iter(sorted(adj[w]))))
                    advanced = True
                    break
                if w in on:
                    low[v] = min(low[v], index[w])
            if advanced:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[v])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                comps.append(comp)
    return comps


def cmd_check(args):
    g = Graph(args.db)
    langs = defaultdict(int)
    for n in g.nodes.values():
        if n["kind"] == "Function":
            langs[n["lang"] or "?"] += 1
    print(json.dumps({
        "schema_version": int(g.meta.get("schema_version")),
        "repo_root": g.root.rstrip("/"),
        "git_head_sha": g.head,
        "build_state": g.meta.get("build_state"),
        "files": len(g.files),
        "functions": sum(langs.values()),
        "functions_by_language": dict(sorted(langs.items())),
        "edges": len(g.edges),
    }, indent=2))


def cmd_hypotheses(args):
    g = Graph(args.db)
    base = Graph(args.baseline_db, g.own) if args.baseline_db else None
    a = Auditor(g, base)
    if g.own_found:
        a.notes.append("untangle's own files were left out of the analysis: %s"
                       % ", ".join(sorted(g.own_found)))
    result = {"mode": "diff" if base else "whole-repo",
              "repo_root": g.root.rstrip("/"), "head": g.head}
    if base:
        result["baseline"] = base.head
        result["changed_symbols"] = sorted({plain(qn) for qn in a.scope})
    hyps, unverified = {}, {}
    for type_ in TYPES:
        if args.only and type_ not in args.only:
            continue
        items = getattr(a, type_)()
        items.sort(key=lambda h: (-h["rank"], h["location"]))
        eligible = [h for h in items if not h.get("demoted")]
        demoted = [h for h in items if h.get("demoted")]
        if args.top and not base:
            hyps[type_], unverified[type_] = eligible[:args.top], eligible[args.top:] + demoted
        else:
            # Diff mode verifies everything the change raised, except what the
            # text shows is used: that goes to verification only on request.
            hyps[type_] = eligible
            if demoted:
                unverified[type_] = demoted
        for i, h in enumerate(hyps[type_], 1):
            h["id"] = "%s%d" % (ID_PREFIX[type_], i)
            if type_ == "dead" and type_ in unverified:
                # Dead code comes in clusters: the ones left out next to it.
                near = [u["location"] + " " + bare(u["symbol"]) for u in unverified[type_]
                        if not u.get("demoted") and u["location"].split(":")[0] == h["location"].split(":")[0]]
                if near:
                    h["evidence"]["unverified_in_the_same_file"] = near
    result["hypotheses"] = hyps
    if unverified:
        result["unverified_candidates"] = unverified
    result["counts"] = {t: len(v) for t, v in hyps.items()}
    result["notes"] = a.notes
    text = json.dumps(result, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(json.dumps({"written": args.out, "counts": result["counts"],
                          "unverified": {t: len(v) for t, v in unverified.items()},
                          "notes": a.notes}, indent=1))
    else:
        print(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check", help="verify the schema version and print graph stats")
    p.add_argument("--db", required=True, help="path to graph.db")
    p.set_defaults(func=cmd_check)
    p = sub.add_parser("hypotheses", help="raise hypotheses as JSON")
    p.add_argument("--db", required=True, help="graph.db of the code as it stands")
    p.add_argument("--baseline-db", help="graph.db built at the baseline (diff mode)")
    p.add_argument("--top", type=int, default=20,
                   help="whole-repo mode: hypotheses kept per type (20), the rest are unverified; 0 keeps all")
    p.add_argument("--only", nargs="+", choices=TYPES, help="limit to these types")
    p.add_argument("--out", help="write the JSON here and print only a summary")
    p.set_defaults(func=cmd_hypotheses)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
