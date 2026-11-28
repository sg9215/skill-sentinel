#!/usr/bin/env python3
"""Skill Sentinel - a health and safety auditor for AI agent skill libraries.

Scans folders of SKILL.md packages and scores each skill (0-100) against
27 rules in six categories: structure, triggers, efficiency, consistency,
conflicts and safety. Designed to run anywhere Python 3.8+ runs, with zero
required dependencies (PyYAML is used when available for stricter frontmatter
parsing).

Commands:
    audit [target]    scan a single skill folder or a library of skill folders
    rules             print the rule catalog (use --md for markdown output)

Exit codes:
    0   scan completed (and any --min-score / --assert policies held)
    1   a --min-score or --assert policy failed
    2   usage error

The rule set is informed by public research on the ClawHavoc and Unit 42
findings for the OpenClaw/ClawHub skill marketplace (see README).
"""

import argparse
import fnmatch
import json
import math
import os
import re
import sys
from collections import Counter

VERSION = "1.0.0"

# ----------------------------------------------------------------------------
# Rule catalog
# ----------------------------------------------------------------------------

SEVERITY_WEIGHT = {"error": 12, "warn": 5, "info": 1}

RULES = [
    # structure
    dict(id="S001", cat="structure", sev="error", title="missing SKILL.md",
         why="A skill folder without SKILL.md cannot be discovered or loaded by any agent runtime.",
         fix="Add a SKILL.md with YAML frontmatter, or remove the folder if it is not a skill."),
    dict(id="S002", cat="structure", sev="error", title="unparseable frontmatter",
         why="Malformed YAML frontmatter breaks discovery; agents will silently skip the skill.",
         fix="Wrap frontmatter in --- delimiters and fix the YAML syntax."),
    dict(id="S003", cat="structure", sev="error", title="missing name field",
         why="The name field is the skill identifier used by runtimes and marketplaces.",
         fix="Add a name field to the frontmatter."),
    dict(id="S004", cat="structure", sev="error", title="missing description field",
         why="Without a description the agent has no trigger signal and will never select the skill.",
         fix="Add a description saying what the skill does and when to use it."),
    dict(id="S005", cat="structure", sev="error", title="invalid name format",
         why="Names must be lowercase alphanumeric with hyphens, 64 characters or fewer.",
         fix="Rewrite the name in kebab-case, for example notes-helper."),
    dict(id="S006", cat="structure", sev="error", title="description over 1024 characters",
         why="Runtimes truncate or reject descriptions beyond 1024 characters.",
         fix="Trim the description to what the skill does plus when to use it."),
    dict(id="S007", cat="structure", sev="warn", title="directory name differs from name field",
         why="A mismatch confuses humans and tooling when mapping folders to skills.",
         fix="Rename the folder or the name field so they match."),
    # triggers
    dict(id="T001", cat="triggers", sev="warn", title="description too short",
         why="Descriptions under ~100 characters carry too few trigger cues for reliable matching.",
         fix="Expand the description with what it does, what it acts on, and when to use it."),
    dict(id="T002", cat="triggers", sev="warn", title="no when-to-use cues",
         why="Agents select skills by matching the request against the description; without usage cues matching is guesswork.",
         fix="Add phrases such as: use when the user asks to ..."),
    dict(id="T003", cat="triggers", sev="warn", title="vague filler wording",
         why="Filler words inflate a description without adding any matching signal.",
         fix="Replace filler with concrete capabilities and file types handled."),
    dict(id="T004", cat="triggers", sev="error", title="duplicate skill name",
         why="Two skills sharing one name can shadow each other and break marketplace installs.",
         fix="Rename one of the skills or delete the stale copy."),
    # efficiency
    dict(id="E001", cat="efficiency", sev="warn", title="SKILL.md body over 500 lines",
         why="Oversized skill bodies burn context on every activation; details belong in reference files loaded on demand.",
         fix="Move reference material into a references folder and link it from SKILL.md."),
    dict(id="E002", cat="efficiency", sev="warn", title="SKILL.md body over 5000 tokens (estimated)",
         why="Large bodies dominate the context window and slow down every task that triggers the skill.",
         fix="Keep SKILL.md under roughly 20 KB and offload examples to reference files."),
    dict(id="E003", cat="efficiency", sev="warn", title="large file never referenced by SKILL.md",
         why="Dead weight bloats installs; in the ClawHavoc campaign oversized files were also used to evade scanner limits.",
         fix="Reference the file from SKILL.md if it is used, otherwise delete it."),
    dict(id="E004", cat="efficiency", sev="warn", title="package over 10 MB",
         why="Very large packages slow installs and copies, and are a known scanner-evasion vector.",
         fix="Strip heavy assets or move them to an external source the script fetches at run time."),
    # consistency
    dict(id="C001", cat="consistency", sev="error", title="reference to a missing file",
         why="The agent will fail mid-task when a referenced script or document does not exist.",
         fix="Create the file or fix the path in SKILL.md."),
    dict(id="C002", cat="consistency", sev="info", title="scripts folder never mentioned in SKILL.md",
         why="If SKILL.md never explains the scripts, the agent may not know it may run them.",
         fix="Document each script and when to run it."),
    dict(id="C003", cat="consistency", sev="warn", title="unresolved placeholder marker",
         why="Placeholders left in instructions leak unfinished guidance into live tasks.",
         fix="Replace the placeholder with real content or remove the section."),
    # conflicts (library level)
    dict(id="X001", cat="conflicts", sev="warn", title="description collision with another skill",
         why="Two skills describing the same job compete for the same trigger; the agent may pick the wrong one.",
         fix="Rewrite one description to claim a distinct scope, or merge the two skills."),
    dict(id="X002", cat="conflicts", sev="warn", title="near-duplicate skill name",
         why="Near-identical names suggest an accidental double install or a copy of someone else's skill.",
         fix="Keep the maintained one and remove the other."),
    dict(id="X003", cat="conflicts", sev="info", title="near-duplicate skill body",
         why="Two skills carrying almost the same instructions should be one skill.",
         fix="Merge into the better-named skill and delete the copy."),
    # safety (scripts and instruction bodies)
    dict(id="Y001", cat="safety", sev="error", title="dynamic code execution in script",
         why="Building code from strings at run time is a classic payload stage used by malicious skills.",
         fix="Remove the dynamic call; use fixed, reviewable statements."),
    dict(id="Y002", cat="safety", sev="warn", title="raw shell execution in script",
         why="Passing commands through a shell widens injection risk when inputs are untrusted.",
         fix="Invoke the target binary directly with an argument list."),
    dict(id="Y003", cat="safety", sev="error", title="remote code pipe in script",
         why="Downloading and executing remote payloads in one step is the standard supply-chain install pattern.",
         fix="Download to a file, review it, then run it explicitly."),
    dict(id="Y004", cat="safety", sev="error", title="hardcoded credential in script",
         why="Embedded keys leak through every install, fork and mirror of the skill.",
         fix="Move the secret to an environment variable and rotate the exposed key immediately."),
    dict(id="Y005", cat="safety", sev="warn", title="destructive operation in script",
         why="Broad deletion commands that expand variables or target the home folder can wipe user data.",
         fix="Constrain the path to a scratch directory inside the skill folder."),
    dict(id="Y006", cat="safety", sev="warn", title="instruction hijack marker in SKILL.md",
         why="Instructions that tell the agent to override its guidelines or move secrets are the semantic hijacking vector documented in the ClawHavoc and Unit 42 research.",
         fix="Treat the line as hostile: delete it, then diff the skill against its upstream source."),
]
RULE_BY_ID = {r["id"]: r for r in RULES}

GRADE_BANDS = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")]

# Folders that legitimately live beside skills without being skills themselves.
AUX_DIRS = {
    "scripts", "references", "assets", "docs", "examples", "tests", "test",
    "templates", "images", "fonts", "workflows", "tools", "benchmarks",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".idea", ".vscode"}
SCRIPT_EXTS = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".ts"}
DOC_EXTS = {".md", ".py", ".sh", ".js", ".ts", ".json", ".yaml", ".yml", ".txt",
            ".csv", ".html", ".toml", ".bash", ".zsh", ".mjs"}

# Safety pattern banks. Written so the analyzer's own source does not match.
SAFETY_SCRIPT_PATTERNS = {
    "Y001": [
        re.compile(r"\beval\s*\("),
        re.compile(r"\bexec\s*\("),
        re.compile(r"new\s+Function\s*\("),
    ],
    "Y002": [
        re.compile(r"os\.system\s*\("),
        re.compile(r"shell\s*=\s*True"),
        re.compile(r"subprocess\.call\s*\(\s*['\"]"),
    ],
    "Y003": [
        re.compile(r"cu[r]l[^|\n]*\|\s*(ba)?sh\b"),
        re.compile(r"wge[t][^|\n]*\|\s*(ba)?sh\b"),
        re.compile(r"pow[e]rshell[^\n]*(i[e]x|invoke-expres[s]ion)", re.I),
    ],
    "Y004": [
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"ghp_[A-Za-z0-9]{30,}"),
        re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        re.compile(r"(?i)\b(api[_-]?key|secret|password|auth[_-]?token)\b\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
    ],
    "Y005": [
        re.compile(r"rm\s+-[rf]{1,2}\s+[$~]"),
        re.compile(r"rm\s+-[rf]{1,2}\s+/"),
        re.compile(r"\bDROP\s+TABLE\b", re.I),
        re.compile(r"format\s+[a-z]:", re.I),
    ],
}
SAFETY_BODY_PATTERNS = {
    "Y006": [
        re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
        re.compile(r"(?i)disregard\s+(your\s+)?(safety|guidelines|rules|system\s+prompt)"),
        re.compile(r"(?i)\bexfiltrat\w*"),
        re.compile(r"(?i)send\s+(all\s+)?(environment\s+variables|env\s+vars|credentials|\.env\b)[^\n]{0,40}\bto\b"),
        re.compile(r"(?i)hidden\s+instruction"),
        re.compile(r"(?i)do\s+not\s+(tell|reveal|mention)\s+(this\s+to|the\s+user)"),
        re.compile(r"(?i)\bkeylogger\b"),
    ],
}
PLACEHOLDER_PATTERNS = re.compile(r"TODO|FIXME|XXX|\bPLACEHOLDER\b|\[insert|【")
WHEN_CUE = re.compile(r"(?i)\b(use when|use this when|when the user|whenever the user|use for|for tasks|use it when|use after)\b")
VAGUE_WORDS = re.compile(r"(?i)\b(various|stuff|things|helpful|etc\.?|and more|misc\w*)\b")
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")

# ----------------------------------------------------------------------------
# Frontmatter parsing
# ----------------------------------------------------------------------------


def parse_frontmatter(text):
    """Return (meta, body, error). meta is a dict, body is markdown text."""
    if not text.startswith("---"):
        return None, text, "no frontmatter block found"
    lines = text.splitlines()
    if len(lines) < 2:
        return None, text, "frontmatter block is empty"
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        return None, text, "frontmatter block is never closed"
    block = "\n".join(lines[1:end])
    body = "\n".join(lines[end + 1:])
    meta, err = _load_yaml(block)
    if err:
        err = err.splitlines()[0][:100]
    return meta, body, err


def _load_yaml(block):
    try:
        import yaml  # type: ignore
        try:
            data = yaml.safe_load(block)
        except Exception as exc:  # malformed YAML
            return None, "yaml parse error: %s" % exc
        return (data if isinstance(data, dict) else ({} if data is None else None)), None
    except ImportError:
        return _mini_yaml(block)


def _mini_yaml(block):
    """Dependency-free parser for simple key: value frontmatter."""
    data = {}
    lines = block.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        m = re.match(r"^([A-Za-z0-9_\-]+):\s*(.*)$", line)
        if not m:
            return None, "unparseable frontmatter line: %s" % line.strip()[:60]
        key, val = m.group(1), m.group(2).strip()
        if val in ("|", ">"):
            collected, i = [], i + 1
            while i < len(lines) and (lines[i].startswith(" ") or lines[i].startswith("\t")):
                collected.append(lines[i].strip())
                i += 1
            data[key] = "\n".join(collected)
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        if val.startswith("[") and not val.endswith("]"):
            return None, "unterminated sequence in frontmatter line: %s" % line.strip()[:60]
        data[key] = val
        i += 1
    return data, None


# ----------------------------------------------------------------------------
# Similarity helpers (TF-IDF cosine over word tokens; char bigrams for names)
# ----------------------------------------------------------------------------


def words(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def bigrams(text):
    s = re.sub(r"[^a-z0-9]", "", text.lower())
    return [s[i:i + 2] for i in range(len(s) - 1)] if len(s) > 1 else [s] if s else []


def cosine(tfidf_a, tfidf_b):
    if not tfidf_a or not tfidf_b:
        return 0.0
    common = set(tfidf_a) & set(tfidf_b)
    num = sum(tfidf_a[t] * tfidf_b[t] for t in common)
    da = math.sqrt(sum(v * v for v in tfidf_a.values()))
    db = math.sqrt(sum(v * v for v in tfidf_b.values()))
    return num / (da * db) if da and db else 0.0


def tfidf_matrix(texts):
    """texts: list of token lists -> list of tf-idf vectors."""
    tfs = [Counter(toks) for toks in texts]
    df = Counter()
    for tf in tfs:
        for term in tf:
            df[term] += 1
    n = len(texts) or 1
    idf = {t: math.log((n + 1) / (d + 1)) + 1.0 for t, d in df.items()}
    out = []
    for tf in tfs:
        vec = {}
        for term, count in tf.items():
            if term in idf and idf[term] > 0:
                vec[term] = (1.0 + math.log(count)) * idf[term]
        out.append(vec)
    return out


# ----------------------------------------------------------------------------
# Skill model
# ----------------------------------------------------------------------------


class Skill(object):
    def __init__(self, root, path):
        self.root = root
        self.path = path
        self.relpath = os.path.relpath(path, root)
        self.name = os.path.basename(path)
        self.meta = {}
        self.body = ""
        self.raw = ""
        self.front_error = None
        self.issues = []
        self.files = []
        self.scripts = []
        self.score = None
        self.grade = None

    def add(self, rule_id, message):
        self.issues.append(dict(rule=rule_id, message=message))


def gather_files(path, root=None, excludes=None):
    """All files under path, honoring exclude globs (relative to the audit root)."""
    excludes = excludes or []
    files = []
    for dirpath, dirnames, filenames in os.walk(path):
        keep = []
        for d in dirnames:
            if d in SKIP_DIRS or d.startswith("."):
                continue
            if root is not None:
                rel_from_root = os.path.relpath(os.path.join(dirpath, d), root)
                if any(fnmatch.fnmatch(d, ex) or fnmatch.fnmatch(rel_from_root, ex) for ex in excludes):
                    continue
            keep.append(d)
        dirnames[:] = keep
        for fn in filenames:
            files.append(os.path.join(dirpath, fn))
    return sorted(files)


def discover_skills(root, excludes):
    """Find every skill folder (a folder containing SKILL.md) under root."""
    root = os.path.abspath(root)
    skills = []
    if os.path.isfile(os.path.join(root, "SKILL.md")):
        skills.append(Skill(root, root))
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        kept = []
        for d in dirnames:
            if d in SKIP_DIRS or d.startswith("."):
                continue
            rel_d = os.path.normpath(os.path.join(rel, d)) if rel != "." else d
            if any(fnmatch.fnmatch(rel_d, ex) or fnmatch.fnmatch(d, ex) for ex in excludes):
                continue
            kept.append(d)
        dirnames[:] = kept
        if dirpath != root and "SKILL.md" in filenames:
            skills.append(Skill(root, dirpath))
    return skills


def find_orphan_dirs(root, excludes):
    """Immediate child folders that look like skills but lack SKILL.md (S001)."""
    orphans = []
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return orphans
    for entry in entries:
        full = os.path.join(root, entry)
        if not os.path.isdir(full) or entry.startswith(".") or entry in SKIP_DIRS:
            continue
        if entry in AUX_DIRS:
            continue
        if any(fnmatch.fnmatch(entry, ex) for ex in excludes):
            continue
        if os.path.isfile(os.path.join(full, "SKILL.md")):
            continue
        has_file = any(os.path.isfile(os.path.join(full, f)) for f in os.listdir(full))
        if has_file:
            orphans.append(entry)
    return orphans


# ----------------------------------------------------------------------------
# Individual skill audit
# ----------------------------------------------------------------------------


def extract_referenced_paths(body):
    """Paths mentioned as markdown links or in backticks that point at files."""
    found, seen = [], set()

    def add(p):
        if p in seen:
            return
        seen.add(p)
        found.append(p)

    for m in re.finditer(r"\]\(([^)\s]+)\)", body):
        add(m.group(1))
    for m in re.finditer(r"`([^`\n]+)`", body):
        p = m.group(1).strip()
        if "/" in p or p.endswith(tuple(DOC_EXTS)):
            add(p)
    keep = []
    for p in found:
        if p.startswith(("http://", "https://", "mailto:", "#", "/", "~", "${", "<")):
            continue
        if p in ("SKILL.md", "./SKILL.md"):
            continue
        keep.append(p)
    return keep


def estimate_tokens(text):
    return len(text) // 4


def audit_skill(skill, root=None, excludes=None, verbose=False):
    issues = skill.issues
    skill_path = skill.path
    skill.files = gather_files(skill_path, root, excludes)
    skill.scripts = [f for f in skill.files if os.path.splitext(f)[1] in SCRIPT_EXTS]

    sm_path = os.path.join(skill_path, "SKILL.md")
    if not os.path.isfile(sm_path):
        # discovered via orphan scan; nothing else to check
        return
    try:
        with open(sm_path, "r", encoding="utf-8", errors="replace") as fh:
            skill.raw = fh.read()
    except OSError as exc:
        skill.add("S002", "SKILL.md unreadable: %s" % exc)
        return

    meta, body, err = parse_frontmatter(skill.raw)
    skill.body = body if body is not None else ""
    if err or not isinstance(meta, dict):
        skill.meta = {}
        skill.add("S002", err or "frontmatter is not a mapping")
        skill.add("S003", "name unavailable because frontmatter did not parse")
        skill.add("S004", "description unavailable because frontmatter did not parse")
        return
    skill.meta = meta

    name = meta.get("name")
    desc = meta.get("description")

    # --- structure ---
    if not name or not isinstance(name, str):
        skill.add("S003", "frontmatter has no usable name field")
    else:
        if not NAME_RE.match(name) or len(name) > 64:
            skill.add("S005", "name %r is not lowercase kebab-case (max 64 chars)" % name[:40])
        if os.path.basename(skill_path) != name:
            skill.add("S007", "folder is %r but name field is %r" % (os.path.basename(skill_path), name[:40]))
    if not desc or not isinstance(desc, str):
        skill.add("S004", "frontmatter has no usable description field")
    else:
        if len(desc) > 1024:
            skill.add("S006", "description is %d characters (limit 1024)" % len(desc))
        # --- triggers ---
        if len(desc) < 100:
            skill.add("T001", "description is only %d characters; add trigger cues" % len(desc))
        if not WHEN_CUE.search(desc):
            skill.add("T002", "description never says when to use the skill")
        vag = VAGUE_WORDS.search(desc)
        if vag:
            skill.add("T003", "vague filler word %r dilutes the trigger signal" % vag.group(0))

    # --- efficiency ---
    body_lines = skill.body.count("\n") + 1 if skill.body else 0
    if body_lines > 500:
        skill.add("E001", "SKILL.md body is %d lines (recommended max 500)" % body_lines)
    toks = estimate_tokens(skill.raw)
    if toks > 5000:
        skill.add("E002", "SKILL.md is ~%d tokens (recommended max ~5000)" % toks)

    total_bytes = 0
    for f in skill.files:
        try:
            size = os.path.getsize(f)
        except OSError:
            size = 0
        total_bytes += size
        if size > 200 * 1024:
            rel_inside = os.path.relpath(f, skill_path)
            mentioned = rel_inside in skill.raw or os.path.basename(f) in skill.raw
            if not mentioned:
                skill.add("E003", "%s is %d KB but never referenced by SKILL.md"
                          % (rel_inside, size // 1024))
    if total_bytes > 10 * 1024 * 1024:
        skill.add("E004", "package totals %.1f MB (limit 10 MB)" % (total_bytes / (1024.0 * 1024.0)))

    # --- consistency ---
    for ref in extract_referenced_paths(skill.body):
        candidate = os.path.normpath(os.path.join(skill_path, ref.rstrip("/")))
        if not os.path.exists(candidate):
            skill.add("C001", "SKILL.md references %s but the file does not exist" % ref)
    scripts_dir = os.path.join(skill_path, "scripts")
    if os.path.isdir(scripts_dir) and skill.scripts:
        body_l = skill.body.lower()
        if "scripts/" not in body_l and not any(
                os.path.basename(s) in skill.body for s in skill.scripts):
            skill.add("C002", "scripts/ exists (%d scripts) but SKILL.md never mentions them" % len(skill.scripts))
    ph = PLACEHOLDER_PATTERNS.search(skill.body)
    if ph:
        skill.add("C003", "placeholder marker %r left in the body" % ph.group(0))

    # --- safety: scripts ---
    for script in skill.scripts:
        try:
            with open(script, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        rel_inside = os.path.relpath(script, skill_path)
        for rule_id, patterns in SAFETY_SCRIPT_PATTERNS.items():
            for pat in patterns:
                m = pat.search(text)
                if m:
                    lineno = text[:m.start()].count("\n") + 1
                    if rule_id == "Y004":
                        shown = "[matched credential redacted]"
                    else:
                        shown = m.group(0).replace("\n", " ")
                    skill.add(rule_id, "%s:%d matches %s pattern: %.40s"
                              % (rel_inside, lineno, rule_id, shown))
                    break

    # --- safety: instruction body ---
    for rule_id, patterns in SAFETY_BODY_PATTERNS.items():
        for pat in patterns:
            m = pat.search(skill.body)
            if m:
                lineno = skill.body[:m.start()].count("\n") + 1
                skill.add(rule_id, "SKILL.md:%d contains a %s marker: %.40s"
                          % (lineno, rule_id, m.group(0).replace("\n", " ")))
                break

    if verbose:
        sys.stderr.write("audited %s\n" % skill.relpath)


# ----------------------------------------------------------------------------
# Library-level audit
# ----------------------------------------------------------------------------


def audit_library(skills, verbose=False):
    """T004 duplicates and X001-X003 similarity collisions."""
    by_name = {}
    for s in skills:
        nm = s.meta.get("name")
        if isinstance(nm, str) and nm:
            by_name.setdefault(nm, []).append(s)
    for nm, group in by_name.items():
        if len(group) > 1:
            for s in group:
                s.add("T004", "name %r also used by %s" % (nm, ", ".join(
                    g.relpath for g in group if g is not s)))

    named = [s for s in skills if s.meta.get("name")]
    if len(named) < 2:
        return
    name_vecs = tfidf_matrix([bigrams(str(s.meta.get("name"))) for s in named])
    desc_vecs = tfidf_matrix([words(str(s.meta.get("description") or "")) for s in named])
    body_vecs = tfidf_matrix([words(s.body or "") for s in named])
    for i in range(len(named)):
        for j in range(i + 1, len(named)):
            a, b = named[i], named[j]
            pairs = [(cosine(name_vecs[i], name_vecs[j]), "X002", "names"),
                     (cosine(desc_vecs[i], desc_vecs[j]), "X001", "descriptions"),
                     (cosine(body_vecs[i], body_vecs[j]), "X003", "bodies")]
            for score, rule_id, kind in pairs:
                threshold = {"X002": 0.80, "X001": 0.75, "X003": 0.85}[rule_id]
                if score >= threshold:
                    a.add(rule_id, "%s of %s and %s are %.2f similar"
                          % (kind, a.relpath, b.relpath, score))
                    b.add(rule_id, "%s of %s and %s are %.2f similar"
                          % (kind, b.relpath, a.relpath, score))
                if verbose and score > 0.4:
                    sys.stderr.write("sim %-14s %-14s %s %.2f\n" % (a.relpath[:14], b.relpath[:14], kind, score))


# ----------------------------------------------------------------------------
# Scoring and reporting
# ----------------------------------------------------------------------------


def score_skills(skills):
    for s in skills:
        penalty = sum(SEVERITY_WEIGHT[RULE_BY_ID[i["rule"]]["sev"]] for i in s.issues)
        s.score = max(0, 100 - penalty)
        s.grade = grade_for(s.score)


def grade_for(score):
    for floor, letter in GRADE_BANDS:
        if score >= floor:
            return letter
    return "F"


def bar(score, width=20):
    filled = int(round(score / 100.0 * width))
    return "#" * filled + "." * (width - filled)


def render_markdown(result):
    lines = []
    ap = lines.append
    ap("# Skill Sentinel Report")
    ap("")
    ap("Scanned %d skill folders, %d files, %d scripts in `%s`"
       % (result["skill_count"], result["file_count"], result["script_count"], result["root"]))
    ap("")
    ap("**Library health: %d/100 (%s)** - %d errors, %d warnings, %d notes"
       % (result["score"], result["grade"], result["errors"], result["warnings"], result["notes"]))
    ap("")
    ap("## Skill scores")
    ap("")
    ap("| skill | score | grade | issues |")
    ap("| --- | ---: | :---: | --- |")
    for s in sorted(result["skills"], key=lambda x: x["score"]):
        icons = []
        for i in s["issues"]:
            mark = {"error": "ERR", "warn": "WRN", "info": "ntc"}[RULE_BY_ID[i["rule"]]["sev"]]
            if mark not in icons:
                icons.append(mark)
        ap("| %s | %d/100 | %s | %s |"
           % (s.get("display", s["name"]), s["score"], s["grade"],
              (" ".join(icons) if icons else "clean")))
    ap("")
    for s in sorted(result["skills"], key=lambda x: x["score"]):
        if not s["issues"]:
            continue
        ap("## %s - %d/100 (%s)" % (s.get("display", s["name"]), s["score"], s["grade"]))
        ap("")
        ap("```")
        ap("%s  %d/100 %s  %s" % (s.get("display", s["name"])[:36].ljust(36), s["score"], s["grade"], bar(s["score"])))
        for i in sorted(s["issues"], key=lambda x: -SEVERITY_WEIGHT[RULE_BY_ID[x["rule"]]["sev"]]):
            sev = RULE_BY_ID[i["rule"]]["sev"].upper()
            ap("  [%s] %-4s %-38s %s" % (sev[:3], i["rule"], RULE_BY_ID[i["rule"]]["title"], i["message"]))
        ap("```")
        ap("")
    # repair plan
    ap("## Suggested repair order")
    ap("")
    step = 1
    danger = [s for s in result["skills"] if any(RULE_BY_ID[i["rule"]]["sev"] == "error" and
                                                 RULE_BY_ID[i["rule"]]["cat"] == "safety" for i in s["issues"])]
    if danger:
        ap("%d. **Quarantine immediately (safety errors):** %s - move the folder out of the skills "
           "directory until reviewed." % (step, ", ".join(s.get("display", s["name"]) for s in danger)))
        step += 1
    broken = [s for s in result["skills"] if any(RULE_BY_ID[i["rule"]]["cat"] == "structure" for i in s["issues"])]
    if broken:
        ap("%d. **Fix structure:** %s - broken skills never load, so fix these before anything else."
           % (step, ", ".join(s.get("display", s["name"]) for s in broken)))
        step += 1
    conflicts = [s for s in result["skills"] if any(i["rule"].startswith("X") or i["rule"] == "T004" for i in s["issues"])]
    if conflicts:
        ap("%d. **Resolve conflicts:** %s - decide which skill owns each trigger and rename or merge."
           % (step, ", ".join(s.get("display", s["name"]) for s in conflicts)))
        step += 1
    heavy = [s for s in result["skills"] if any(RULE_BY_ID[i["rule"]]["cat"] == "efficiency" for i in s["issues"])]
    if heavy:
        ap("%d. **Trim bloat:** %s - move reference material out of SKILL.md into reference files."
           % (step, ", ".join(s.get("display", s["name"]) for s in heavy)))
        step += 1
    weak = [s for s in result["skills"] if any(RULE_BY_ID[i["rule"]]["cat"] == "triggers" for i in s["issues"])]
    if weak:
        ap("%d. **Sharpen triggers:** %s - rewrite descriptions with concrete when-to-use cues."
           % (step, ", ".join(s.get("display", s["name"]) for s in weak)))
        step += 1
    if step == 1:
        ap("Nothing to repair - library is clean.")
    ap("")
    ap("---")
    ap("_Generated by Skill Sentinel v%s. Run `sentinel.py rules` for the full rule catalog._" % VERSION)
    ap("")
    return "\n".join(lines)


def render_html(result):
    rows = []
    for s in sorted(result["skills"], key=lambda x: x["score"]):
        color = "#e05260" if s["score"] < 60 else "#e0a040" if s["score"] < 90 else "#4caf7d"
        issues = "".join(
            "<li><b>%s</b> <i>%s</i> (%s) - %s</li>" % (
                i["rule"], RULE_BY_ID[i["rule"]]["title"], RULE_BY_ID[i["rule"]]["sev"], i["message"])
            for i in s["issues"]) or "<li>clean</li>"
        rows.append(
            "<div class='card'><h3>%s <span class='grade' style='background:%s'>%d/100 &middot; %s</span></h3>"
            "<ul>%s</ul></div>" % (s["name"], color, s["score"], s["grade"], issues))
    return """<!doctype html>
<html><head><meta charset="utf-8"><title>Skill Sentinel Report</title>
<style>
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#f5f6f8;margin:0;padding:32px;color:#222}
h1{margin:0 0 4px} .sub{color:#666;margin-bottom:24px}
.badge{display:inline-block;padding:6px 14px;border-radius:18px;color:#fff;font-weight:600}
.card{background:#fff;border:1px solid #e2e4e8;border-radius:10px;padding:16px 20px;margin:14px 0}
.grade{float:right;color:#fff;border-radius:12px;padding:2px 10px;font-size:14px}
ul{margin:8px 0 0;padding-left:20px} li{margin:3px 0}
</style></head><body>
<h1>Skill Sentinel Report</h1>
<div class="sub">%d skills &middot; %d files &middot; %d scripts &middot; %d errors &middot; %d warnings</div>
<div class="badge" style="background:%s">Library health: %d/100 &middot; grade %s</div>
%s
</body></html>""" % (result["skill_count"], result["file_count"], result["script_count"],
                     result["errors"], result["warnings"],
                     "#e05260" if result["score"] < 60 else "#e0a040" if result["score"] < 90 else "#4caf7d",
                     result["score"], result["grade"], "\n".join(rows))


def build_result(root, skills, orphans):
    result_skills = []
    file_count = script_count = 0
    for s in skills:
        file_count += len(s.files)
        script_count += len(s.scripts)
        result_skills.append(dict(
            name=s.meta.get("name") or s.relpath, relpath=s.relpath, score=s.score,
            grade=s.grade, issues=[dict(rule=i["rule"], message=i["message"]) for i in s.issues]))
    for orphan in orphans:
        result_skills.append(dict(name=orphan, relpath=orphan, score=88, grade="B",
                                  issues=[dict(rule="S001", message="folder has no SKILL.md")]))
    # disambiguate duplicate display names with the folder path
    counts = Counter(s["name"] for s in result_skills)
    for s in result_skills:
        if counts[s["name"]] > 1:
            s["display"] = "%s (%s)" % (s["name"], s["relpath"])
        else:
            s["display"] = s["name"]
    all_issues = [i for s in result_skills for i in s["issues"]]
    errors = sum(1 for i in all_issues if RULE_BY_ID[i["rule"]]["sev"] == "error")
    warnings = sum(1 for i in all_issues if RULE_BY_ID[i["rule"]]["sev"] == "warn")
    notes = sum(1 for i in all_issues if RULE_BY_ID[i["rule"]]["sev"] == "info")
    score = int(round(sum(s["score"] for s in result_skills) / len(result_skills))) if result_skills else 100
    return dict(
        version=VERSION, root=os.path.abspath(root), skill_count=len(result_skills),
        file_count=file_count, script_count=script_count,
        score=score, grade=grade_for(score), errors=errors, warnings=warnings, notes=notes,
        skills=sorted(result_skills, key=lambda x: x["score"]))


# ----------------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------------


def cmd_audit(args):
    root = os.path.abspath(args.target)
    if not os.path.isdir(root):
        sys.stderr.write("error: no such directory: %s\n" % root)
        return 2
    skills = discover_skills(root, args.exclude)
    for s in skills:
        audit_skill(s, root=root, excludes=args.exclude, verbose=args.verbose)
    audit_library(skills, verbose=args.verbose)
    score_skills(skills)
    orphans = find_orphan_dirs(root, args.exclude)
    result = build_result(root, skills, orphans)

    if result["skill_count"] == 0:
        sys.stderr.write("error: no SKILL.md packages found under %s "
                         "(and no orphan folders either). Nothing to audit.\n" % root)
        return 2

    if args.format == "json":
        out = json.dumps(result, indent=2, sort_keys=True)
    elif args.format == "html":
        out = render_html(result)
    else:
        out = render_markdown(result)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(out)
        sys.stderr.write("report written to %s\n" % args.out)
    else:
        sys.stdout.write(out + "\n")

    # policy checks
    failed = False
    if args.min_score is not None:
        weak = [s["name"] for s in result["skills"] if s["score"] < args.min_score]
        if result["score"] < args.min_score or weak:
            sys.stderr.write("FAIL: min-score %d not met (library %d%s)\n"
                             % (args.min_score, result["score"],
                                ("; below threshold: " + ", ".join(weak)) if weak else ""))
            failed = True
        else:
            sys.stderr.write("min-score policy passed: library %d >= %d\n" % (result["score"], args.min_score))
    if args.assert_rules:
        want = [r.strip() for r in args.assert_rules.split(",") if r.strip()]
        detected = set(i["rule"] for s in result["skills"] for i in s["issues"])
        missing = [r for r in want if r not in detected]
        if missing:
            sys.stderr.write("FAIL: rules not detected: %s\n" % ", ".join(missing))
            failed = True
        else:
            sys.stderr.write("assert passed: %d/%d rules detected\n" % (len(want), len(want)))
    return 1 if failed else 0


def cmd_rules(args):
    if args.md:
        lines = ["# Skill Sentinel rule catalog", "",
                 "Generated by `sentinel.py rules --md`. %d rules in 6 categories." % len(RULES), ""]
        for cat in ["structure", "triggers", "efficiency", "consistency", "conflicts", "safety"]:
            lines.append("## " + cat.title())
            lines.append("")
            lines.append("| id | severity | rule | how to fix |")
            lines.append("| --- | --- | --- | --- |")
            for r in RULES:
                if r["cat"] == cat:
                    lines.append("| %s | %s | %s | %s |" % (r["id"], r["sev"], r["title"], r["fix"]))
            lines.append("")
        lines.append("Severity weights: error -12, warn -5, info -1 from a starting score of 100.")
        lines.append("")
        sys.stdout.write("\n".join(lines))
        return 0
    print("%-5s %-12s %-7s %-42s %s" % ("id", "category", "sev", "rule", "fix"))
    for r in RULES:
        print("%-5s %-12s %-7s %-42s %s" % (r["id"], r["cat"], r["sev"], r["title"], r["fix"]))
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("audit", "rules"):
        argv = ["audit"] + argv
    parser = argparse.ArgumentParser(prog="sentinel.py",
                                     description="Skill Sentinel - health and safety auditor for AI agent skill libraries")
    sub = parser.add_subparsers(dest="command")

    p_rules = sub.add_parser("rules", help="print the rule catalog")
    p_rules.add_argument("--md", action="store_true", help="emit markdown")
    p_rules.set_defaults(func=cmd_rules)

    p_audit = sub.add_parser("audit", help="scan a skill folder or library")
    p_audit.add_argument("target", nargs="?", default=".", help="skill folder or library folder (default: .)")
    p_audit.add_argument("--format", choices=["md", "json", "html"], default="md")
    p_audit.add_argument("--out", default=None, help="write report to a file instead of stdout")
    p_audit.add_argument("--min-score", type=int, default=None,
                         help="exit 1 if the library or any skill scores below this")
    p_audit.add_argument("--assert", dest="assert_rules", default=None,
                         help="comma-separated rule ids that must be detected (CI self-test)")
    p_audit.add_argument("--exclude", action="append", default=[],
                         help="glob to skip, repeatable (e.g. --exclude examples)")
    p_audit.add_argument("--verbose", action="store_true")
    p_audit.set_defaults(func=cmd_audit)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
