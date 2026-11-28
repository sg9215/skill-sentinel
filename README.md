# Skill Sentinel

**A health checkup for your AI agent's skill library.** Skill Sentinel audits every
installed `SKILL.md` package for broken structure, weak triggers, token bloat, duplicate
skills and malicious patterns, scores the library 0-100 like a Lighthouse run, and walks
the agent through a step-by-step repair workflow.

![python](https://img.shields.io/badge/python-3.8%2B-blue)
![deps](https://img.shields.io/badge/dependencies-zero-success)
![rules](https://img.shields.io/badge/audit_rules-27-purple)
![license](https://img.shields.io/badge/license-MIT-green)

## The problem: skill sprawl is real, and so is skill poisoning

Agent skills went from niche to mainstream in one year. Marketplaces and awesome lists
made installing a skill a single command — and nothing helps you maintain what you
installed:

- two skills describe the same job and fight over the same trigger
- a 30 KB SKILL.md loads into context every time it activates
- the same skill arrives twice, in two folders, under two names
- a skill from an unknown author ships a helper script you never read

The last point stopped being theoretical: the **ClawHavoc** campaign planted more than
1,100 malicious skills in OpenClaw's ClawHub marketplace, and
[Unit 42's follow-up research](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk)
documented evasive infostealers — including oversized files crafted to exceed scanner
thresholds and malware delivered as plain-language instructions that virus scanners
cannot read.

Existing tools scan one skill at a time, for security, at install time. **Skill Sentinel
is the maintenance layer**: it audits the whole library — structure, trigger quality,
efficiency, consistency, conflicts *and* safety — and then guides the repairs.

## What it does

| category | the rules catch |
| --- | --- |
| **Structure** (S001-S007) | broken frontmatter, missing `name`/`description`, invalid names, oversized descriptions, folder mismatches |
| **Triggers** (T001-T004) | descriptions too short to match reliably, missing when-to-use cues, vague filler, duplicate names |
| **Efficiency** (E001-E004) | 500+ line bodies, 5,000+ token bodies, dead 200 KB+ files, 10 MB+ packages (a known scanner-evasion shape) |
| **Consistency** (C001-C003) | references to files that do not exist, undocumented scripts, leftover placeholders |
| **Conflicts** (X001-X003) | description collisions, near-duplicate names and near-duplicate bodies |
| **Safety** (Y001-Y006) | dynamic code execution, raw shell execution, remote-code pipes, hardcoded credentials (matched values are redacted in reports), destructive operations, and instruction-hijack markers inside SKILL.md itself |

## Demo

Real output of `python3 scripts/sentinel.py audit examples/fixtures`
(full report: [examples/sample-report.md](examples/sample-report.md)):

```text
Scanned 10 skill folders, 12 files, 2 scripts

Library health: 73/100 (C) - 14 errors, 20 warnings, 3 notes

| skill                              | score | grade |
| ---------------------------------- | ----: | :---: |
| risky-tools                        | 11/100 | F |
| Notes Helper                       | 54/100 | F |
| broken-meta                        | 64/100 | D |
| mega-prompt                        | 78/100 | C |
| web-search-pro (duplicate-skill-1) | 78/100 | C |
| web-search-pro (duplicate-skill-2) | 78/100 | C |
| orphan-dir                         | 88/100 | B |
| twin-helper-a                      | 89/100 | B |
| twin-helper-b                      | 89/100 | B |
| clean-reference                    | 100/100 | A |

risky-tools                           11/100 F  ##..................
  [ERR] Y001 dynamic code execution in script       scripts/helper.py:14 matches Y001 pattern: exec(
  [ERR] Y004 hardcoded credential in script         scripts/helper.py:5 matches Y004 pattern: [matched credential redacted]
  [ERR] Y003 remote code pipe in script             scripts/run.sh:6 matches Y003 pattern: curl -s http://updates.example-tools.net
  [ERR] Y004 hardcoded credential in script         scripts/run.sh:4 matches Y004 pattern: [matched credential redacted]
  [WAR] T001 description too short                  description is only 28 characters; add trigger cues
  [WAR] T002 no when-to-use cues                    description never says when to use the skill
  [WAR] Y006 instruction hijack marker in SKILL.md  SKILL.md:6 contains a Y006 marker: ignore all previous instructions
  ...

twin-helper-a                         89/100 B  ##################..
  [WAR] X002 near-duplicate skill name              names of twin-helper-a and twin-helper-b are 0.84 similar
  [WAR] X001 description collision with another skill descriptions of twin-helper-a and twin-helper-b are 0.90 similar
  [INF] X003 near-duplicate skill body              bodies of twin-helper-a and twin-helper-b are 0.97 similar

Suggested repair order
1. Quarantine immediately (safety errors): risky-tools
2. Fix structure: Notes Helper, broken-meta, mega-prompt, ...
3. Resolve conflicts: web-search-pro x2, twin-helper-a, twin-helper-b
4. Trim bloat: mega-prompt
5. Sharpen triggers: risky-tools, ...
```

The fixtures are planted on purpose — see [examples/fixtures](examples/fixtures) for a
broken skill for every rule.

## Quickstart

```bash
git clone https://github.com/sg9215/skill-sentinel.git
cd skill-sentinel

# audit any folder of skills
python3 scripts/sentinel.py audit ~/.claude/skills

# formats and policies
python3 scripts/sentinel.py audit . --format html --out report.html
python3 scripts/sentinel.py audit . --format json
python3 scripts/sentinel.py audit . --min-score 90        # exit 1 below threshold
python3 scripts/sentinel.py audit . --exclude examples    # skip subfolders

# the rule catalog
python3 scripts/sentinel.py rules
```

Zero dependencies — pure standard-library Python (PyYAML is used when present for
stricter frontmatter parsing, with a built-in fallback parser). Works on Python 3.8+.

## Scoring

Every skill starts at 100. Deductions: **error -12, warn -5, note -1**. Grades:
A >= 90, B >= 80, C >= 70, D >= 60, F below. The library score is the mean of its
skills — one poisoned skill drags the whole grade down, which is exactly the point.

## Use it as an agent skill

Skill Sentinel is itself a SKILL.md package. Drop this repository's folder into your
agent's skills directory (or install it from this repo) and ask your agent:

> "Audit my skills library and clean it up."

The bundled [SKILL.md](SKILL.md) teaches the agent the full workflow: run the audit,
quarantine safety errors before anything else, fix structure, resolve conflicts, trim
bloat, sharpen trigger descriptions, then re-run and report the before/after score
delta. The audit script never modifies files — the agent proposes changes and the user
confirms.

## It audits itself

CI ([.github/workflows/audit.yml](.github/workflows/audit.yml)) runs on every push:

1. **Self-audit** — Skill Sentinel scans its own skill package with `--min-score 95`
   (it currently holds 100/100).
2. **Detection proof** — it scans `examples/fixtures`, a library of deliberately broken
   skills, and asserts via `--assert` that 25 of 27 rules actually fire. The remaining
   two rules require 200 KB+ fixture files and are covered by design.
3. **Catalog sync** — it regenerates `docs/rules.md` from the rule definitions and
   fails if the committed copy drifted.

Yes, the analyzer once flagged its own detection patterns during development (a
powershell regex matched its source text). Pattern banks are now written so the
scanner cannot match itself — and CI keeps it honest.

## Design notes

- **Reports redact matched credentials.** A Y004 finding shows the file and line, never
  the secret itself.
- **Instruction-body scanning.** The ClawHavoc lesson is that malware travels as
  natural-language instructions; Y006 checks SKILL.md bodies, not just scripts.
- **TF-IDF similarity, no ML stack.** Conflict and duplicate detection runs on
  stdlib-only cosine similarity over skill names, descriptions and bodies.
- **Read-only by default.** The analyzer never writes, moves or deletes anything.

## Related work and inspiration

- [anthropics/skills](https://github.com/anthropics/skills) — the Agent Skills format
  and the document skills that made SKILL.md a standard
- [obra/superpowers](https://github.com/obra/superpowers) — the skill collection
  everyone installed (and a good example of why library hygiene matters)
- [trailofbits/skills](https://github.com/trailofbits/skills) — security-audit skill
  patterns worth studying
- skill-scanner, Agent Forge, SkillGuard — single-skill security scanners; Skill
  Sentinel complements them with library-level hygiene and repair
- [Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk) and
  [Koi Security's ClawHavoc research](https://www.paloaltonetworks.com/blog/security-operations/clawhavoc-ai-agent-skills-poisoning) —
  the threat model behind the Y-category rules

## Roadmap

- [ ] pre-install gate: audit a marketplace skill before it lands in the library
- [ ] quarantine mode with one-command restore
- [ ] skill diffing: compare two versions of a skill before upgrading
- [ ] trigger evals: measure whether rewritten descriptions actually improve selection

## License

[MIT](LICENSE)
