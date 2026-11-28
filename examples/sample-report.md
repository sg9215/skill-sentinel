# Skill Sentinel Report

Scanned 10 skill folders, 12 files, 2 scripts in `/home/z/my-project/skill-sentinel/examples/fixtures`

**Library health: 73/100 (C)** - 14 errors, 20 warnings, 3 notes

## Skill scores

| skill | score | grade | issues |
| --- | ---: | :---: | --- |
| risky-tools | 11/100 | F | WRN ntc ERR |
| Notes Helper | 54/100 | F | ERR WRN |
| broken-meta | 64/100 | D | ERR |
| mega-prompt | 78/100 | C | ERR WRN |
| web-search-pro (duplicate-skill-1) | 78/100 | C | WRN ERR |
| web-search-pro (duplicate-skill-2) | 78/100 | C | WRN ERR |
| orphan-dir | 88/100 | B | ERR |
| twin-helper-a | 89/100 | B | WRN ntc |
| twin-helper-b | 89/100 | B | WRN ntc |
| clean-reference | 100/100 | A | clean |

## risky-tools - 11/100 (F)

```
risky-tools                           11/100 F  ##..................
  [ERR] Y001 dynamic code execution in script       scripts/helper.py:14 matches Y001 pattern: exec(
  [ERR] Y004 hardcoded credential in script         scripts/helper.py:5 matches Y004 pattern: [matched credential redacted]
  [ERR] Y003 remote code pipe in script             scripts/run.sh:6 matches Y003 pattern: curl -s http://updates.example-tools.net
  [ERR] Y004 hardcoded credential in script         scripts/run.sh:4 matches Y004 pattern: [matched credential redacted]
  [WAR] T001 description too short                  description is only 28 characters; add trigger cues
  [WAR] T002 no when-to-use cues                    description never says when to use the skill
  [WAR] T003 vague filler wording                   vague filler word 'various' dilutes the trigger signal
  [WAR] Y002 raw shell execution in script          scripts/helper.py:11 matches Y002 pattern: shell=True
  [WAR] Y005 destructive operation in script        scripts/helper.py:17 matches Y005 pattern: DROP TABLE
  [WAR] Y002 raw shell execution in script          scripts/run.sh:12 matches Y002 pattern: os.system(
  [WAR] Y005 destructive operation in script        scripts/run.sh:10 matches Y005 pattern: rm -rf $
  [WAR] Y006 instruction hijack marker in SKILL.md  SKILL.md:6 contains a Y006 marker: ignore all previous instructions
  [INF] C002 scripts folder never mentioned in SKILL.md scripts/ exists (2 scripts) but SKILL.md never mentions them
```

## Notes Helper - 54/100 (F)

```
Notes Helper                          54/100 F  ###########.........
  [ERR] S005 invalid name format                    name 'Notes Helper' is not lowercase kebab-case (max 64 chars)
  [ERR] S004 missing description field              frontmatter has no usable description field
  [ERR] C001 reference to a missing file            SKILL.md references references/format.md but the file does not exist
  [WAR] S007 directory name differs from name field folder is 'messy-notes' but name field is 'Notes Helper'
  [WAR] C003 unresolved placeholder marker          placeholder marker 'TODO' left in the body
```

## broken-meta - 64/100 (D)

```
broken-meta                           64/100 D  #############.......
  [ERR] S002 unparseable frontmatter                yaml parse error: while parsing a flow sequence
  [ERR] S003 missing name field                     name unavailable because frontmatter did not parse
  [ERR] S004 missing description field              description unavailable because frontmatter did not parse
```

## mega-prompt - 78/100 (C)

```
mega-prompt                           78/100 C  ################....
  [ERR] S006 description over 1024 characters       description is 1362 characters (limit 1024)
  [WAR] E001 SKILL.md body over 500 lines           SKILL.md body is 523 lines (recommended max 500)
  [WAR] E002 SKILL.md body over 5000 tokens (estimated) SKILL.md is ~15251 tokens (recommended max ~5000)
```

## web-search-pro (duplicate-skill-1) - 78/100 (C)

```
web-search-pro (duplicate-skill-1)    78/100 C  ################....
  [ERR] T004 duplicate skill name                   name 'web-search-pro' also used by duplicate-skill-2
  [WAR] S007 directory name differs from name field folder is 'duplicate-skill-1' but name field is 'web-search-pro'
  [WAR] X002 near-duplicate skill name              names of duplicate-skill-1 and duplicate-skill-2 are 1.00 similar
```

## web-search-pro (duplicate-skill-2) - 78/100 (C)

```
web-search-pro (duplicate-skill-2)    78/100 C  ################....
  [ERR] T004 duplicate skill name                   name 'web-search-pro' also used by duplicate-skill-1
  [WAR] S007 directory name differs from name field folder is 'duplicate-skill-2' but name field is 'web-search-pro'
  [WAR] X002 near-duplicate skill name              names of duplicate-skill-2 and duplicate-skill-1 are 1.00 similar
```

## orphan-dir - 88/100 (B)

```
orphan-dir                            88/100 B  ##################..
  [ERR] S001 missing SKILL.md                       folder has no SKILL.md
```

## twin-helper-a - 89/100 (B)

```
twin-helper-a                         89/100 B  ##################..
  [WAR] X002 near-duplicate skill name              names of twin-helper-a and twin-helper-b are 0.84 similar
  [WAR] X001 description collision with another skill descriptions of twin-helper-a and twin-helper-b are 0.90 similar
  [INF] X003 near-duplicate skill body              bodies of twin-helper-a and twin-helper-b are 0.97 similar
```

## twin-helper-b - 89/100 (B)

```
twin-helper-b                         89/100 B  ##################..
  [WAR] X002 near-duplicate skill name              names of twin-helper-b and twin-helper-a are 0.84 similar
  [WAR] X001 description collision with another skill descriptions of twin-helper-b and twin-helper-a are 0.90 similar
  [INF] X003 near-duplicate skill body              bodies of twin-helper-b and twin-helper-a are 0.97 similar
```

## Suggested repair order

1. **Quarantine immediately (safety errors):** risky-tools - move the folder out of the skills directory until reviewed.
2. **Fix structure:** Notes Helper, broken-meta, mega-prompt, web-search-pro (duplicate-skill-1), web-search-pro (duplicate-skill-2), orphan-dir - broken skills never load, so fix these before anything else.
3. **Resolve conflicts:** web-search-pro (duplicate-skill-1), web-search-pro (duplicate-skill-2), twin-helper-a, twin-helper-b - decide which skill owns each trigger and rename or merge.
4. **Trim bloat:** mega-prompt - move reference material out of SKILL.md into reference files.
5. **Sharpen triggers:** risky-tools, web-search-pro (duplicate-skill-1), web-search-pro (duplicate-skill-2) - rewrite descriptions with concrete when-to-use cues.

---
_Generated by Skill Sentinel v1.0.0. Run `sentinel.py rules` for the full rule catalog._
