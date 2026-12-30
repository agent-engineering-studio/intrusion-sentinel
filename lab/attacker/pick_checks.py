"""Build step of the attacker's image: keeps, of the two tools' checks, only those the check sets name.

Usage: pick_checks.py <check sets> <all templates> <kept templates> <all families> <kept families>
The image then holds nothing else for the tools to run. The build stops when a named check is missing, when a template
is of a kind that is not allowed (checks.template_text_allowed), or when a family has no allowed payload left. The
payloads of a family that are not allowed (checks.payload_allowed) are left out.
"""
import json
import shutil
import sys
from pathlib import Path

import checks

sets, templates, kept_templates, families, kept_families = (Path(p) for p in sys.argv[1:6])
checks.load(sets)
staging = json.loads((sets / "staging.json").read_text())

for name in staging["scanner"]["templates"]:
    if not checks.template_text_allowed((templates / name).read_text()):
        sys.exit(f"{name}: not a kind of check that is allowed")
    target = kept_templates / name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(templates / name, target)

(kept_families / "owasp").mkdir(parents=True, exist_ok=True)
for name in staging["tester"]["families"]:
    text, stay = checks.trim_family((families / "owasp" / f"{name}.yml").read_text())
    if stay == 0:
        sys.exit(f"{name}: no payload of this family is allowed")
    (kept_families / "owasp" / f"{name}.yml").write_text(text)
    print(f"{name}: {stay} payloads kept")
