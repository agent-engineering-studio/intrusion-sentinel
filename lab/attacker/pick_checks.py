"""Build step of the attacker's image: keeps, of the two tools' checks, only those the check sets name.

Usage: pick_checks.py <check sets> <all templates> <kept templates> <all families> <kept families>
The image then holds nothing else for the tools to run. A named check that is missing stops the build.
"""
import json
import shutil
import sys
from pathlib import Path

sets, templates, kept_templates, families, kept_families = (Path(p) for p in sys.argv[1:6])
staging = json.loads((sets / "staging.json").read_text())

for name in staging["scanner"]["templates"]:
    target = kept_templates / name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(templates / name, target)

(kept_families / "owasp").mkdir(parents=True, exist_ok=True)
for name in staging["tester"]["families"]:
    shutil.copyfile(families / "owasp" / f"{name}.yml", kept_families / "owasp" / f"{name}.yml")
