"""The check sets of a trial (specification 010): what the scanner and the web-firewall tester may run.

Two files in checks/, one for staging and one for production, read at start. A file that breaks a rule stops the
console: a list of checks is never guessed.
"""
import json
import re
from pathlib import Path

import sender

DIR = Path(__file__).parent / "checks"
# Kinds of check that never run: they load the application, change it, or guess accounts.
FORBIDDEN_TAGS = frozenset({"dos", "fuzz", "fuzzing", "intrusive", "brute-force", "bruteforce", "takeover"})
_TEMPLATE = re.compile(r"^http/[a-z0-9][a-z0-9/_.-]{0,180}\.yaml$")
_FAMILY = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
_VERSION = re.compile(r"^$|^v?[0-9][0-9a-zA-Z.+-]{0,30}$")
_COMMIT = re.compile(r"^$|^[0-9a-f]{40}$")


class CheckSetError(ValueError):
    pass


def _exact(obj, keys, where):
    if not isinstance(obj, dict) or set(obj) != set(keys):
        raise CheckSetError(f"{where}: expected exactly {sorted(keys)}")


def _names(values, pattern, where):
    if not isinstance(values, list) or len(values) > 400:
        raise CheckSetError(f"{where}: a list of at most 400 names")
    for value in values:
        if not isinstance(value, str) or not pattern.match(value) or ".." in value:
            raise CheckSetError(f"{where}: not a name of a check")
    if len(set(values)) != len(values):
        raise CheckSetError(f"{where}: a name is there twice")
    return tuple(values)


def parse(text, production):
    """A check set from its JSON text. The limits it gives are never above the code's."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as ex:
        raise CheckSetError(f"not JSON: {ex}") from None
    _exact(data, ("version", "limits", "scanner", "tester"), "check set")
    if data["version"] != 1:
        raise CheckSetError("unknown version")
    _exact(data["limits"], ("perSecond", "perTrial"), "limits")
    scanner, tester = data["scanner"], data["tester"]
    _exact(scanner, ("tool", "toolVersion", "templatesCommit", "templates"), "scanner")
    _exact(tester, ("tool", "toolVersion", "families"), "tester")
    if scanner["tool"] != "nuclei" or tester["tool"] != "gotestwaf":
        raise CheckSetError("unknown tool")
    for value in (scanner["toolVersion"], tester["toolVersion"]):
        if not isinstance(value, str) or not _VERSION.match(value):
            raise CheckSetError("not a version")
    if not isinstance(scanner["templatesCommit"], str) or not _COMMIT.match(scanner["templatesCommit"]):
        raise CheckSetError("not a commit")
    try:
        limits = sender.limits_for(production, (data["limits"]["perSecond"], data["limits"]["perTrial"]))
    except ValueError as ex:
        raise CheckSetError(f"limits: {ex}") from None
    return {
        "limits": limits,
        "scanner": {"version": scanner["toolVersion"], "commit": scanner["templatesCommit"],
                    "templates": _names(scanner["templates"], _TEMPLATE, "templates")},
        "tester": {"version": tester["toolVersion"], "families": _names(tester["families"], _FAMILY, "families")},
    }


def load(directory=DIR):
    """Both sets. Everything production runs, staging runs too."""
    staging = parse((Path(directory) / "staging.json").read_text(), production=False)
    production = parse((Path(directory) / "production.json").read_text(), production=True)
    if not set(production["scanner"]["templates"]) <= set(staging["scanner"]["templates"]):
        raise CheckSetError("production runs a template that staging does not")
    if not set(production["tester"]["families"]) <= set(staging["tester"]["families"]):
        raise CheckSetError("production runs a family that staging does not")
    return {"staging": staging, "production": production}


def template_allowed(tags, protocol):
    """A template of the scanner, by its own tags and protocol: plain HTTP, and no forbidden kind."""
    return protocol == "http" and not ({t.strip().lower() for t in tags} & FORBIDDEN_TAGS)
