# Contract: the install's options for the guardians

## Options

| Option | Setting in the file | Meaning |
|---|---|---|
| none | none | the default set |
| `--with a,b` | `GUARDIANS_WITH=a,b` | the default set and these. Forgets that one of these was left out |
| `--without a,b` | `GUARDIANS_WITHOUT=a,b` | the default set less these, remembered for later runs |
| `--only a,b` | none | exactly these, nothing remembered. For an image build |

- An unknown name: exit 2, nothing changed, as today.
- The same name in `--with` and `--without`: exit 2.
- `--only` with `--with` or `--without`: exit 2.
- `--without` a name that is not in the default set: exit 2, with the default set in the message.

## What it prints

Before anything changes, when at least one guardian will be added:

```text
guardians to add: crowdsec falco modsecurity audit
guardians not added: suricata (this machine has 3900 MB of memory, it needs 6000)
guardians left out by you: none
```

At the end, one line for each guardian of the set, always in the order of the set:

```text
guardian fail2ban: already there
guardian crowdsec: installed, detection only
guardian suricata: not installed: this machine has 3900 MB of memory, it needs 6000. To install it anyway: --with suricata
guardian falco: installed, detection only
guardian modsecurity: installed, detection only
guardian audit: installed
```

No key, no address and no text from a package's own output is in these lines.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | installed. Every guardian of the set is installed, already there, left out by a person, or cannot run here |
| 1 | not root, or the package is for another processor (as today) |
| 2 | a wrong option or setting; nothing changed (as today) |
| 3 | the server is installed and at least one guardian of the default set failed to install or to start. Always with the last line `install: ended with code 3, the server is installed and a guardian is not`: other commands end with 3 too, and a program asks for the line as well |

## What does not change

- No guardian is switched to blocking, and the host firewall is not enabled.
- A guardian's configuration that the toolkit did not write is not changed.
- Nothing is removed.
