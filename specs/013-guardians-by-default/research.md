# Research: The guardians, installed on every machine

## 1. How a person says "not this one"

- **Decision**: `--without a,b`, remembered in a file of root's. `--with` keeps the meaning "also these".
- **Rationale**: every guide and every machine today uses `--with` as "add". If it became "exactly these", an upgrade
  with the old command would be right by accident and a new reader would be surprised. A choice that is not remembered
  would be undone by the next plain run, which FR-011 forbids.
- **Alternatives**: `--with` as the exact list (breaks the meaning the guides teach); a setting only in `site.env`
  (the service's group can read that file's folder; the choice belongs to root alone).

## 2. The Docker image and the lab

- **Decision**: a third option, `--only a,b`: exactly this list, nothing remembered.
- **Rationale**: `xrc-docker-start` runs `install.sh` at every start of the container with no list. With the default
  set that run would add guardians to an image built without them. `--only` with the build's list keeps the image as it
  is (SC-007). The list is written at build to `/opt/intrusion-sentinel/GUARDIANS` and read at start.
- **Alternatives**: `--without` for every guardian not in the build's list (a list to keep in step by hand).

## 3. One guardian fails, the others go on

- **Decision**: `set +e; ( set -e; "guardian_$g" ); rc=$?; set -e`.
- **Rationale**: `install.sh` runs under `set -e`. Inside `if ! guardian_x` bash ignores `set -e` for the whole
  function, so a failure half-way would go unseen and the function would carry on. A subshell outside any condition
  keeps the function's own stops and gives one result.
- **Consequence**: a variable a guardian sets is lost with the subshell. The default guardians leave only files
  (markers, drop-ins, units), read again by `guardians_start`. WireGuard sets variables that `guardians_start` reads:
  it is on request, and the guardians on request run as today, outside the subshell.

## 4. What Suricata needs

- **Decision**: total memory of at least 6 GB (`MemTotal` of `/proc/meminfo`, `SURICATA_MIN_MEM_MB=6000`); a person's
  `--with suricata` installs it below that, with a warning.
- **Rationale**: the posture says Suricata needs about 1.5 GB. The guide of the machine on Azure says 4 GB "are enough
  without Suricata" and asks for an 8 GB size with it. The owner chose that the 4 GB machine leaves it out. A 4 GB
  machine reports a little under 4 GB and an 8 GB one a little under 8: 6 GB tells them apart with room on both sides.
- **Not measured**: Suricata beside CrowdSec, Falco and ModSecurity on 4 GB. See the plan, "What is not proven here".
- **Alternatives**: free memory at the moment of the install (changes from one run to the next, so the same machine
  would give two answers, against FR-021).

## 5. What Falco and ModSecurity need

- **Decision**: Falco, `/sys/kernel/btf/vmlinux` readable, which the install already warns about. ModSecurity, an
  `nginx` that is there and passes `nginx -t`, which `guardian_modsecurity` already refuses without.
- **Rationale**: the checks exist as warnings or refusals inside the functions; they move before the installation, so
  that the outcome is "cannot run here" and not "failed".
- **nginx**: the monitoring page installs it. With `--no-dashboard` on a machine with no web server, ModSecurity has
  the outcome `unavailable`, code `no-web-server`: there is nothing for it to read.

## 6. The reason, shown to an agent

- **Decision**: a code from a fixed list, with up to two numbers (the megabytes the machine has, the megabytes needed).
  The server writes the sentence.
- **Rationale**: the output of `apt` or of a package's script is text the toolkit did not write. It stays in the
  install's own output on the terminal and never reaches a file the server reads (principle II).

## 7. What the default guardians fetch from outside

Read in `deploy/linux/guardians.sh`:

| Guardian | At install | Afterwards |
|---|---|---|
| fail2ban | the distribution's repository | nothing |
| CrowdSec | `packagecloud.io/crowdsec` (key and package) | its hub, and CrowdSec's central API. What it sends and receives there is to be read from CrowdSec's own documentation at implementation and written in the guide, not assumed |
| Suricata | on Ubuntu the OISF PPA (`ppa.launchpadcontent.net`) and two keys from `keyserver.ubuntu.com` | `suricata-update`, by a timer of the toolkit |
| Falco | `falco.org` (key) and `download.falco.org` (package) | to be checked at implementation: whether the package's own updater of rules runs as the toolkit configures it |
| ModSecurity | the distribution's repository | nothing |
| Audit | nothing: it is in the package | nothing |

- **Decision**: `xrc-perimeter` names the guardians of this table that are installed and have an "afterwards".
- **Rationale**: the mode's promise is about the toolkit's server, and its guide already says that the guardians have
  their own updates. With the default set that sentence is now true of every machine, so the command says it too.

## 7a. A port that a default guardian may open

- **To verify before T010**: the Falco package's own configuration may switch on a small web server of its own
  (health and metrics) that listens on every address. `falco_configure` does not mention it. This was not checked on a
  machine: read the file the package installs. If it listens beyond the machine itself, the toolkit's configuration
  switches it off or binds it to `127.0.0.1`, because FR-008 allows no new open port. The same reading for CrowdSec
  (its local API is on `127.0.0.1:8080`) and Suricata.

## 8. The exit code

- **Decision**: 0 for a whole install and for one where a guardian was left out or cannot run here; 3 when one failed.
- **Rationale**: a 4 GB machine leaves Suricata out at every run: that is the expected state of the Azure template,
  and a non-zero result there would teach people to ignore it. A failure is not expected, and a program must see it.
  1 and 2 already mean "not root or wrong package" and "wrong option".

## 9. Leaving out a guardian that needs another

- **Decision**: the decoys need the toolkit's Falco. `--without falco` with `--with decoys` is refused before anything
  changes, as `decoys_check` refuses today. Decoys already on the machine when Falco is left out are not removed; the
  install says that they no longer warn.
