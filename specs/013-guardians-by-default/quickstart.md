# Quickstart: checking the feature

## Without a machine

```bash
dotnet test IntrusionSentinel.slnx --filter "FullyQualifiedName~GuardiansScript|FullyQualifiedName~Posture|FullyQualifiedName~Guard"
```

The script tests run the install's functions in a throwaway folder with stubs: they show the plan, the two files, the
order, the exit code and that a failing guardian does not stop the next.

## In the lab

```bash
make lab-up
```

`lab-01` has the same guardians as before the feature: compare the answer of `intrusion_guardians` on
`127.0.0.1:8090` with the one of `main`.

## On a machine of your own (a person, as root)

1. A clean Ubuntu 24.04 with 8 GB: `sudo ./install.sh`. The last lines name six guardians, none "not installed".
   `sudo xrc-check` says the same.
2. The same with 4 GB: Suricata is "not installed", with the two numbers. The exit code is 0.
3. `sudo ./install.sh --without modsecurity`, then `sudo ./install.sh`: ModSecurity is "left out by you" both times.
4. `sudo ./install.sh --with modsecurity`: installed, and the next plain run keeps it.
5. A machine installed by the version before with `--with fail2ban`: the plain run prints "guardians to add" first.
6. Ask the agent "what protects this machine": no guardian is only "missing".

The details of each option are in [contracts/install-options.md](./contracts/install-options.md), the two files in
[data-model.md](./data-model.md).
