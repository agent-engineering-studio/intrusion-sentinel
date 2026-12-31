# Intrusion Sentinel on Google Cloud

> **Not built yet.** Nothing in Intrusion Sentinel reads the logs of Google Cloud today. This page says what works now and
> what is planned, so that nobody takes a plan for a feature.

## What works today

Intrusion Sentinel installs on a Linux server wherever it runs, a virtual machine on Google Cloud included: it watches that
server's own security programs. See [Install](../install.md).

## What is planned

The same three parts that exist [for Azure](../azure/README.md):

| Part | What it will be |
|---|---|
| Connect Google Cloud | Watching the logs of an application on Google Cloud, read where they already are |
| A machine on Google Cloud | Creating the machine that watches, with a template |
| Protecting the machine | Every way in and out of that machine, and what closes each one |

Each part gets a specification first, and its guide appears here when the part exists.

Other clouds: [Azure](../azure/README.md) · [AWS](../aws/README.md).
