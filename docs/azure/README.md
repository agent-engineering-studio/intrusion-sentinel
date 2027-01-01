# Intrusion Sentinel on Azure

Intrusion Sentinel can watch an application that runs on Azure: it reads the application's logs where they already
are, in a Log Analytics workspace, from a small machine of its own.

> **Experimental.** Each guide says what was tried on a real subscription and what was not.

| Guide | For |
|---|---|
| [The Azure resources, drawn](resources.md) | Which resources are needed and how to set each, with diagrams of the subscriptions, the logs, the network, the roles and the private way in |
| [Connect Azure](connect.md) | Watching the logs of an application on Azure: the setup, what it notices, the settings, the sign-in to the page with Microsoft Entra ID, the Azure-only mode |
| [A machine on Azure](machine.md) | Creating the virtual machine that watches, with a template |
| [Protecting the machine](architecture.md) | Every way in and out of that machine, what closes each one, and a private way in for your application |
| [Connect a platform](platform.md) | Letting an application or an agent platform of yours call the machine: the addresses, the name and the certificate, the key, production and staging, and what to ask of whom |
| [Attacks on a cloud AI platform](ai-attacks.md) | Finding, stopping and preventing hijacked AI endpoints |

**In which order.** Start from [the diagrams](resources.md). Read [Protecting the machine](architecture.md) next if you
decide where the machine goes and who reaches it. Then create [the machine](machine.md) and [connect Azure](connect.md).

To try the defences of your own application on Azure, see
[the test lab](../lab.md#test-an-application-on-azure). Every setting is in the
[technical reference](../reference.md#azure-experimental).

Other clouds: [Google Cloud](../google-cloud/README.md) · [AWS](../aws/README.md).
