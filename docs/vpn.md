# The VPN

An optional extra: a **private entrance** to your network, built on WireGuard. Someone working from home or
travelling turns the VPN on, on their phone or laptop, and works as if they were in the office. Another office can
join too, through its router.

Why it helps security: services like remote desktop, shared folders or industrial machines no longer need to be open
on the internet, where anyone can attack them. And Intrusion Sentinel shows who is connected and from where, so a
stolen key used from another country stands out.

**You decide who gets in.** The installer creates no users: you add and remove them.

## Turn it on

When you install Intrusion Sentinel, add `wireguard` and give the public address people will connect to:

```bash
sudo VPN_ENDPOINT=vpn.example.com ./install.sh --with wireguard
```

The installer prints which internal network the VPN opens. If it picked the wrong one (a server with several network
cards), set it: `xrc-vpn lan 192.168.1.0/24`. If you do not know the public address yet, set it later with
`xrc-vpn endpoint`.

Your router must forward **UDP port 51820** to the server.

## Who can manage it

The person who manages the VPN does not need to be a full administrator: add their account to the `vpn-admin` group
and they can use the `xrc-vpn` command, and only that.

```bash
sudo usermod -aG vpn-admin anna        # then Anna logs out and in again
```

## Add a phone or a laptop

```bash
xrc-vpn add mario-phone
```

The server shows a **QR code**. On Mario's phone: install the official **WireGuard** app, tap **+**, *Scan from QR
code*, and turn it on. For a laptop, make a file instead and import it in the WireGuard app:

```bash
xrc-vpn add mario-laptop --conf > mario-laptop.conf
```

Delete the file once it is imported: it contains the key.

## Remove someone

```bash
xrc-vpn revoke mario-phone
```

Access stops immediately. Do it at once when a device is lost or someone leaves.

## Another office

Another office's router can join, so the two networks see each other. Each office needs its **own network range**
(two routers on the same `192.168.178.0/24` must be changed first).

```bash
xrc-vpn add office-router --lan 192.168.10.0/24 > office-router.conf
```

Import the file in the router's WireGuard menu.

## A central server for several sites

If no office has a server, the VPN can live on a small rented server (a VPS) that acts as the meeting point for all
sites. Install it with `VPN_LAN=none`: the VPS has no network of its own to open, it only connects the sites to each
other. It must be a full virtual machine (KVM), not a container.

## Commands

| Command | What it does |
|---|---|
| `xrc-vpn add <name>` | New phone or laptop: QR code |
| `xrc-vpn add <name> --conf > file.conf` | The same, as a file to import |
| `xrc-vpn add <name> --lan <network> > file.conf` | A router of another office |
| `xrc-vpn revoke <name>` | Removes access at once |
| `xrc-vpn reissue <name>` | A new configuration, after a change of address or network |
| `xrc-vpn list` | Users and their last connection |
| `xrc-vpn show` | The server's VPN settings |
| `xrc-vpn endpoint <address>` | The public address users connect to |
| `xrc-vpn lan <networks> \| auto \| none` | The internal networks the VPN opens |

## When it does not work

| Problem | Check |
|---|---|
| Never connects | The router forwards UDP 51820 to the server; the address in `xrc-vpn show` is right |
| Connects but reaches nothing | The internal network in `xrc-vpn show`; fix it with `xrc-vpn lan`, then `reissue` the users |
| Worked, now does not | The office's public address changed: `xrc-vpn endpoint`, then `reissue` |
| A user appears from a strange city | Ask the person. If it was not them: `xrc-vpn revoke <name>` at once |
