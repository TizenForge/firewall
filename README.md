<img src="icon.svg" alt="" width="96" height="96">

# TizenForge Firewall

Decide which apps can send data from your Samsung TV. When a new app tries to connect, use your remote to block it, allow it for an hour or allow it permanently.

![Aptoide TV stops at the wall. The lines for five allowed apps cross it. Wholphin must ask first.](docs/app.jpg)

*The pictures show example data. App names and icons belong to their owners.*

## Install Firewall

Use a Linux PC and the [TizenForge CLI](https://github.com/TizenForge/tizenforge#getting-started). Firewall needs root to install, run and uninstall. You can keep Samsung Home.

```sh
tizenforge check --root
tizenforge install firewall
```

Continue only if the root check succeeds. On a new install, answer **y** to allow root and start the service with the TV. Answer **n** to cancel installation.

**Filtering starts off.** Open Firewall on the TV and select **Turn on**. The default rules block Samsung packages. This can affect the store, sign-in and TV updates. You can allow individual packages under **On the TV**.

Firewall filters outgoing traffic. Other devices can still reach your TV. See [Limits](docs/limits.md) for startup delays and exceptions.

## Turn off or remove Firewall

Use the switch to stop filtering and keep your rules. Uninstalling with `tizenforge uninstall` deletes the rules. If you remove Firewall in the menu of the TV while filtering is on, restart the TV. Active rules remain until then.

```sh
tizenforge uninstall firewall --root
```

## On and Off

- `On`: only the allowed apps have network access. The TV asks when a new app tries to use the network.
- `Off`: all apps have network access. This is the default.

The lines `mode on` and `mode off` in `firewall.conf` are the same choice. For a diagnosis, write `mode log` to the file. Then all apps have network access, and the firewall finds the apps that use the network. This list is complete only in this mode, because a rejected connection ends too quickly for the scan.

## Rules for apps

`firewall.conf` in the data folder of the package has one rule for each line:

```
allow io.github.tizenforge.*
allow org.example.app
block com.samsung.*
block org.tizen.*
block preloaded
```

- A name is a package ID. A `*` at the end stands for all IDs that start with the text before it.
- An exact ID wins over a pattern, and a longer pattern wins over a shorter one. Between equal names, `block` wins.
- `until <start ID> <uptime> <name>` allows the name until the TV has this uptime in seconds. The app writes this line for `Allow for 1 hour`. The other rules count again after the hour or after a restart of the TV.
- `block preloaded` applies to the packages that came with the TV, if no other rule matches.
- A new `firewall.conf` has the last three lines, so the Samsung packages cause no questions.

If no rule matches, the app has no network access. When such an app is on the screen and tries to use the network while the firewall is `On`, the TV asks if the app gets access. An app that never uses the network causes no question. The answers are `Block`, `Allow for 1 hour` and `Allow`, and the answer becomes a rule. If the app still uses the network when the hour ends, the TV asks again. After Back or a change to another app, the app stays blocked, and the TV asks again after the next start of the app. Only an app with a window that is in the app list causes a question. A system program needs a `program` line.

The firewall app changes all these rules with the remote. When the firewall is `Off`, the screen has only the button `Turn on`. When it is `On`, each app is one line. The line stops at the wall when the app is blocked, and it goes through the wall when the app is online.

Up from the first row goes to the tabs. The switch of the firewall and the settings are to the right of them.

- `Your apps` has the packages that did not come with the TV, with their package IDs. For System, System (Root) and the Launcher, it shows the reason for the access instead.
- `On the TV` has the other packages as a tree of their names, for example `com.samsung.*` and then `com.samsung.tv.*`. Below them are the system programs and the SSH servers `io.github.tizenforge.sshd.user` and `io.github.tizenforge.sshd.root`.
- `Tried to connect` has everything that tried to use the network without access.

The keys do this:

- OK lets the selected app through the wall or blocks it. The app stays in its place.
- OK on a name with `*` only opens or closes it, so one press never changes many packages. Right also opens a name, and Left closes it.
- Hold OK for the rule: allow, allow for 1 hour, block, or no own rule. Left and Right select how much of the name the rule has, from one package to all packages with the same start. The panel shows how many packages the rule covers and which rule decides now. `No own rule` removes the rule, so that a wider rule decides or the TV asks.

![The rule of F-Droid with four choices: allow, allow for 1 hour, block, and no own rule. Block has the check mark](docs/rule.jpg)

`No rule` beside an app means that it has no window, so the TV does not ask about it. Allow it here if it needs the network. The settings have the WiFi option.

## How it works

The service `io.github.tizenforge.firewall` owns the rules. The settings screen is `io.github.tizenforge.firewall.ui`. The app `io.github.tizenforge.firewall.ask` displays the prompt for a new app.

The service moves the processes of the selected apps into a `net_cls` cgroup. A chain of iptables lets only this group, the loopback interface, DHCP, the answers of SSH (Root) and sdbd, and the first answer to a TCP connection pass. By default, the programs `connmand`, `vd-net-config`, `sc_init_instance` and `sdbd` also have network access. SSH (User) has no such exception, so allow it under `On the TV` if you use it. [Design](docs/design.md) describes the rules, the default programs and the files.

The apps of the package have the metadata `http://samsung.com/tv/metadata/use.network` set to `false`, so the TV opens them without a network connection.

## WiFi at the start of the TV

The option `WiFi waits for the firewall` in the settings keeps WiFi off at the start of the TV until the rules exist. The line `wifi waits` in `firewall.conf` is the same option. It is off by default.

The option changes the saved WiFi networks of the TV. While the service does not run, WiFi does not connect at the start of the TV. The firewall restores the networks when you remove it or turn off its service.

If WiFi does not connect at the start, select the network in the settings of the TV. This connects WiFi until the next start. To release WiFi, switch the option off in the firewall, or run `tizenforge reset`, or install the firewall again if it is not installed. The list of the changed networks is in `/var/lib/connman`, so a new installation finds it.

## Limits

The firewall filters only outgoing packets, and its rules start only when the service starts. It is not a security boundary against TizenForge apps. While the firewall is `On`, the Samsung updates, the sign-in, the app store and some DRM licences can fail. [Limits](docs/limits.md) gives the full list.

## Build

`nix build` makes the package `io.github.tizenforge.firewall`. To build a change with cargo and start it on the TV, run `tizenforge run --root . --dev`. This uses the `loader` and `platform` folders beside this one. A site with its own package IDs uses `firewall.lib.package { prefix = "org.example"; }` in its flake.

> Most of the code and the documentation in this repository were written with AI tools.

## License

Copyright (C) 2026 TizenForge contributors.

This program is released under the [GNU General Public License v3.0](LICENSE) (GPL-3.0-only).

TizenForge is an independent project. Samsung, Google and The Linux Foundation do not make, approve or support it. Samsung is a trademark of Samsung Electronics Co., Ltd. Tizen is a trademark of The Linux Foundation. Android and Google Play are trademarks of Google LLC. Other names are trademarks of their owners.
