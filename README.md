<img src="icon.svg" alt="" width="96" height="96">

# TizenForge Firewall

Decide which apps can send data from your Samsung TV. When a new app tries to connect, use your remote to block it, allow it for an hour or allow it permanently.

![Aptoide TV stops at the wall. The lines for five allowed apps cross it. Wholphin must ask first.](docs/app.jpg)

*The pictures show example data. App names and icons belong to their owners.*

## Install Firewall

Use a Linux PC and the [TizenForge CLI](https://github.com/TizenForge/tizenforge#getting-started). Firewall needs root to install, run and uninstall. You can keep Samsung Home. The first install asks for the TV address and checks the TV.

```sh
tizenforge install firewall
```

On a new install, answer **y** to allow root and start the service with the TV. Answer **n** to cancel installation. If the TV has no root access yet, the tool sets it up and asks you to restart the TV. Then open SSH (Root) on the TV and run the command again.

**Filtering starts off.** Open Firewall on the TV and select **Turn on**. The default rules block Samsung packages. This can affect the store, sign-in and TV updates. You can allow individual packages under **On the TV**.

Firewall filters outgoing traffic. Other devices can still reach your TV. See [Limits](docs/limits.md) for startup delays and exceptions.

## Turn off or remove Firewall

Use the switch to stop filtering and keep your rules. Uninstalling with `tizenforge uninstall` deletes the rules. If you remove Firewall in the menu of the TV while filtering is on, restart the TV. Active rules remain until then.

```sh
tizenforge uninstall firewall
```

## Use Firewall

Firewall is **Off** at first, and all apps have network access. When it is **On**, only the allowed apps have access. Each app is one line. The line stops at the wall when the app is blocked.

- Press **OK** on an app to allow or block it.
- Hold **OK** for more choices: allow for 1 hour, remove your own rule, or make one rule for a group of packages.
- **Your apps** has the apps that you installed. **On the TV** has the packages of the TV and the SSH servers. **Tried to connect** has everything that tried to use the network without access.

![The rule of F-Droid with four choices: allow, allow for 1 hour, block, and no own rule. Block has the check mark](docs/rule.jpg)

When a new app on the screen tries to connect, the TV asks you. Your answer becomes a rule. `No rule` beside an app means that it has no window, so the TV does not ask about it. Allow it here if it needs the network. SSH (User) also needs this.

The option **WiFi waits for the firewall** in the settings keeps WiFi off at the start of the TV until the rules exist.

## More

- [Rules and settings](docs/rules.md): the file `firewall.conf`, the order of the rules, the screen and the WiFi option.
- [Limits](docs/limits.md): what the firewall does not cover.
- [Design](docs/design.md): the kernel rules, the default programs, the question and the files.

## Build

`nix build` makes the package `io.github.tizenforge.firewall`. To build a change with cargo and start it on the TV, run `tizenforge run --root . --dev`. This uses the `loader` and `platform` folders beside this one. A site with its own package IDs uses `firewall.lib.package { prefix = "org.example"; }` in its flake.

> Most of the code and the documentation in this repository were written with AI tools.

## License

Copyright (C) 2026 TizenForge contributors.

This program is released under the [GNU General Public License v3.0](LICENSE) (GPL-3.0-only).

TizenForge is an independent project. Samsung, Google and The Linux Foundation do not make, approve or support it. Samsung is a trademark of Samsung Electronics Co., Ltd. Tizen is a trademark of The Linux Foundation. Android and Google Play are trademarks of Google LLC. Other names are trademarks of their owners.
