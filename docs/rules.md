# Rules and settings

The [README](../README.md) describes the installation and the use. This page describes the rules, the screen and the WiFi option. [Design](design.md) describes how the service applies them.

## On and Off

The lines `mode on` and `mode off` in `firewall.conf` are the switch of the firewall. For a diagnosis, write `mode log` to the file. Then all apps have network access, and the firewall finds the apps that use the network. This list is complete only in this mode, because a rejected connection ends too quickly for the scan.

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

## The screen

The firewall app changes all these rules with the remote. When the firewall is `Off`, the screen has only the button `Turn on`. When it is `On`, each app is one line. The line stops at the wall when the app is blocked, and it goes through the wall when the app is online.

Up from the first row goes to the tabs. The switch of the firewall and the settings are to the right of them.

- `Your apps` has the packages that did not come with the TV, with their package IDs. For System, System (Root) and the Launcher, it shows the reason for the access instead.
- `On the TV` has the other packages as a tree of their names, for example `com.samsung.*` and then `com.samsung.tv.*`. Below them are the system programs and the SSH servers `io.github.tizenforge.sshd.user` and `io.github.tizenforge.sshd.root`.
- `Tried to connect` has everything that tried to use the network without access.

The keys do this:

- OK lets the selected app through the wall or blocks it. The app stays in its place.
- OK on a name with `*` only opens or closes it, so one press never changes many packages. Right also opens a name, and Left closes it.
- Hold OK for the rule: allow, allow for 1 hour, block, or no own rule. Left and Right select how much of the name the rule has, from one package to all packages with the same start. The panel shows how many packages the rule covers and which rule decides now. `No own rule` removes the rule, so that a wider rule decides or the TV asks.

`No rule` beside an app means that it has no window, so the TV does not ask about it. Allow it here if it needs the network. The settings have the WiFi option.

## WiFi at the start of the TV

The option `WiFi waits for the firewall` in the settings keeps WiFi off at the start of the TV until the rules exist. The line `wifi waits` in `firewall.conf` is the same option. It is off by default.

The option changes the saved WiFi networks of the TV. While the service does not run, WiFi does not connect at the start of the TV. The firewall restores the networks when you remove it or turn off its service.

If WiFi does not connect at the start, select the network in the settings of the TV. This connects WiFi until the next start. To release WiFi, switch the option off in the firewall, or run `tizenforge teardown`, or install the firewall again if it is not installed. The list of the changed networks is in `/var/lib/connman`, so a new installation finds it.
