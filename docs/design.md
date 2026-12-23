# Design

The [README](../README.md) describes the use, [Rules and settings](rules.md) describes `firewall.conf`, and [Limits](limits.md) describes what the firewall does not cover.

## Apps of the package

The service `io.github.tizenforge.firewall` owns the rules. The settings screen is `io.github.tizenforge.firewall.ui`. The app `io.github.tizenforge.firewall.ask` shows the question about a new app. The apps have the metadata `http://samsung.com/tv/metadata/use.network` set to `false`, so the TV opens them without a network connection.

## Rules

The kernel of the S90C (5.4.77) has no `bpf` system call and refuses nf_tables messages. Its iptables has no `owner` and no `conntrack` match. The service thus uses the `net_cls` cgroup and the `cgroup` match. The process connector of netlink reports each start, change and end of a process to the service. The service then reads the process at once, and again after 30 ms and 300 ms, because an app can get its label after its last event. A process that only starts as a copy of its parent has the group and the label of the parent, so the service skips the first read. It moves the processes of the selected packages to the group `/sys/fs/cgroup/net_cls/tizenforge-firewall`. The service also notes the parent of each new process, because a command can continue after its parent ends. It keeps its access as long as the package or the program that started it has access. The kernel can drop events, so the service also reads all processes every 60 seconds. Without the events, it looks for new processes every 500 ms. The Smack label `User::Pkg::<package>` identifies the package. A TizenForge app with the `root` context has no such label, so its command line identifies it. A .NET program with the user ID 0 that runs a DLL from the SDK folder `/home/owner/share/tmp/sdk_tools` is a root helper of tizenforge. It counts as `/usr/sbin/sdbd`, because it detaches from sdbd and its parent does not carry the access. The path of the executable identifies a system program.

The TV runs the background services of all web apps as threads of one process, `/usr/bin/wrt-service`. Each thread has the Smack label of its app, so the service moves these threads one by one. Some threads of this process have no app. While an app in the process has access, these threads are in the group `/sys/fs/cgroup/net_cls/tizenforge-firewall-shared`. This group can send only the answers of servers, which use a source port below 32768. The chain resets all its other TCP connections.

The function `dns.lookup` of Node resolves names in threads that all web services share, so the kernel cannot tell which app asks. While the firewall is `On`, the service thus mounts a copy of `/usr/share/wrt/app/service/service_runner.js` over the stock file, in the mount namespace of the web process. The copy starts with [lookup.js](../crates/tizenforge-firewall-core/src/lookup.js). It reads `/etc/hosts` and then uses `dns.resolve`, which sends the query from the thread of the app. The TV reads the script only at the start of a web service, and it starts web services before the firewall. So the service ends the web process once after the mount. The TV starts it again at once, and the firewall starts the services that have no `auto-restart`. On the S90C on 2026-12-22, vetro answered again after 2.5 seconds.

A move of one thread gives its class to all open sockets of the process. So the service moves the first thread of the process again after each change, and all open sockets get the class of the shared group. The old connections then end, and each app connects again with its own class.

The chain `TF_FIREWALL` is the first rule of `OUTPUT` for IPv4 and IPv6. It lets these packets pass:

- the loopback interface
- the group of the selected apps
- the answers of servers from the shared group
- the answers of SSH (Root) (TCP port 22) and sdbd (TCP port 26101). SSH (User) on port 2222 has no exception, so the user must allow it
- the SYN-ACK packets of TCP, because the kernel sends them before a full socket exists and the `cgroup` match does not see the group of the server
- DHCP, and for IPv6 the neighbour and router discovery
- the answer to a ping, but not a ping that the TV sends

The service checks the chain every 5 seconds while the firewall is `On`, because Samsung services can change the table.

The UI and the service exchange files in the data folder of the package. The UI and the question write `firewall.conf`:

```
mode on
allow io.github.tizenforge.*
block com.samsung.*
block org.tizen.*
block preloaded
program /usr/sbin/connmand
program /usr/sbin/vd-net-config
program /usr/bin/sc_init_instance
program /usr/sbin/sdbd
```

## Default programs

By default, these four programs have network access:

- `connmand` gets the address.
- `vd-net-config` sets the clock. The TV starts with the year 1970, and TLS fails without the correct time.
- `sc_init_instance` sets the secure clock.
- `sdbd` starts the commands of `tizenforge exec`, which send their output through a new connection to the PC. The root helpers of tizenforge run as .NET programs from the SDK folder `/home/owner/share/tmp/sdk_tools` and share this rule.

An update of the firewall does not add new defaults to an existing `firewall.conf`. Add the missing lines to it.

## The question about a new app

The service looks for running packages that no rule matches. The package database tells if a package came with the TV and if it has a visible app. Each such app waits for its first attempt to use the network.

The chain has eight REJECT rules before the last one, and each of them matches the class of one group `/sys/fs/cgroup/net_cls/tizenforge-firewall-ask-<number>`. A waiting app gets its own group, and the service reads the packet counters of these rules once per second while an app waits. The kernel sends no event for a counter. The counters include TCP, UDP and DNS for IPv4 and IPv6. The number of the rules is fixed, so the chain does not change when an app starts.

When the counter of an app rises and the app is in the foreground, the service writes its package ID to `firewall.question` and starts the app `<package>.ask`. The dialog reads the ID from the file, so another app that starts the dialog cannot select the package. It shows the bar of the crate `tizenforge-dialog`, as TizenForge System does for its questions. It writes the answer to `firewall.conf`, and the service reads the new rule at its next scan.

The service does not hold the first connection of the app. A test on the S90C showed that this is possible with the `REDIRECT` target, but only for TCP over IPv4: the kernel has no NAT table for IPv6, no `TPROXY` and no `NFQUEUE`.

Below the name, the question shows the package ID. For System and the Launcher, it shows the reason for the access instead. The list `Your apps` also shows these reasons, and the reason of System (Root), which causes no question. The reasons are a fixed list in the firewall, because an app could give a false reason.

The question covers the lower part of the screen, so the user sees which app it is about.

An access with a time limit is a line `until`, and it is stronger than a rule with the same name. The line has the uptime and not the time of day, because the clock of the TV is wrong at the start. It also has the `boot_id` of the kernel, so a restart of the TV ends the limit. At the end, the service takes the access away and does not write to `firewall.conf`. The next choice of the user removes the old line from the file.

## WiFi at the start of the TV

connmand reads the saved profiles in `/var/lib/connman` only at its start. The service writes `AutoConnect=false` to the files, while the running connmand keeps `true`. At the next start, WiFi does not connect until the service loads the rules and sets the property with `connmanctl`. A reconnect during normal use does not need the service. The file `/var/lib/connman/tizenforge-firewall.wifi` has the list of the changed profiles, and the service restores them when the option goes off. When the user removes or turns off the firewall, the TV removes the app from its list, and the loader gives the service 6 seconds. The service then restores the profiles. At a stop of the TV the app stays in the list, and the profiles stay as they are. On the S90C on 2026-12-22, the app left the list 0.7 s after the end of its process. The service also reads the old list `firewall.wifi` in the data folder. After the release, `/run/tizenforge-firewall.wifi` has the PID of connmand, so a restart of only the service does not release WiFi again.

## The screen

A person opens the firewall to answer one question, which is which apps can use the network. So each app is a line to a wall. The line stops there or goes through, and one press of OK changes it. The app keeps its place, so the user sees what the press did and can change it back with the same key. When the firewall is off, the wall is not there.

The packages of the TV have no useful names for a person. Many labels are the same, for example `Setting`, and others are names of internal parts. The package ID is clear, and the rules use it too. So the tab `On the TV` is a tree of the package IDs, and each name in the tree is a rule that `firewall.conf` can have. A name in the tree has two or more packages, and the first names have two parts, because `com.*` is too wide. When the user opens a name, the packages in it that are online or that tried to connect come first. They keep this place until the user opens the name again.

A person can change many packages only in the panel for a rule, which shows the number of the packages first. The panel offers only patterns that cover two or more packages or that already have a rule.

A package that gets access stays in the tab `Tried to connect` until the user leaves the tab, so a wrong press is easy to correct. The selected row stays selected when the service or the question changes the list, so OK never changes another app than the one that the user sees.

The wall, the notes and the attempts use the orange of the TizenForge brand, and the lines through the wall are blue. The font, the margins and the sounds are the same as in the launcher.

`src/screen.rs` has the focus and the keys, `src/tree.rs` has the tree, `src/model.rs` has the rules and the texts, and `src/card.rs` makes an icon. `src/icon.rs` finds the logo and the colour of an icon with the code of the launcher. An app that has only a banner gets the first letter of its name, because the text in a banner is not legible at the size of an icon.

A choice with OK that agrees with a wider rule removes the rule of the app. The app then follows a later change of the wider rule.

`preview/run <fixtures> <out folder> [scene name...]` renders the scenes of `preview/scenes.txt` on the desktop. The fixture folder has the file `apps.txt`. Each line has the package ID, the label, the icon file or `-`, and `tv` for an app of the firmware, `service` for a background app, or `app`, with tabs between them. `<fixtures>` and the icons stay outside the repository.
