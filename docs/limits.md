# Limits

The [README](../README.md) describes the use, and [Design](design.md) describes the rules.

- The rules start when the service starts. The `root` context of loader needs sdbd, so the TV can send packets for some seconds after a cold start. The WiFi option closes this gap.
- The WiFi option does not cover Ethernet.
- The TV starts the service again about 1 second after its process ends, because the package has `auto-restart`. It does not do this after a stop by the app manager, for example `app_launcher -k`. One earlier test, after many stops, also showed no new start in 60 seconds, and the cause is not known. The rules stay without the service, but a new app gets no access until the service starts again.
- The rules stay when the service stops. After a removal of the package while the firewall is `On`, they stay until the next start of the TV. When the service does not run during the removal, for example after a crash, the WiFi option stays in the saved networks. WiFi then does not connect at the start of the TV. `tizenforge teardown` or a new installation of the firewall repairs this.
- An app that opens its connections only at its start can show an error after `Allow`. Open it again.
- The filter covers outgoing packets only. Incoming packets reach the programs of the TV. A blocked app can accept a TCP connection, but it cannot send data.
- The TV asks only after an attempt to use the network. The service sees no traffic that a shared service sends for an app, so such an app causes no question. Allow it in the firewall app.
- Eight apps without a rule can wait for a question at the same time. The next one waits until one of them ends or gets an answer.
- An app has no network access until the service reads its new process, some milliseconds after its start.
- A process without a package label keeps the access of its parent. A command in an SSH session has network access if sshd has it, and the same applies to `sdbd`.
- The background services of all web apps are in one process. A server that a blocked service opened before the last change of a group can still answer.
- The firewall restarts the background services of all web apps once after a cold start and each time it goes `On`. They are away for some seconds. A name lookup before this restart fails.
- When the background service of a web app starts, or when the access of one changes, the open connections of all these services can end once. The services must connect again.
- Shared services, for example `muse-server`, carry the traffic of more than one app. Access for such a service is access for all its users.
- The firewall is not a security boundary against TizenForge apps, because each of them can request the `root` context.
- While the firewall is `On`, the Samsung updates, the sign-in, the app store and some DRM licences can fail.
