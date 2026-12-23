firewall is a root service and a Slint screen on the crates of `platform`. The `lib.nativeApp` function of `loader` packages them. `crates/tizenforge-firewall-core` has the logic that needs no TV, `crates/tizenforge-firewall-service` is the service and `crates/tizenforge-firewall-ui` is the screen. [docs/rules.md](docs/rules.md) describes the modes and the rules file, [docs/limits.md](docs/limits.md) describes the limits, and [docs/design.md](docs/design.md) describes the rules.

While you change code, use `tizenforge run --root . --dev`. It builds with cargo, uses the `loader` and `platform` folders beside this one, and installs and starts the app on the TV. Run `nix flake check` before a commit. The tests of the logic also run on the PC, in the dev shell of loader:

```sh
nix develop ../loader
env -u CARGO_BUILD_TARGET cargo test
env -u CARGO_BUILD_TARGET cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

- The owner can write the data folder. The service must not follow a link there, and it must treat `firewall.conf` as untrusted text.
- Change the table only through `iptables-restore --noflush`, so that the chain and its jump change in one step.
- The chain must let the answers of SSH (Root) on port 22 and of sdbd pass. Without them, nobody can repair the TV from the network.
- Test new rules in a network namespace on the TV (`unshare -n`) before an installation.
- The TV does not run a script file that is not signed. Send a test script through the standard input of `bash -s`.
- SSH stops while WiFi is off. Start a test of the WiFi option with `setsid`, and give it a step that restores the profiles.
- An SSH session has the access of sshd. To test a blocked connection from SSH, first leave the group with `echo $$ > /sys/fs/cgroup/net_cls/cgroup.procs`.
- After a change of the rules or the defaults, restart the TV with the firewall `On`, then check `date` and `tizenforge exec`.
- Each `unsafe` block has a `// SAFETY:` comment.
