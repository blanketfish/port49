# port49

**Your routers can't do single sign-on. port49 does it for them.**

Sign in once with your company login, then open any device your policy allows. port49 is a TACACS+
server, so your routers and switches need nothing new installed.

## Why port49

- **Your password never touches a device.** Each login gets its own password. It works on that one
  device, then expires.
- **YubiKey touch, where you want it.** Ask for [a touch](https://blanketfish.github.io/port49/latest/install/second-factor-per-login/)
  before a login to your most important devices, or all of them.
- **Automation without saved passwords.** Ansible, Python and backup jobs sign in as themselves and
  get a temporary password for each device.
- **Policy you can test.** [See who gains or loses access](https://blanketfish.github.io/port49/latest/operate/policy/test-and-review/)
  before a change goes live.
- **A log that says why.** See who logged in, what they ran, and
  [which rule allowed or refused it](https://blanketfish.github.io/port49/latest/reference/decision-log/).

It works with Arista EOS, Cisco IOS XE, IOS XR and NX-OS, Juniper Junos and Nokia SR Linux
([setup pages](https://blanketfish.github.io/port49/latest/install/device/)).

## One login

Run these on your computer:

```sh title="On your computer"
port49 login --oidc                      # sign in once at your identity provider
port49 ssh <device>                      # a shell; the token never reaches your screen
port49 ssh <device> -- show version      # one command
```

`port49 login` prints who you are signed in as and when the session ends.

## Status

Pre-release. The first beta will be `v0.1.0`. Until `1.0.0`, configuration may break between
releases, and each such change is called out in the release notes. See
[Versions](https://blanketfish.github.io/port49/latest/reference/versions/).

## Documentation

The site is at <https://blanketfish.github.io/port49/>. Deploy it with systemd, a container or Helm;
see the site. To contribute, start with [Contributing](CONTRIBUTING.md).

AI agents start at [For AI agents](https://blanketfish.github.io/port49/latest/agents/).

## License

Apache-2.0; see [`LICENSE`](LICENSE).
