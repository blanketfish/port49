---
title: port49
description: port49 lets you sign in to network devices with your SSO or a certificate instead of a shared TACACS+ password, with no changes to the devices.
---

# port49

port49 lets you sign in to network devices with your SSO or a certificate instead of a shared TACACS+
password, with no changes to the devices.

## Why port49

- **Nothing to steal.** Each login uses a short-lived, single-use token minted for one device. There's
  no shared password sitting in every config backup.
- **Identity on devices that will never support it.** People and machines sign in with a certificate
  or through your identity provider; the device sees ordinary TACACS+.
- **Policy as reviewed code.** [`port49 policy diff`](reference/commands/port49.md#port49-policy-diff) fails a change that widens access until a
  [test](operate/policy/index.md#writing-tests) or a written acknowledgment accounts for it.
- **Built for a bad day.** What happens when port49 is down, and how the device's
  [break-glass](start/words-we-use.md) account behaves, is measured in the lab platform by platform.
  Each [device page](install/device/index.md) says what was measured and what is still open.

## Where to start

New here? [Is port49 right for you?](start/is-it-for-you.md) says what it takes to run and what isn't tested yet.

- **Something is broken:** [Fix a problem](fix/index.md) finds the page for what you see.
- **See what it does:** [Concepts](start/how-a-login-works.md) follows one engineer's login, start to finish.
- **Sign in and reach a device:** [Use port49](use/index.md) covers [signing in](use/login.md) and
  [connecting](use/connect.md).
- **Install it:** [Install](install/index.md) compares the three ways to deploy. They are equal
  choices: [systemd](install/systemd.md), [containers](install/containers.md) and
  [Helm](install/helm.md).
- **Decide who may do what:** [Policy](operate/policy/index.md).
- **Let an AI agent run commands:** [Quick start](automate/ai-agents.md).
- **Contribute:** [Contributing to port49](https://github.com/blanketfish/port49/blob/main/CONTRIBUTING.md).

port49 is pre-release. The first beta will be `v0.1.0`; [Versions](operate/servers/upgrade/index.md) says what beta
promises. The source is at <https://github.com/blanketfish/port49>, under Apache-2.0. This site is at
<https://blanketfish.github.io/port49/>.
