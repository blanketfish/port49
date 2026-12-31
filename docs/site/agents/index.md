---
title: For AI agents
description: Where an AI agent starts, and the pages that hold every case and every measurement behind the short pages people read.
---

# For AI agents

The pages for people are short. The pages listed here hold the rest: every case, every measurement
and the rules an agent follows. The search finds them, and
[`llms.txt`](https://blanketfish.github.io/port49/latest/llms.txt) lists it first.

A warning about a lockout, lost data or a security hole is always on the page a person reads too. If this area is the only place
you find one, tell the person who asked you.

## Start here

- [Rules for an agent at a device](rules.md): what an agent may never do, and what it reads when port49 refuses it.
- [Let an AI agent set port49 up](set-up-port49.md): the order to work in, and where to stop and ask a person.

## What a device does

- [How each platform behaves](platforms/index.md): how to read the platform pages, with a link to each.
- [Failure matrix](failure-matrix.md): what a device does when each part of port49 is down.
- [Lab register](lab-register.md): every claim about a device, and whether the lab has measured it.

## Every case

- [Oxidized: every case](oxidized.md)
- [Device list: every case](inventory.md)
- [Sign-in and TLS: every case](sign-in.md)
- [Servers: every case](servers.md)
- [Keys, people and servers: every case](operate.md)
- [Policy: every case](policy.md)
- [Problems: every case](problems.md)
- [Client and Python library: every case](client.md): the client's session, `port49 ssh`, hardware keys, and the library's
  errors, retries and host keys.
- [Ansible collection: every case](ansible.md): the lookup's options, errors and host keys.
- [What the stores do](stores.md)
- [What a restore does](restores.md)
- [Write access to etcd](etcd-access.md): what someone can still do there without the encryption key.

## The complete reference

The reference in the menu is a short version of these pages. Both use the same anchors.

- [Settings of port49d and the broker](reference/config/port49d.md)
- [Policy](reference/config/policy.md)
- [Inventory service](reference/config/port49-inventory.md)
- [Alerts](reference/alerts.md)
- [Log lines](reference/log-lines.md)
- [Decision log](reference/decision-log.md)
- [Metrics](reference/metrics.md)
- [Reason codes](reference/reason-codes.md)
- [Commands](reference/commands/port49.md)
- [Helm chart](reference/helm-chart.md)
- [Requirements](reference/requirements.md)
- [Health checks](reference/health-checks.md)

For a security review, read the [threat model](../reference/threat-model.md). Its only longer part is [write access to etcd](etcd-access.md).
