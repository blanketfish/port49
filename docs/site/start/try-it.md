---
title: Try it on one machine
description: Run the whole of port49 on one host with Docker Compose, using a throwaway certificate authority, and sign in to it.
---

# Try it on one machine

This page runs port49 on one host so you can see a login work. It takes about ten minutes. You need Docker
with Compose and a checkout of the port49 repository. At the end, `port49 login` prints that you are logged
in.

The trial's certificates protect nothing real. Don't use it for production. To install port49 for real,
start at [Install](../operate/deploy/index.md).

--8<-- "deploy/compose/README.md:trial"

## What next

- [How a login works](../concepts/index.md) follows one login from start to finish.
- [Words we use](words-we-use.md) explains the terms.
- [Install](../operate/deploy/index.md) sets port49 up for real.
