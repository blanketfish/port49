---
title: Failure matrix
description: What a device login does when each part of port49 is down.
---

# Failure matrix

This page is for AI agents and for anyone who needs every case. For a task, use the menu.

This page says what a device does when each part of port49 is down, what you see, and what to do. Start with
"When logins fail", the table of the failures that cost a login. If you begin from a report, an alert or a log line
instead, use [Troubleshoot](../troubleshoot/index.md).

The timings and rare cases behind the Troubleshoot pages are on [Problems: every case](problems.md).

Each row says what the device does, what you see, what to do, and the test or lab note that shows it.

!!! warning "Devices differ"
    What a device does with an `ERROR` depends on its platform. Some fall to their local method at once. Some
    treat the `ERROR` as final and refuse break-glass until port49d closes its listener. The rows say which. A
    platform a row does not name is untested, not safe.

A row that cites a lab note is measured behaviour. A row that says a case is open or unmeasured means we don't
know what happens there.

--8<-- "deploy/failure-matrix.md:3"
