---
layout: default
title: Reference
description: Commands, analyzers, flags, configuration, output, and exit behavior for Fixora CLI.
permalink: /reference/
section: reference
---

# Reference

These pages retain the v0.8.0 release behavior baseline. Features merged to current `main` after the v0.8.1 tag are labeled as current-main/unreleased; they are not available in the v0.8.1 binary. Confirm the exact surface of your installed binary with `kubectl fixora help --advanced` and `kubectl fixora filters -o json`.

| Find | Reference |
| --- | --- |
| Commands, aliases, and workflow flags | [Command reference]({{ '/reference/commands/' | relative_url }}) |
| Analyzer catalog and defaults | [Analyzers]({{ '/reference/analyzers/' | relative_url }}) |
| Diagnosis, repair, verification, and rollback coverage (current main) | [Remediation coverage]({{ '/reference/remediation-coverage/' | relative_url }}) |
| Common workload repairs and controller delivery limits (current main) | [Controller repairs]({{ '/reference/controller-repairs/' | relative_url }}) |
| Settings, output formats, and exits | [Configuration and output]({{ '/reference/configuration-and-output/' | relative_url }}) |
