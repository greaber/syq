# Summary

[Get started](index.md)

# Using syq

- [Install and setup](install.md)
- [Copy files](copy-files.md)
  - [Select entries with expressions](expressions.md)
- [Use S3 storage](object-storage.md)
- [Remove files](remove.md)
- [Copy between servers](remote-to-remote.md)
- [Keep connections open](persistence.md)
- [Use your laptop from a server](receive.md)
- [Rename and reorganize](mappings.md)
- [Use rsync-style commands](rsync.md)
# Performance

- [Speed](speed.md)
  - [Server setup](server-tuning.md)

# Security

- [Threat model and protections](security.md)

# Reference

- [Command reference](commands/index.md)
  - [cp](commands/cp.md)
  - [mv](commands/mv.md)
  - [rm](commands/rm.md)
  - [clean-partials](commands/clean-partials.md)
  - [diff](commands/diff.md)
  - [manifest](commands/manifest.md)
  - [find](commands/find.md)
  - [ls](commands/ls.md)
  - [map](commands/map.md)
  - [ssh](commands/ssh.md)
  - [exec](commands/exec.md)
  - [jobs](commands/jobs.md)
  - [rsync](commands/rsync.md)
  - [persist](commands/persist.md)
  - [receiver](commands/receiver.md)
  - [doctor](commands/doctor.md)
  - [completion](commands/completion.md)
  - [tuning-cache](commands/tuning-cache.md)
- [Performance tuning](tuning.md)
- [Resource limits](resource-limits.md)
- [Integrity checking](integrity-checking.md)
- [Remote copy details](remote-reference.md)
- [Persistence details](persistence-reference.md)
- [Automation results](automation.md)
- [Performance measurements](performance-measurements.md)
- [Stream-mapping protocol](stream-mappings.md)
- [Environment and local files](environment.md)
- [Rsync compatibility](rsync-compat.md)

# SDKs

- [Python](python.md)
  - [Operations reference](python-operations.md)
  - [Streams and mappings](python-streams.md)
  - [Results and events](python-results.md)
  - [Example: DVC data](dvc.md)
