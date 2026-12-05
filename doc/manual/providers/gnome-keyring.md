---
type: documentation
title: "GNOME Keyring"
---

Read existing GNOME Keyring files during migration. The plugin opens keyrings read-only. Use the local vault for new items.

[Provider support](#provider-support) · [Compare providers](../capabilities/#provider-declarations)

## Open an existing keyring

Install the GNOME Keyring plugin, then run:

```bash
rosec provider add gnome-keyring --id imported
rosec provider imported unlock
```

The default directory is `~/.local/share/keyrings`. Supply `keyring_dir=/path/to/keyrings` when adding the provider if your files live elsewhere.

## Provider support

[Declared capabilities and policy options](../../provider-gnome-keyring/).
