---
type: documentation
title: "Nix and NixOS"
---

Rosec's flake builds the CLI, daemon, prompt, PAM helpers and five WASM providers
from the same checkout. It requires Linux and Nix with `nix-command` and `flakes`
enabled. The NixOS module uses the existing `services.rosec` options in nixpkgs.
Use a nixpkgs revision that includes that module.

## Install on NixOS

In your system flake, add Rosec to the inputs and import its module in your
host's existing module list. Keep your hardware configuration and other modules.
This example uses a host named `laptop`.

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.rosec.url = "github:jmylchreest/rosec";

  outputs = { nixpkgs, rosec, ... }: {
    nixosConfigurations.laptop = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ./configuration.nix
        rosec.nixosModules.default
        {
          services.rosec = {
            enable = true;
            # Optional automatic unlock on a local password login
            pam.enable = true;
            pam.services = [ "login" ];
            # Optional virtual FIDO2 authenticator
            # uhid.enable = true;
          };
        }
      ];
    };
  };
}
```

Use the Git revision or tag of a release containing the flake to pin it,
for example `github:jmylchreest/rosec/<revision>`. To test a local checkout
before publication, use `path:/absolute/path/to/rosec` instead.

```bash
sudo nixos-rebuild switch --flake .#laptop
```

Log out and back in. The module registers the user service, D-Bus activation,
desktop portal and system identity verifier. Skip `rosec enable` on NixOS.
User-local activation files from earlier installs can override these registrations.
If migrating, review and remove obsolete overrides and disable competing Secret
Service implementations before starting the new session.

```bash
rosec provider kinds
rosec provider validate
systemctl --user start rosecd
systemctl --user status rosecd
```

Check for five providers authenticated by embedded package hashes.
[Add your first provider](../#add-your-first-provider). For automatic unlock,
choose the PAM service used by your local login manager, such as `greetd`.
See [PAM unlock](../../pam/) for enrollment and [passkeys](../../fido2-passkeys/)
for configuration after enabling the broker. Set `fido2 = true` under `[service]`
in your Rosec configuration and restart `rosecd` to request a virtual device.
The system option alone leaves the user feature off.

## Use the SSH agent

The NixOS module starts `rosecd` at login. To use its SSH agent in the current
shell, set the socket and list the available key fingerprints.

```bash
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rosec/agent.sock"
ssh-add -l
```

Add the export to your shell profile to keep using Rosec in new sessions.
If the agent reports no identities, unlock your vault and check that it contains
an SSH key. To select keys per host or override an existing `IdentityAgent`
setting, see [Hooking it up to OpenSSH](../../ssh-agent/#hooking-it-up-to-openssh).

## Update

```bash
nix flake update rosec
sudo nixos-rebuild switch --flake .#laptop
systemctl --user restart rosecd
```

Commit the updated system lockfile. If pinned to a tag, change the tag first.

## Try the CLI on another Linux distribution

```bash
nix run github:jmylchreest/rosec -- --help
nix run github:jmylchreest/rosec -- provider validate
nix profile add github:jmylchreest/rosec
```

A profile supplies the binaries. Interactive unlock of a hardened daemon also
requires a trusted system installation and system-bus identity verifier. Use the
[system installation instructions](../from-source/) for full integration on
other distributions. Avoid mixing native and profile binaries in one session.

## Using nixpkgs alone

With a recent enough nixpkgs you can set `services.rosec.enable = true;`
without importing the flake. This selects the distribution package, which has
its own release schedule and may have different provider support.
