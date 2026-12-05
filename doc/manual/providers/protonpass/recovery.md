---
type: documentation
title: "Recover or renew access"
---

## Sync recovery

A complete sync replaces the prior inventory, including removals. If a
connection fails, Proton throttles requests, or its servers are temporarily
unavailable, an enabled offline cache lets you keep reading the last confirmed
snapshot. Scheduled and manual sync can recover the session. The configured
maximum age runs from the last successful sync or online unlock, including
while the daemon is running. Failed attempts do not extend it. With offline
caching disabled, a failed fetch locks the provider.

A malformed response, a gateway denial, or an unrecognized client error locks
the current session. Retry online when the service is reachable. The encrypted
snapshot and Linux login enrollment remain available. A recognized Proton
credential or vault permission rejection suspends offline access and requires
online recovery as described below.

## Unlock the offline cache at Linux login

With offline caching enabled, run:

```sh
rosec provider proton password add --login-password --label pam
```

Enter the local Proton provider passphrase so rosec can decrypt the registered PAT
and authenticate with Proton. Then enter your Linux login password for PAM to
verify. Subsequent Linux logins can open a fresh snapshot offline. To sync again,
unlock the provider online with its local passphrase. On upgrade, the first online
unlock imports the saved PAT and writes a registration-bound snapshot. Once you
have registered or migrated this provider, removing and re-adding it under the
same ID requires entering a PAT again.

## Replace, renew or revoke a token

For a replacement PAT, repeat the creation/grant steps with a distinct name, run
`rosec provider proton unlock --force`, enter the replacement and your chosen local
passphrase, then verify a sync before deleting the old PAT. Re-registration also
lets you choose a different local passphrase. Each successful re-registration
creates a new local identity, even if you enter the same PAT. Enroll the Linux
login password again to use PAM with the new registration.

```sh
pass-cli personal-access-token list
pass-cli personal-access-token renew --personal-access-token-name rosec --expiration 3m
# To revoke permanently, use the non-secret ID shown by the list command:
pass-cli personal-access-token delete --personal-access-token-id PAT_ID
pass-cli logout
```

You can also manage or delete tokens in Proton Pass web. Proton checks the PAT when opening a new session.
A rejected saved PAT requires re-registration. If Proton denies access to vault
data or rejects the session refresh, rosec locks the provider and suspends its
offline snapshot. Unlock online with the existing registration to fetch the
current vault and enroll the Linux login password again if needed. A machine that is offline cannot observe the rejection. Disable
offline caching and remove the provider/local cache if that is your desired policy.
An empty item list usually means no vault grant; a rejected token may be expired,
revoked, or the wrong token type. A wrong local passphrase leaves the encrypted
registration intact. If the local passphrase or installation key is lost,
re-register with a valid PAT.
