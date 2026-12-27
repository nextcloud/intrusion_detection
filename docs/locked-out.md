<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Locked out?

How an administrator gets back in when the app keeps them out. All of it
works on the server, without the web interface. `occ` is never blocked and
never asked for a confirmation; run it as the web server's user, for example
`sudo -u www-data php occ intrusion:status` in the Nextcloud folder.

What do you see?

| What you see | Go to |
| --- | --- |
| "Access from your network is blocked until …" (in apps: "temporarily blocked"), with a reference such as `K7Q2-MPXA` | [Your address is blocked](#your-address-is-blocked) |
| "This login needs extra confirmation", and you cannot confirm it | [A login cannot be confirmed](#a-login-cannot-be-confirmed) |
| The same, since "Administrators log in with their password from trusted networks only" was switched on | [Trusted networks only](#trusted-networks-only) |
| Nothing of this helps | [The last resort](#the-last-resort) |

## Your address is blocked

Lift the block with your address or with the reference on the error page:

```console
$ occ intrusion:bans:lift 203.0.113.150
Lifted 203.0.113.150/32 (8CJE-NSFW).
$ occ intrusion:bans:lift GPJX-HVKZ
Lifted 203.0.113.150/32 (GPJX-HVKZ).
```

It counts at once. `No active block matches …` means that no block covers
this address: look at `occ intrusion:bans:list`, and check that you used the
address Nextcloud sees, not the one inside your network. The refusal can
also come from a blocklist (`occ intrusion:blocklists:list`) or from the
firewall, when it reads the [firewall export](blocklists.md).

No reference, and only a slow login page or "Too many requests"? That is
Nextcloud's own brute-force protection, not this app:
`occ security:bruteforce:reset 203.0.113.150`.

### Without occ, or when the block comes back

One switch in `config.php` lets every request through:

```php
'intrusion_detection.disable_guards' => true,
```

or, with `occ`:

```console
$ occ config:system:set intrusion_detection.disable_guards --value=true --type=boolean
System config value intrusion_detection.disable_guards set to boolean true
```

| Off while the switch is set | Still on |
| --- | --- |
| Blocked addresses are let in | Login confirmation, refused logins and the trusted networks rule |
| Blocklists | The checks of failed and successful logins. They still record, and still add blocks that count again later |
| Trap URLs and injection probes | A required new password |
| The check for stolen app passwords and sessions | Admin change alerts and four-eyes approval |

So the switch helps against a block. It does **not** help when a login
cannot be confirmed.

**Undo it** as soon as you are in. Until then nobody is blocked, attackers
included. First lift the block of your address (it was only ignored, not
lifted), then remove the line from `config.php`, or:

```console
$ occ config:system:delete intrusion_detection.disable_guards
System config value intrusion_detection.disable_guards deleted
```

`occ intrusion:status` shows "Request guards off" while the switch is set,
and so does "Needs attention" on the Overview. The admin change alerts report
the change of `config.php`; that alert is yours.

## A login cannot be confirmed

The password was right, but the login looked risky and you have no second
factor at hand, no email, or nobody who approves. Try these in this order:

1. **Log in from another network**, such as your office or your phone's
   connection, when the reason is the address.
2. **End the extra protection of the account**, when the page says that
   someone is guessing the account's password:

   ```console
   $ occ intrusion:user admin
   Protection: until 2026-12-28T08:24:37+00:00, because the account is under attack (detection -). End it with --end-protection.
   …
   $ occ intrusion:user admin --end-protection
   The protection of admin has ended.
   ```

   The password is still being guessed: choose a strong one and turn on
   two-factor authentication afterwards.
3. **Approve the login**, when the page says "Waiting for an administrator".
   Another administrator can do it on the admin page, or on the server. The
   account cannot approve itself, so `--as` names another member of the
   `admin` group:

   ```console
   $ occ intrusion:approvals:list
   $ occ intrusion:approvals:decide 167888042597695488 --approve --as=omar
   Approved: the login of admin from 203.0.113.9 continues.
   ```

   The request waits for 10 minutes; log in again for a new one.
4. **Lost second factor?** That is Nextcloud's own two-factor
   authentication: use a backup code, or see `occ twofactorauth:state admin`
   and `occ twofactorauth:disable admin <provider>`.

What the app holds against an address or a password ends by itself after
about a day. See [Logins and their confirmation](logins.md) for all reasons
and timers.

## Trusted networks only

With "Administrators log in with their password from trusted networks only"
on, an administrator outside these networks needs a second factor or an
approval. Log in from a trusted network, or do one of these on the server.

Turn the rule off:

```console
$ occ config:app:set intrusion_detection admin_trusted_networks_only --value=false
Config value 'admin_trusted_networks_only' for app 'intrusion_detection' is now set to '0', stored as boolean in fast cache
```

Or correct the list of networks. This replaces the whole list, so look at it
first:

```console
$ occ config:app:get intrusion_detection risky_network_office_networks
$ occ config:app:set intrusion_detection risky_network_office_networks --type=array --value='["198.51.100.0/24", "203.0.113.0/24"]'
```

## The last resort

Switch the app off, log in, solve the cause, and switch it on again. Its
settings and records stay.

```console
$ occ app:disable intrusion_detection
intrusion_detection 1.0.4 disabled
$ occ app:enable intrusion_detection
intrusion_detection 1.0.4 enabled
```

Every administrator is told that the app was switched off. Until it is on
again, nothing is watched, blocked or confirmed.
