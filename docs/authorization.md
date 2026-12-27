<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Who may do what

The access rules of the app, and how it keeps the administrators it
watches from switching it off unnoticed.

## Administrators

The admin page and the admin API are for full administrators: members of
the `admin` group, through Nextcloud's own admin check, which also applies
the admin IP allowlist of `config.php`. The one part that can be delegated
is [read-only access](#read-only-access). Group administrators
(sub-admins) have no access. The `occ intrusion:*` commands are for
whoever runs `occ` on the server.

Changes of settings, blocks, decoys and accounts need a recent password
confirmation, and every change is written to the audit log. Rejecting a
request for approval needs no password, so that stopping one is quick.

### Ending what applies to an account

The lookup on the Overview shows what applies to an account: a required new
password, the extra protection while its password is being guessed, a leaked
password and the remembered devices. Administrators can end each of them,
like with `occ intrusion:user`, and both write the same audit log entries.

These protect an account against someone who knows its password, and that
person also passes the password confirmation. So an administrator does not
end them alone for their **own** account:

- with four-eyes approval on, another administrator has to do it;
- without it, the login must have proved more than the password (a second
  factor, an email code, an approval or a remembered device), like "Yes, it
  was me".

Forgetting remembered devices makes an account safer, so it is always
allowed. `occ` is not held back, as elsewhere.

## Read-only access

Security staff who investigate need not be administrators. Under
Administration settings → Administration privileges, an administrator can
give a group "Intrusion detection - View detections and incident reports
(read-only)". The admin IP allowlist applies to its members as well.

They see two tabs, and the API answers them on these routes only:

| Route | What it is |
|---|---|
| `GET /detections`, `GET /detections/{id}` | The detections and their explanations |
| `GET /stats/daily` | Detections per day |
| `GET /lookup` | What is known about a reference, an address or an account |
| `POST /incidents/report`, `POST /incidents/report/download` | Incident reports; need the password and are written to the audit log |

Everything else stays with administrators: every change, blocks and
blocklists, checks and their limits, settings, decoys and reserved names,
signatures, approvals, notifications, the firewall and settings exports,
and the setup problems of the status. A route is closed to viewers unless
it is marked, and tests compare the marked routes with this list, once by
their attributes and once with Nextcloud's own security check.

What viewers do see is sensitive: accounts, addresses and logins of
everyone. An explanation also tells what a check found, so it names the
limit that was reached, the decoy that was used, or the old and new value
of a setting that was changed. Therefore the app treats the group like
any other with delegated administration settings:

- a new member is reported, and with four-eyes approval on, waits for a
  second administrator;
- the login rules for administrators, such as "administrators from trusted
  networks only", apply to its members;
- its members can never approve anything: that takes a member of the
  `admin` group.

People who were in the group before it got the access are not reported.

## Users

The personal security page and its API show only the logged-in user's
own data: their detections, logins, trusted networks, remembered
browsers, security changes and unused app passwords. The account is
always taken from the session, never from the request, and an id of
someone else's entry answers "not found".

What a user sees of a detection is written for them: what happened, when
and from where, what Nextcloud did and what to do. Never the limits of a
check, other accounts or the administrators' notes.

"Yes, it was me" needs a password confirmation and a login confirmed by
more than the password (a second factor, an email code, an
administrator's approval or a remembered browser), from another session
than the one the question is about. "No, it was not me" from a session
that only knew the password is recorded and told to the administrators,
but does not act.

Taking a "No, it was not me" back ("I answered by mistake", for 15
minutes) opens doors that the answer closed, so it needs what "Yes, it
was me" needs, and the session the question is about can never do it:
whoever the answer threw out cannot undo it. The administrators are told
each time, and the question returns to the account holder's
notifications, so an undo by somebody else does not go unnoticed. See
[Taking "No, it was not me" back](logins.md#taking-no-it-was-not-me-back).

The pages of a login that waits for its confirmation (`/verify`,
`/notice`, `/password`) act only on the current session's own login.

## Without an account

Only two pages need no login:

- the **lock link** (`/lock/{id}/{token}`), sent to the previous email
  address after an account takeover sequence. Opening it changes nothing;
  locking needs the page's own one-time value, works once and expires
  after 7 days. It can only lock, never unlock. The last enabled
  administrator is not disabled by it, only logged out everywhere, since
  only the command line could enable it again.
- `/verify/ended`, which says that a login was ended.

## Approvals

A request for approval is decided by another enabled member of the
`admin` group:

- the account a request is about can never decide it;
- the administrator who asked can only withdraw it (reject it);
- delegated administrators, people with read-only access and group
  administrators can never decide;
- approving needs a password confirmation, and the approving
  administrator's own login must have been confirmed; for a new
  administrator or a settings change, by more than the password;
- an administrator whose account may be in someone else's hands cannot
  approve (below);
- only one decision wins, and a request expires after its time (7 days
  for administrators and settings changes);
- `occ intrusion:approvals:decide --approve --as=<uid>` follows the same
  rules for the administrator named with `--as`.

### A second person, not a second account

An administrator can take over the account of another one: set a new
password, change the email address or turn the second factor off, and
approve the login that follows. So that nobody approves their own request
this way, an administrator cannot approve

- for 7 days after **someone else changed** their password, email address or
  second factor on the web or through the API. For a waiting login, only
  changes by the account that logs in count. Changes the administrator
  made, a reset by email and changes with `occ` do not count;
- from a session whose own login **the administrator who asks approved**.
  Logging in again with a second factor or an email code ends that.

The admin page says so next to the request, and the answer names the way
out: another administrator approves, or someone on the server does with
`occ intrusion:approvals:decide <id> --approve --as=<uid> --force`. That
skips only these two rules and is written to the audit log. The one who
asked is told when no other administrator can approve at the moment.
Rejecting is always possible.

What this does not cover: a browser remembered in a login the requester
approved counts as a known device later. Changes are known for as long as
the log of security changes is kept, at least 7 days.

## Four-eyes approval

With "A second administrator approves new administrators" switched on,
one administrator alone cannot give administration rights or end the
approval:

- An account added to the `admin` group, or to a group with delegated
  administration settings, from the web interface or the API is taken out
  again at once and becomes a request. Approving adds it.
- A change from the admin page or the API that would end the approval is
  held back the same way, as a request of the kind "settings": switching
  the approval off, switching intrusion detection off, setting the admin
  change alerts below Protect, taking away their response "Notify the
  administrators", or "Reset all settings". Approving makes
  the change as it was asked.
- An error of the approval check takes an addition back and asks for
  approval, rather than letting it stand.

Not held back, and reported as a high detection all the same:

- `occ`, and background jobs on the command line: whoever can run them
  controls the server already;
- memberships a user directory such as LDAP holds: Nextcloud cannot undo
  them;
- changes made around the app, such as `occ config:app:set` or the
  provisioning API.

## Tamper resistance

The admin change alerts watch the administrators, so they are built not
to go quiet when someone with administrator rights turns against them:

- **The config watch never goes silent.** Switching the admin change
  alerts or intrusion detection off, also around the app, is itself
  reported. While they are off, the watch keeps the last state it saw;
  when they are back on, everything that changed in between is reported.
- **Silencing the alerts is itself alerted.** A change that takes the
  response "Notify the administrators" away from the admin change alerts
  is answered with the responses from before it. A change after which high
  detections are no longer emailed is still emailed. Both are rated high,
  and each setting the alerts depend on has its own notification, so it
  does not hide in the counter of an earlier change.
- **The recipients always include the administrators.** Whatever "Notify
  these groups" says, admin change alerts go to the `admin` group first.
- **Switching the app off is told at once.** The email goes out right away
  instead of through a background job, and the bell notification goes
  through the admin notifications of Nextcloud's notifications app, so
  both reach the administrators although the app stops.
- **A shorter retention waits seven days.** Lowering "Keep records for"
  deletes nothing older until seven days later, so the record of what
  happened outlives the alert about the change.
- **The protective settings can be locked.** With
  `'intrusion_detection.locked' => true` in `config.php`, intrusion
  detection stays on, the admin change alerts stay in Protect and keep
  telling the administrators, and the
  four-eyes approval stays on, whatever is stored. Neither the admin page,
  the API, "Reset all settings" nor `occ` can change them; only removing
  the line from `config.php` does. New administrators then always need a
  second administrator's approval, or `occ`. The lock shows in
  `occ intrusion:status` and on the admin page.

Alert emails can still be switched off by one administrator, for all
checks together: the notification in Nextcloud stays, and the change is
emailed as a last message. Switching Nextcloud's notifications app off is
reported like any other app.

Switching the app off in Nextcloud's app management cannot be prevented
by the app; it is reported as described above.
