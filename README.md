<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="img/app.svg">
    <img src="img/app-dark.svg" alt="" width="72" height="72">
  </picture>
</p>

<h1 align="center">Intrusion detection for Nextcloud</h1>

<p align="center">
  <strong>The Nextcloud-aware companion to fail2ban, CrowdSec and your web application firewall.</strong><br>
  Stops the password and stolen-login attacks that brute-force protection misses,<br>and explains every decision in plain words.
</p>

<p align="center">
  <a href="https://www.gnu.org/licenses/agpl-3.0.html"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue" alt="License: AGPL-3.0-or-later"></a>
</p>

> **Status:** early preview. Built for Nextcloud 36; the core changes it needs are in review.

**Locked out of your Nextcloud?** [This is how you get back in](#locked-out).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/overview-dark.png">
  <img src="screenshots/overview-light.png" alt="The Intrusion detection overview: a green shield says it is protecting this server. In the last 24 hours, 36 addresses were blocked, with 10 detections and 8 accounts targeted; 5 blocks are active. Below are one item that needs attention, a chart of the last 30 days, what each check found in the last 7 days, and the recent activity by day.">
</picture>

- **Sees what a firewall can't.** Your Nextcloud knows accounts, app passwords, second factors, share links and login requests. This app uses that to catch password spraying across hundreds of addresses, a correct password followed by a failed second factor, a phished "connect a device" request and an account being taken over.
- **Works with your firewall.** Keep fail2ban, CrowdSec or your web application firewall: they block cheaply at the edge, and this app adds what only Nextcloud knows. Its firewall export lets fail2ban, nftables or ipset enforce its blocks before requests reach PHP.
- **Answers in proportion.** It blocks an address for hours, asks for one more proof at login, ends a session or requires a new password. Every check can be set to Off, Observe or Protect.
- **Brings your users in.** "Was this you?" lets people tell Nextcloud that something was not them, and a short checklist helps them secure their account.
- **Explains itself.** Every detection says what happened, why it counted as an attack and what Nextcloud did, with the real numbers filled in.

Think of it as *Entra ID Protection for your own server*: identity-aware threat detection that runs inside Nextcloud, with no external service.

---

## Contents

- [Why](#-why)
- [How it works](#-how-it-works)
- [What it catches](#-what-it-catches)
- [Safe by default](#-safe-by-default)
- [For your users](#-for-your-users)
- [For admins](#-for-admins)
- [Privacy by design](#-privacy-by-design)
- [Light on resources](#-light-on-resources)
- [Getting started](#-getting-started)
- [Requirements](#requirements)
- [Locked out?](#locked-out)
- [FAQ](#-faq)
- [Documentation](#documentation)
- [Contributing and security](#contributing-and-security)

## 🎯 Why

Nextcloud's brute-force protection slows down guessing from **one** address. Firewalls, fail2ban, CrowdSec and web application firewalls see addresses and URLs. Today's attacks are built to slip past both:

- A **botnet** sends one or two attempts per address, so no single address ever looks suspicious.
- **Password spraying** tries one common password, such as `Summer2026!`, against every account it knows.
- An attacker who already **has the password** from a breach or a phishing page needs only one more step: guess the second-factor code, get a login request approved, or use a copied app password.
- Once inside, an intruder **makes the account their own**: a new email address, the second factor turned off, a fresh app password.

None of this shows up in an access log as anything unusual. All of it is visible to Nextcloud, because Nextcloud knows which account, which password, which second factor and which session was involved. This app watches exactly that, inside Nextcloud, and works alongside brute-force protection and the tools you already run.

## 🧭 How it works

<img src="screenshots/credential-stuffing.gif" alt="Animation: a bot tries passwords for six accounts from one address. After a refresh, the Overview counts one more blocked address; the recent activity shows a new credential-stuffing detection, and opening it explains the 10 failed logins, the limit, the risk score and what Nextcloud did." width="960">

*A bot tries passwords for six accounts. Blocked at the 10th failure, and explained.*

1. **Record.** Failed logins, share link accesses, password reset requests, logins, security changes and admin changes are recorded. Normal requests get only a few quick checks (is the address blocked, is the path a trap, does the address look like an injection probe); the real work happens on failures, logins and in background jobs.
2. **Compare.** Each check compares what it sees with its limits, for example *10 failed logins for at least 5 different accounts from one address within 10 minutes*. An **address risk score** lowers the limits for addresses that already look suspicious, such as one that hit a trap URL or uses a scripting library.
3. **Decide.** A check in **Observe** only records what it would have done. A check in **Protect** acts.
4. **Respond in proportion.** Responses depend on the check: block the address, ask for extra confirmation at login, end a session, revoke an app password, require a new password, pause reset emails, or tell the user, the share owner and the admins.
5. **Escalate.** A first block lasts 4 hours. If the same address is blocked again within 30 days, the next block lasts 1 day, then 7 days. When 3 addresses of the same /24 network are blocked within 24 hours, the whole network is blocked. IPv6 addresses are blocked with their /64. 3 blocked /64s of one /56 block the /56; only 9 of them, spread over at least 3 different /56s, block the /48 around them.
6. **Check the safety valves first.** Before any automatic block, the app checks whether the address is shared by many people, belongs to an administrator or is on the brute-force allowlist (see [Safe by default](#-safe-by-default)).
7. **Explain and tell.** The detection is stored with its numbers, so the Overview, notifications, emails and `occ` can say exactly why it happened. Blocked visitors see a short reference such as `K7Q2-MPXA` that the admin can look up.

## 🔎 What it catches

19 checks, in four groups. Most of them only work *because* they run inside Nextcloud. Their limits count over minutes and hours, so an attack spread thinly over days ("low and slow") stays below them; strong passwords and a second factor are the answer to that.

### Logins and passwords

| Check | What it notices | Default | What happens |
|---|---|---|---|
| **Password spraying** | One password fails for at least 5 different accounts within an hour, from any number of addresses. | Protect | Blocks the addresses that sprayed, remembers the password as attacked, asks for confirmation and a new password if someone logs in with it, tells the admins and the user. |
| **One account attacked from many places** | One account fails 10 times from at least 5 addresses within an hour. | Protect | Every password login to the account needs confirmation for 24 hours. Tells the user and the admins. |
| **Correct password, then a failed second factor** | The password was right, but the second factor failed 3 times in one login (or 5 times within an hour). | Protect | Ends that session, blocks the address, requires a new password, tells the user and the admins. |
| **Credential stuffing** | One address fails 10 times for at least 5 accounts within 10 minutes, or the whole server sees a botnet: 100 failures from 20 addresses for 20 accounts. | Protect | Blocks the address, marks it so a later successful login needs confirmation, tells the admins. |
| **Password known from data breaches** | A user logs in with a password from public breach lists. | Off (opt-in) | Asks for confirmation, requires a new password, tells the user. |
| **Login from a new device and network** | A user logs in in the browser from a device and a network that their account has not used in the last 30 days, and nothing else asked or told them about it. | Protect | Tells the user ("New login from Firefox on Windows") and asks "Was this you?". Never for accounts with a second factor, and not while the account's login history is younger than 30 days. |

<img src="screenshots/password-spraying.gif" alt="Animation: one password is tried on eight accounts from eight addresses. The Overview then shows a password-spraying detection; its explanation says one password was tried against 5 accounts from 5 addresses, that addresses which tried it only once were not blocked, and that the password itself is never stored." width="960">

*One password, eight accounts, eight addresses. No single address looks suspicious, but the pattern does.*

<details>
<summary><strong>A detection, explained</strong> (screenshot)</summary>
<br>

<img src="screenshots/detection-explained.png" alt="An expanded detection 'Correct password, then a failed second factor from 192.0.2.77'. It explains that jonas entered the correct password but the authenticator code failed 3 times, that the limit was 3 failures, and lists what Nextcloud did: blocked the address with a reference, ended the session, required a new password and notified the user and the administrators." width="800">

</details>

### Sharing

| Check | What it notices | Default | What happens |
|---|---|---|---|
| **Share link attacks** | One address opens 10 share links that don't exist within 10 minutes, or keeps guessing the password of one share. | Protect | Blocks the address. When one share's password is guessed from many addresses, the person who shared it is told. A server that opened a federated share of yours within the last day is only reported. |
| **Password reset abuse** | One address asks "Forgot password" for many different accounts, or one person is flooded with reset emails. | Protect | Blocks the probing address, or pauses reset emails to the flooded account and tells the person. |

### Scanning and probing

| Check | What it notices | Default | What happens |
|---|---|---|---|
| **Trap URLs** | A visitor who is not logged in asks for `/wp-login.php`, `/.env`, `/phpmyadmin` or another path no Nextcloud client ever requests. | Protect | Blocks the address at once. Most paths reach Nextcloud as they are; hidden paths such as `/.env` on nginx, and `.php` paths on Apache with PHP-FPM, need a one-time web server rule from the Traps and lists tab. |
| **Decoy admin account** | A login attempt with a reserved name, such as `administrator` or `root`, that no account uses. The app reserves the usual names when it is installed, leaving out existing accounts. | Protect | Blocks the address at once. |
| **Decoy app passwords and tokens** | Someone uses a fake credential you planted, say in an old script or a wiki page. | Protect | Blocks the address for 7 days and tells the admins where the decoy was planted. Acts even in learning mode. |
| **SQL injection and encoded payloads** | Database commands or base64-hidden attack code in web addresses and form fields. | Protect for visitors, Observe for logged-in users | Blocks the address. |
| **Known bad addresses** | A request from a network on a blocklist you switched on, such as Spamhaus DROP. | Off (opt-in) | Refuses the request with an error page and a reference. |
| **Hosting and Tor networks** | A password login from a cloud provider or a Tor exit node, using lists you switched on. | Protect (does nothing until a list is on) | Asks for extra confirmation at login. |

<img src="screenshots/scanner-blocked.gif" alt="Animation: on the Nextcloud login page, a scanner types the account name 'administrator' and a password. The next page says: Access from your network is blocked until about 6:40 PM. If you think this is a mistake, contact your administrator and give them this reference: VWTC-9RY6." width="800">

*A scanner tries the usual admin name, and is blocked on the spot with a reference it can quote.*

### Accounts and administration

| Check | What it notices | Default | What happens |
|---|---|---|---|
| **Login request phishing** | A "connect a device" login request was started on one network and approved on another, or long after it was started. | Protect | Disconnects the new device for high ratings, asks the user "Was this you?", tells the admins. |
| **Account takeover sequence** | Several security changes (email, password, second factor, app passwords) shortly after a risky login. | Protect | Emails a one-time "This wasn't me: lock my account" link to the *previous* email address after an email change, asks the user, tells the admins. |
| **Stolen app password or session** | One app password or session is used from two networks at the same time. | Protect (needs a memory cache) | Asks the user "Was this you?" and tells the admins. Revoking the credential can be switched on. |
| **Admin change alerts** | Someone got administrator rights, an app was switched on or off, or a watched security setting changed (also in `config.php`). | Protect | Tells every admin, including the one who made the change. A second admin's approval for new admins can be switched on. |
| **Directory scraping** | A logged-in account reads the user directory faster than a person could. | Protect (needs a memory cache) | Answers the account's directory requests with "too many requests" for a while, and tells the admins. |
| **Administrators outside the trusted networks** | An administrator (the admin group or delegated administration) logs in with the password from outside your trusted networks (office, VPN). | Off (opt-in) | Asks for the second factor, an email code or another admin's approval; a remembered device is not enough. Apps that send the password are refused; apps with app passwords are not affected. |

<img src="screenshots/admin-change.gif" alt="Animation: in the account management, Omar Haddad is added to the admin group. Seconds later, the Intrusion detection widget on the admin's dashboard shows 'Admin change · omar'." width="960">

*Someone makes Omar an administrator. Every admin is told at once, on the dashboard and by email.*

## 🛟 Safe by default

An app that blocks people has to be careful about *whom* it blocks.

- **Off, Observe, Protect for every check.** Observe shows exactly what Protect would have done, so you can try a check before you trust it.
- **Learning mode first.** When you first enable the app, it observes for 7 days. Checks set to Protect only record what they would block; earlier blocks, blocks you add by hand, a user's "No, it was not me", decoys and reserved names still act. You can end, extend or restart learning at any time.
- **A recap while learning and when it ends.** The Overview shows what the checks saw and would have done, updated as detections arrive: the attempts and their addresses, the top attack in plain words, how many addresses would have been blocked, and whether any of your own people would have been among them, with their account names, the address and the check. For each you can choose "Never block this address", which adds it to Nextcloud's brute-force allowlist (with the app "Brute-force settings"), or "Only observe this check", which lasts after learning ends. The notification "The learning period of intrusion detection ends tomorrow" counts those nobody took care of yet and opens the recap. "Your own people" are accounts that logged in successfully during the learning period from an address that would have been blocked. This is the worst case: when protecting, the app spares shared addresses and, for most checks, the addresses administrators logged in from.
- **Protection levels.** *Relaxed*, *Recommended* (the default) or *Strict* sets the limits of every check at once: Strict fires at half the usual counts with blocks twice as long, Relaxed the other way round. Modes and responses stay as they are, and every number can still be changed by hand.
- **Shared addresses are never blocked automatically.** An address from which at least 5 different people with established accounts (at least 3 days old, or administrators) logged in successfully in the last 24 hours, such as an office network or a reverse proxy, is not blocked. You are told instead.
- **Admins' own addresses are spared.** Checks never block an address an administrator logged in from in the last 7 days, except for trap URLs and injection probes. The admin page refuses to block your own address. Addresses on the brute-force allowlist and the server's own addresses are never blocked.
- **Other sites can't get your visitors blocked.** When the browser says that another site's page or an email started a request (an image, a link, or a form that submits itself), a trap URL, an injection probe or an unknown share link in it is recorded, but its address is not blocked. This covers only what a page can send without the server's consent, and never a request that names an attack tool as its user agent. See [Browser security](docs/browser-security.md#requests-other-sites-start).
- **People who mistype are not attackers.** Limits count different accounts, not single typos. When a password spray is caught, addresses that tried the password for only one account are not blocked, and blocking for an attacked account needs at least 4 different passwords from one address, so a device with an old saved password is left alone.
- **Blocks end on their own.** Every automatic block expires, and you can lift one early from its reference in seconds.
- **Every decision is explained**, in the admin page, in emails and with `occ intrusion:detections:explain`, so a wrong one is easy to recognise and undo. One line says what you can do about it, such as whom to call, or that there is nothing to do.

<img src="screenshots/protection-level.gif" alt="Animation: on the Protection tab, the admin switches the protection level from Recommended to Strict, opens Customise for credential stuffing, and changes the failed-logins limit; the 'How it decides' sentence updates with the new number while the admin types." width="960">

*One choice sets the limits of every check, and each check explains itself with the numbers in force.*

<details>
<summary><strong>How blocks escalate, and which addresses are never blocked</strong> (screenshot)</summary>
<br>

<img src="screenshots/never-blocked.png" alt="Two open topics on the Blocks tab. 'How blocks escalate' explains 4 hours, 1 day and 7 days and the /24 and IPv6 rules, with a field for each number. 'Addresses that are never blocked' explains shared addresses, the brute-force allowlist, administrators' addresses and confirmed logins." width="800">

</details>

## 🙋 For your users

Security works better when the account owner can say "that wasn't me". Users find everything under **Personal settings → Security → Account protection**.

**Login confirmation.** When a password login looks risky, for example because the account is under attack, the address took part in an attack, or the password was sprayed or breached, Nextcloud asks for one more proof before letting the login in:

1. the user's **second factor**, if they have one;
2. a **remembered device**: after a confirmed login, users can tick "Remember this device" (kept 180 days after last use; never enough when the password itself is at risk, or for an administrator outside the trusted networks);
3. a 6-digit **email code**, valid for 10 minutes, with 5 tries (and at most 10 wrong codes per account and hour); administrators get one only when neither their second factor nor an approval can confirm;
4. optionally, **approval by an administrator** (off by default), asked for 10 minutes.

Apps that log in with an app password are never interrupted. After a correct email code, one page says in plain words why it was asked for ("We asked for the code because someone is guessing the account's password. Today 14 wrong passwords were entered for your account."), then the user continues.

<img src="screenshots/login-confirmation.gif" alt="Animation: Mia logs in with her correct password. Because her account was attacked today, the 'Confirm it's you' page asks for the 6-digit code that was emailed to her. She types the code, a page says why it was asked for, and she continues to her dashboard." width="960">

*Mia's account was attacked today, so even the right password needs one more proof.*

**"Was this you?"** When Nextcloud sees something it cannot check by itself, such as a login that was not confirmed, a device connected from another network or a credential used in two places, it asks the account owner. The question appears on the personal page and as a notification. On the personal page it is put next to the user's habit: "Firefox on Windows, new network, 3:12 AM, an unusual hour for you" and "You usually log in with Chrome on macOS from your usual network" ([how](docs/logins.md#was-this-you-next-to-the-habit)).

- **"No, it was not me"** ends the sessions and app passwords that came with the event, blocks the address it came from, requires a new password if the password was involved, and tells the admins. It only does all that from a login that proved more than the password, so an intruder who knows only the password cannot use it. Afterwards the page lists what Nextcloud actually did, and only that (the session ended, the address blocked, the admins told), next to a "Secure my account" button. From the Nextcloud desktop and mobile apps, or after a login with just the password, it tells the admins, and the question stays open.
- **Answered by mistake?** For 15 minutes, "I answered by mistake" takes a "No" back and asks the question again. It lifts the block, removes the mark on the network and drops the new password, if only that answer was the reason. Ended sessions, removed app passwords and forgotten devices do not come back, and the page says so. It needs what "Yes" needs: the password, and a login that proved more than it, but never the session the question is about. The admins are told ([how](docs/logins.md#taking-no-it-was-not-me-back)).
- **"Yes, it was me"**, from a login that proved more than the password, trusts that network for the user for 30 days.

<img src="screenshots/was-this-you.gif" alt="Animation: on her Account protection page, Mia sees 'A login to your account was not confirmed' from 203.0.113.77 with the buttons 'Yes, it was me' and 'No, it was not me'. She clicks No and confirms 'It was not me'. The page then lists what Nextcloud did: the address was blocked, she will choose a new password, the administrators were told. 'Secure my account' opens a checklist." width="960">

*Mia says a login was not hers. The page lists what Nextcloud did, and a checklist helps her secure the account.*

**Secure your account.** After a "No", a short checklist walks the user through the next steps: change the password, check devices and sessions, turn on two-factor authentication, check the email address and profile, check recent shares and file changes.

<img src="screenshots/secure-account.png" alt="The 'Secure my account' checklist: 0 of 5 steps done. The first step, change your password, is open; the others are checking devices and sessions, the email address and profile, recent shares and recent file changes. Two-factor authentication is marked as not available on this server." width="600">

**Account protection page.** Users also see their recent logins and security events of the last 30 days, the failed logins, their remembered devices and trusted networks, and a button to log out other browsers. Each login says in plain words what is usual about it and what is not: "Your usual network", "New network", "New device" or "Unusual hour", compared with the account's own logins of the 30 days before ([how](docs/logins.md#labels-on-the-personal-page)). Admins can hide this page.

**Unused app passwords and devices.** An app password or a remembered browser login that nobody has used for 3 months is exactly what a thief finds and nobody notices. The same page lists them calmly, with name, type and last use, and users remove one or all of them after entering their password. Once a day Nextcloud looks for them and, when one is new since the last reminder, tells the user at most once a month: "You have 3 app passwords you haven't used for 3 months".

## 🧰 For admins

Everything lives under **Administration settings → Intrusion detection**, in six tabs: Overview, Incidents, Blocks, Protection, Traps and lists, and Settings. Topics you rarely need are one line each: the line says how the topic is set, and a click opens it.

**Overview.** What happened in the last 24 hours, what needs your attention, a chart of the last 30 days next to what each check found, and every detection by day with its explanation. Click a check to see only its detections. **Filter** narrows the list by check, severity, outcome, status, period, address or account; download the result as CSV (up to 5000 rows). The account filter and the lookup also find the attacks that name an account as one of several targets. Mark a detection as reviewed or as a false alarm, with a note: the other administrators see it, and the status "Open" lists what nobody looked at yet. This is only a record; blocks and checks stay as they are. The outcome says what Nextcloud did: "Acted on" (it blocked, ended a session and so on), "Notified", "Recorded", or "Observed" when the check is set to Observe or learning mode was on. While the page is open it looks for new detections once a minute and offers them as a link. While learning, a recap of what would have been blocked so far follows the figures. When learning mode ends, by itself or by an administrator, the recap of the learning period comes first; the notice "Intrusion detection is now protecting this server" links to it. Each administrator sees it until they close it with "Got it", for at most 14 days. Starting learning mode again replaces it with the recap of the new period.

**Block references.** A blocked visitor sees a reference such as `K7Q2-MPXA`. Paste it into the search field above the recent activity to see the block, why it happened, and lift it with a note. Look up an account to see what applies to it, such as a required new password or the extra confirmation of its logins, and end it.

In a browser, the visitor sees a short page with the reference and how long the block lasts: the time it ends when `default_timezone` in `config.php` names your time zone, otherwise about how long. Under **Blocks → What blocked visitors see** you can add a contact, such as the email address of your help desk; everyone who is blocked sees it, attackers too. Apps, sync clients and scripts get plain text or JSON.

<img src="screenshots/block-lookup.gif" alt="Animation: the admin types the reference VWTC-9RY6 into the search field above the recent activity. The result shows the blocked address 203.0.113.150, blocked by the 'Decoy admin account' check. The admin clicks 'Lift block', enters a reason, and the block is shown as lifted by admin." width="960">

*A blocked visitor sends a reference. The admin sees what was blocked and why, and lifts it with a reason.*

**Blocks.** All active blocks with their level and expiry. Search them by address, reference or check, lift one or several (up to 100 at once, with one reason), download them as CSV, and block by hand. Below them are the rules: how blocks escalate, which addresses are never blocked, what blocked visitors see, and the firewall export.

**Traps and lists.** Trap paths, reserved names, decoy credentials, and the blocklists and network lists others publish.

<img src="screenshots/traps-and-lists.png" alt="The Traps and lists tab with one line per topic: trap paths set to Protect, 3 reserved names, 2 decoy credentials, and 4 blocklists and network lists switched on." width="800">

<details>
<summary><strong>Blocks tab</strong> (screenshot)</summary>
<br>

<img src="screenshots/blocks.png" alt="The Blocks tab: five active blocks, each with the address, the check that caused it, when it ends, its reference and a lift button. Below are the rules for blocks, one line each: how blocks escalate, addresses that are never blocked, what blocked visitors see, the firewall export, and what to do when you locked yourself out." width="800">

</details>

**Incident reports.** One timeline of everything Nextcloud knows about an account or an address over a period of up to 90 days: logins, detections, blocks, security changes, app passwords, shares and activity. It lists the kinds of data that may be affected, which helps with a breach notification. Reports are built when you ask for them and never stored. Print them, save them as PDF from the browser, or download them as an HTML page or JSON.

<img src="screenshots/incident-report.gif" alt="Animation: on the Incidents tab, the admin opens the report for the account mia. It summarises 12 events and 4 detections, with buttons to print or save as PDF, download JSON or download the page, followed by what happened and what was done." width="960">

*Everything about one account on one timeline, ready to print or download.*

**Blocklists.** Spamhaus DROP (IPv4 and IPv6) and FireHOL level 1, plus network lists for Amazon Web Services, Google Cloud, Oracle Cloud, DigitalOcean and Tor exit nodes. All are off until you switch them on; you can add your own `https://` lists and pin the SHA-256 of their file. See [Blocklists and the firewall export](docs/blocklists.md) for the formats, the limits and what you trust.

**Firewall export.** Write the active blocks to files your firewall reads, so blocked addresses are dropped before they reach the web server: `bans.txt`, an nftables script (`bans.nft`), an `ipset restore` script (`bans.ipset`) and an append-only `bans.log` for fail2ban. The admin page shows ready-made nftables, ipset, fail2ban and systemd snippets. The export directory can only be set in `config.php` (`intrusion_detection.export_dir`) and must be outside every web root, and the app never runs a firewall command itself. In a cluster, each server [writes its own files](docs/blocklists.md#in-a-cluster).

**Administrators from trusted networks only.** One switch in the login confirmation settings: a password login of an administrator from outside your trusted networks (office, VPN) then needs the second factor or, if you switched it on, another admin's approval, and an email code only without both. A remembered device is not enough, because the point is the network. A browser session let in from a trusted network ends when it is used elsewhere, and an account made administrator logs in again. Single sign-on is not affected, and app passwords have their own switch. "Needs attention" warns you when the list of trusted networks is empty, or when an administrator has neither an email address nor a second factor, so nobody is locked out by surprise. `occ` keeps working from the server.

**App passwords of administrators from known networks only.** App passwords need no confirmation, so a stolen one works from anywhere. With this switch on (off by default), an administrator's app passwords are refused outside your trusted networks and the networks the administrator allowed for their own account. The administrator is told and can allow the network by answering "Yes, it was me"; the browser login is never affected. Before you switch it on, the settings show where app passwords would be refused; see [Logins](docs/logins.md#app-passwords-of-administrators).

**Read-only access.** Security staff need not be administrators to investigate. Under **Administration privileges**, give a group "View detections and incident reports (read-only)": its members see the Overview and the Incidents tab, and can change, approve and export nothing else. See [Who may do what](docs/authorization.md#read-only-access).

**Four-eyes approval.** With "A second administrator approves new administrators" on, someone added to the admin group, or to a group with delegated administration settings, from the web or the API waits until another administrator approves. Switching that approval or intrusion detection off from the admin page, lowering the admin change alerts below Protect or taking away their notification, and "Reset all settings" wait for another administrator the same way. `occ` is not held back, and is reported. To make these settings unchangeable even with `occ`, set `'intrusion_detection.locked' => true` in `config.php`; see [Who may do what](docs/authorization.md).

**Notifications and digest.** Admins in the chosen groups get a notification at most once per check, address and hour (after 5 addresses in an hour the rest share one that counts them; after 50 where an account may be compromised), and an email for severity High and above. A weekly digest (Monday 08:00, or daily, or off) sums up how each check did and what is still open.

<details>
<summary><strong>Notification and digest settings</strong> (screenshot)</summary>
<br>

<img src="screenshots/notifications.png" alt="Settings: 'Who is notified' with the admin group, email for severity High and above and the two people who get alerts, and 'Digest email' set to weekly with the next digest in 17 hours." width="800">

</details>

**Unused app passwords and devices.** The Overview's tips count the app passwords and remembered browser logins nobody used for 90 days, and how many accounts have them. `occ intrusion:credentials:stale` lists them, for every account or one, and `--revoke` removes them and tells each user once. Automatic removal is off by default; "Remove app passwords and devices unused for … days" (at least 90) under Settings → Data and privacy removes them every day and tells each user once what was removed. Nextcloud itself ends remembered browser logins after 15 days without use unless `remember_login_cookie_lifetime` in `config.php` says otherwise, so the list is mostly app passwords.

**Dashboard widget.** Logins waiting for your approval, the current status, the last 24 hours in numbers and the latest serious detections, right on the Nextcloud dashboard.

**Webhooks.** With Nextcloud's Webhooks app, three typed events can go to a chat room, a ticket system or a SIEM: `DetectionCreatedEvent`, `BanCreatedEvent` and `BanLiftedEvent`. Payloads never contain passwords, tokens or other secrets. They leave out the attacking address unless you switch on "Addresses in webhook events".

**OpenMetrics.** Six metrics for Prometheus: `intrusion_detections_total`, `intrusion_bans_active`, `intrusion_guard_seconds`, `intrusion_learning_mode`, `intrusion_blocklist_ranges` and `intrusion_approvals_pending`.

**Audit log.** Blocks, lifts, setting changes, learning mode and incident reports are written to Nextcloud's audit log (with the Auditing / Logging app).

**Command line.** 28 `occ` commands cover everything the admin page does, for hosters and scripts:

```sh
occ intrusion:status                          # what it is doing right now
occ intrusion:checks:list                     # every check with its mode and responses
occ intrusion:checks:set password_spraying --mode=observe
occ intrusion:checks:explain credential_stuffing
occ intrusion:simulate password_spraying      # what a check would do, without recording anything
occ intrusion:bans:list
occ intrusion:bans:lift K7Q2-MPXA --note="Our own scanner"
occ intrusion:detections:explain 470938541726507008
occ intrusion:report --user=mia --format=html > mia.html
occ intrusion:user mia                        # what applies to an account, and lift it
occ intrusion:credentials:stale --revoke      # remove app passwords and devices unused for 90 days
occ intrusion:export:write                    # write the firewall files now
occ intrusion:benchmark                       # measure the cost per request
```

<details>
<summary><strong>All 28 commands</strong></summary>
<br>

| Command | Purpose |
|---|---|
| `intrusion:status` | Show what intrusion detection is doing: mode, learning period, prerequisites, cost and counts |
| `intrusion:benchmark` | Measure the cost of the request guards per request |
| `intrusion:learning` | Start, extend or end learning mode |
| `intrusion:checks:list` | List the checks with their mode and responses |
| `intrusion:checks:set` | Change the mode, responses or settings of a check |
| `intrusion:checks:explain` | Explain a check with its current settings |
| `intrusion:bans:list` | List blocked addresses and networks |
| `intrusion:bans:add` | Block an address, a /24 or an IPv6 /64 by hand |
| `intrusion:bans:lift` | Lift a block by its id, its reference or an address it covers |
| `intrusion:detections:list` | List recent detections |
| `intrusion:detections:explain` | Explain why a detection happened and what Nextcloud did |
| `intrusion:export:write` | Write the firewall export files on this server now; with `--if-changed` for the cron of each server of a cluster |
| `intrusion:blocklists:list` | List the blocklists and network lists with their sync status |
| `intrusion:blocklists:sync` | Download one list, or every enabled list, now |
| `intrusion:blocklists:set` | Switch a list on or off, change its mode or interval, or add your own |
| `intrusion:reserved-names` | List, add or remove reserved login names |
| `intrusion:trap-paths` | List the trap paths, or add and remove your own |
| `intrusion:simulate` | Show what a check would report and do for a synthetic attack |
| `intrusion:user` | Show and lift what intrusion detection applies to an account |
| `intrusion:decoys:list` | List the decoy credentials and when they were last used |
| `intrusion:decoys:create` | Create a decoy app password or token; the secret is shown once |
| `intrusion:decoys:delete` | Delete a decoy credential |
| `intrusion:payload:test` | Show how the injection probe check sees a URL or a parameter |
| `intrusion:approvals:list` | List requests waiting for an administrator's approval |
| `intrusion:approvals:decide` | Approve or reject such a request |
| `intrusion:report` | Write the incident report of an account or an address |
| `intrusion:users:no-confirmation` | List active accounts with neither a second factor nor an email address |
| `intrusion:credentials:stale` | List the app passwords and remembered browsers nobody used for 90 days (`--days`, `--user`), and remove them with `--revoke` |

</details>

**On a phone, too.** The admin page works on small screens.

<img src="screenshots/overview-mobile.png" alt="The Intrusion detection overview on a phone: the status with its shield, the four numbers of the last 24 hours and the item that needs attention." width="300">

## 🔒 Privacy by design

- **Nothing leaves your server by default.** The app makes no outgoing connections unless you switch on a blocklist or the breached-password check. Downloading a list sends no data about your server or your users.
- **The breach check uses k-anonymity.** Only the first 5 characters of the password's SHA-1 hash go to the Have I Been Pwned range API, with padding, and the comparison happens on your server. It only checks logins through the login form, and it is off until you switch it on.
- **Secrets are never stored.** Passwords and account names in failed attempts, decoy secrets, email codes, lock links and remembered-device cookies are kept only as keyed fingerprints or hashes.
- **Everything has an expiry.** Failed attempts are kept 1 hour, successful logins 24 hours, detections, login history and security changes 90 days (configurable from 7 to 730), remembered devices 180 days after last use. A background job deletes them on time. Deleting an account deletes or anonymises its data.
- **The admin page lists all of it.** Settings → Data and privacy shows every kind of data the app keeps, why, for how long and who sees it. IP addresses are stored as they are, because the admin needs them to recognise and lift blocks.
- **Removing the app removes its data.** `occ app:remove intrusion_detection` also deletes everything the app stored: its tables, settings, background jobs and notifications. Switching the app off, updating it or `occ app:remove --keep-data` deletes nothing, and neither does the Remove button of the app store, because Nextcloud runs no code of a switched-off app.
- **Users can take their data with them.** With the User migration app, a user's export contains their logins, remembered devices, trusted networks, security changes and security events.

<details>
<summary><strong>What Nextcloud keeps</strong> (screenshot)</summary>
<br>

<img src="screenshots/privacy.png" alt="The 'What Nextcloud keeps' table: failed logins and share accesses kept 1 hour, successful logins 24 hours, detections 90 days, blocks while active and then 30 days, marked addresses and accounts 1 day, each with what is stored and why." width="800">

</details>

## ⚡ Light on resources

Normal requests get only a few quick checks. The expensive work happens on failed logins, successful logins and in background jobs. The test suite holds these quick checks to budgets:

| What | Budget in the tests | Measured on a developer laptop |
|---|---|---|
| Address check with a memory cache, with 100,000 blocklist ranges loaded | under 20 µs per request | about 7 µs |
| Stolen-credential check with a memory cache | under 20 µs per request | about 11 µs |
| Injection pre-filter on 10,000 URLs built from Nextcloud's routes | under 5 µs per URL | about 2 µs |
| Address check without a memory cache (from the database) | under 2 ms per request | about 0.15 to 0.35 ms |

The memory-cache rows use an in-memory stand-in for the cache; a networked cache such as Redis adds its own round trip.

Under attack, the checks for one account attacked from many places and for credential stuffing cool down for 30 seconds once they have fired for an account or address. Within that time a further failed login is still recorded and counted for the detection, and only its own address is judged (and blocked, when it guessed enough), without counting the whole attack again. A distributed cache such as Redis shares the cool-down between all web servers; with APCu, each web server cools down on its own. With Redis, the app also counts failed logins per address, network, account and password in the cache, and counts them in the database only once that cheap upper bound can reach a limit. With one account attacked by a botnet, a failed login then costs 5 database queries instead of 22; during a slow attack spread over many addresses, 5 instead of 8.

Counters that an attack would update from every web server at once, the failed logins per account and day, the matches per blocklist and day and the hits of a detection (also those while a check cools down), are counted in the memory cache and written to the database every five minutes, one write per account, list or detection and minute. A failed login of an existing account then costs two queries less, and a new address that matches two blocklists four less. The account's own security page adds what still waits in the cache; the admin pages can be up to about seven minutes behind, and with a cache per web server (APCu) a server writes its counts with the first request after five minutes whose address it checks anew. If the memory cache is emptied or restarted, the counts not yet written are lost. Without a memory cache, every event is written at once.

A plain request in a new PHP process loads none of the checks and at most 45 of the app's classes. Measure your own server with `occ intrusion:benchmark`; with a memory cache, the app also samples 1 in 1,000 real requests and reports the cost in `occ intrusion:status` and the `intrusion_guard_seconds` metric.

## 🚀 Getting started

**You need Nextcloud 36** (in development) with the core changes this app hooks into. They are open as draft pull requests. Without them the app still runs, but the parts that need them do nothing; "Needs attention" on the Overview names what is missing.

| Pull request | What the app needs it for |
|---|---|
| [server#65735](https://github.com/nextcloud/server/pull/65735) | Request guards: blocks, blocklists, trap URLs and injection probes |
| [server#65736](https://github.com/nextcloud/server/pull/65736) | Noticing new app passwords |
| [server#65737](https://github.com/nextcloud/server/pull/65737) | Ending one session or app password through the public API (works without it, through a private class of the server) |
| [server#65738](https://github.com/nextcloud/server/pull/65738) | Share link attacks |
| [server#65739](https://github.com/nextcloud/server/pull/65739) | Password reset abuse |
| [server#65740](https://github.com/nextcloud/server/pull/65740) | Login request phishing |
| [server#65741](https://github.com/nextcloud/server/pull/65741) | Asking for the second factor to confirm a login |
| [server#65816](https://github.com/nextcloud/server/pull/65816) | Holding CalDAV and CardDAV requests of unconfirmed logins on the old addresses |
| [server#65817](https://github.com/nextcloud/server/pull/65817) | A new session id after a confirmed login (optional hardening) |
| [guests#1735](https://github.com/nextcloud/guests/pull/1735) | Only with the Guests app: guests can open the login confirmation page |


Install it from the app store: in Nextcloud under Apps → Security, or with
`php occ app:install intrusion_detection`. The app store package is signed and
holds only the files the app needs to run.

Until a release is on the app store, build the same package yourself, on a
machine with Node.js and npm, and unpack it into the apps folder:

```sh
git clone https://github.com/nextcloud/intrusion_detection.git
cd intrusion_detection
make build appstore
tar -xzf build/artifacts/intrusion_detection.tar.gz -C /path/to/nextcloud/apps
php /path/to/nextcloud/occ app:enable intrusion_detection
```

Don't run the app from a git checkout in the apps folder of a production
server: that puts `.git`, the sources, the tests and the build tools where
the web server can reach them.

<details>
<summary><strong>Updating an early test installation</strong></summary>
<br>

Until 23 October 2026 the app's first migration was rewritten in place, so older test installations can have outdated tables. Since then it stays as it is, and every change comes with a migration of its own.

Update the app and run `occ db:schema:check`. If it lists tables named `oc_ids_…`, start over; this deletes what the app recorded but keeps its settings, and learning mode starts again:

1. `occ app:disable intrusion_detection`
2. In the database, drop every table named `oc_ids_…` and run `DELETE FROM oc_migrations WHERE app = 'intrusion_detection';` (use your own table prefix if it is not `oc_`).
3. `occ config:app:delete intrusion_detection installed_version`
4. `occ app:enable intrusion_detection`
</details>

Then:

1. **Let it learn.** The app starts in learning mode for 7 days and records what it would have done. Look at the Overview now and then. To act at once, run `occ intrusion:learning --stop`. When learning ends, the Overview sums up the period, including whether it would have blocked any of your own people.
2. **Check "Needs attention" and "Tips"** on the Overview. They tell you, for example, about admins without a second factor, a missing memory cache or a reverse proxy that is not set up as a trusted proxy.
3. **Route the trap paths** on nginx or on Apache with PHP-FPM: Traps and lists → Trap paths shows which paths your web server answers itself, and the rule that hands them to Nextcloud.
4. **Pick a protection level** on the Protection tab, and switch on blocklists or the breached-password check if you want them.
5. **Optional:** set `intrusion_detection.export_dir` in `config.php` to feed your firewall, and set up the Webhooks app to forward events.

## Requirements

- **Nextcloud 36** with the core changes listed above.
- **A memory cache** (APCu, Redis or Memcached) is strongly recommended. Without one, every request asks the database whether its address is blocked, and the *Stolen app password or session* and *Directory scraping* checks cannot run.
- **Email** so that users can confirm logins with a code and receive notices, and admins get alert emails and the digest. Without email, admins still get notifications in Nextcloud.
- **Background jobs**, ideally with system cron: they clean up old data, end learning mode, sync blocklists, write the firewall export, watch `config.php` and send the digest.
- **Correct reverse proxy settings** (`trusted_proxies`) if Nextcloud runs behind one, so that the app sees your visitors' real addresses.

## Locked out?

Everything here works on the server, without the web interface. `occ` is never blocked.

- **"Access from your network is blocked until …"** (apps and scripts get "Access from your network is temporarily blocked"): lift the block with your address or with the reference on that page: `occ intrusion:bans:lift 203.0.113.150` or `occ intrusion:bans:lift K7Q2-MPXA`.
- **Without `occ`, or when the block comes back:** add `'intrusion_detection.disable_guards' => true,` to `config.php`. Every request then passes, also those of attackers. Lift the block and remove the line as soon as you are in.
- **"This login needs extra confirmation":** that switch does not help here, as the login checks stay on. Log in from another network, end the extra protection of the account with `occ intrusion:user <account> --end-protection`, or let another administrator approve the login.
- **Administrators may log in from trusted networks only:** turn the rule off with `occ config:app:set intrusion_detection admin_trusted_networks_only --value=false`.

[Locked out?](docs/locked-out.md) has every step, what the switch leaves on, and how to undo it.

## ❓ FAQ

<details>
<summary><strong>Will it lock out my users behind a NAT or an office network?</strong></summary>
<br>

It is built not to. An address from which at least 5 different people with accounts at least 3 days old logged in successfully in the last 24 hours is never blocked automatically; you are notified instead. You can change that number, put addresses on the brute-force allowlist, or set a check to Observe. Blocks expire on their own and can be lifted with the reference the user sees.
</details>

<details>
<summary><strong>I made administrators log in from trusted networks only and locked myself out. Now what?</strong></summary>
<br>

Log in from a trusted network, or turn the switch off on the server with `occ config:app:set intrusion_detection admin_trusted_networks_only --value=false`. `occ` is never asked for a confirmation. More under [Locked out?](#locked-out)
</details>

<details>
<summary><strong>Does it phone home?</strong></summary>
<br>

No. It only connects out when you switch on a blocklist (a plain download) or the breached-password check (k-anonymous: only the first 5 characters of a hash are sent).
</details>

<details>
<summary><strong>Does it replace fail2ban, CrowdSec or a web application firewall?</strong></summary>
<br>

No, it complements them. They block cheaply at the edge; this app sees accounts, passwords, second factors, share links and sessions, which they cannot. Its firewall export can feed fail2ban, nftables or ipset, so its blocks are enforced before requests reach PHP. It also builds on Nextcloud's own brute-force protection and warns you if that is switched off.
</details>

<details>
<summary><strong>We log in with SAML or OpenID Connect. Is it still useful?</strong></summary>
<br>

Yes. Most checks watch what reaches Nextcloud, not how people log in, so they work as usual: share link attacks, trap URLs, decoy app passwords, stolen app passwords and sessions, login request phishing, admin change alerts and blocklists. Only the password-guessing checks have less to do, because your identity provider checks the passwords.
</details>

<details>
<summary><strong>What does it cost per request?</strong></summary>
<br>

With a memory cache, a few microseconds; see [Light on resources](#-light-on-resources). Run `occ intrusion:benchmark` on your own server to see the numbers.
</details>

## Documentation

- [Locked out?](docs/locked-out.md): how an administrator gets back in with `occ` or `config.php`
- [Security policy](SECURITY.md): reporting, supported versions, dependency updates
- [Browser security](docs/browser-security.md)
- [Resource limits](docs/limits.md)
- [Functionality that needs care](docs/dangerous-functionality.md)
- [Who may do what](docs/authorization.md): access rules, approvals, four-eyes approval and tamper resistance
- [Keys and fingerprints](docs/keys.md): what is kept instead of secrets, and what changing the instance `secret` does
- [Cryptography and keys](docs/cryptography.md): every key, fingerprint and secret, and what changing the instance `secret` does to them
- [Logging](docs/logging.md): what goes to the audit log, `nextcloud.log`, `bans.log` and webhooks, and lock links in web server access logs
- [Blocklists and the firewall export](docs/blocklists.md): what you trust, list formats and limits, and where to put the export folder
- [Logins and their confirmation](docs/logins.md): which logins are confirmed, timers, limits, and lock links in access logs

## Contributing and security

- **Bugs and ideas:** please open an issue at [github.com/nextcloud/intrusion_detection/issues](https://github.com/nextcloud/intrusion_detection/issues). Pull requests are welcome; see the [Nextcloud contribution guidelines](https://github.com/nextcloud/.github/blob/master/CONTRIBUTING.md).
- **Security issues:** please do **not** open an issue. Report them through [HackerOne](https://hackerone.com/nextcloud), as described in [SECURITY.md](SECURITY.md).

Every pull request is checked by PHPUnit, vitest, ESLint, Psalm, the Nextcloud coding standard and a few browser tests. To run the PHP tools and the browser tests from a server checkout, in `apps/intrusion_detection`:

```sh
composer install --working-dir=vendor-bin/psalm && vendor-bin/psalm/vendor/bin/psalm
composer install --working-dir=vendor-bin/cs-fixer && vendor-bin/cs-fixer/vendor/bin/php-cs-fixer fix
npx playwright install chromium && npm run test:e2e
```

The browser tests need a test server you can throw away; [`tests/e2e/prepare.sh`](tests/e2e/prepare.sh) says how to set it up.

## License

Intrusion detection is free software under the [GNU Affero General Public License v3.0 or later](https://www.gnu.org/licenses/agpl-3.0.html). The people, addresses and domains in the screenshots are fictional; the addresses come from the ranges reserved for documentation.
