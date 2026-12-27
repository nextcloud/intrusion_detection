<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Blocklists and the firewall export

## What you trust when you switch a list on

A list decides which addresses are refused (blocklists) or treated as hosting or Tor networks. Its integrity rests on two things:

- **https.** Lists are downloaded only from `https://` addresses, with the certificate checked against Nextcloud's CA bundle.
- **The publisher.** Whoever can change the file at its source changes what your server blocks. The built-in lists come from Spamhaus, FireHOL (through `raw.githubusercontent.com`, so a change of that GitHub repository reaches you), Amazon Web Services, Google Cloud, Oracle Cloud, DigitalOcean and the Tor Project. All of them are off until you switch them on.

What a bad list can do is limited: the worst case is that addresses are blocked that should not be. The app never blocks loopback, the server's own addresses or addresses on the brute-force allowlist, and it leaves out ranges that touch private or reserved address space. A list set to Observe only counts matches.

**Pin a list that rarely changes.** For your own lists you can give the SHA-256 the file must have, in the add dialog, in the list's details, or with `occ intrusion:blocklists:set <list> --sha256 <checksum>`. A file with another checksum is not used: the list keeps the version it had, and the admin page says why. A pinned list is downloaded in full every time, and you update the checksum when the list changes. Built-in lists change often and cannot be pinned.

## Your own lists

Formats a list may have:

- **Plain text:** one address or range per line (`192.0.2.0/24`, `2001:db8::/48`, or a single address); `#` and `;` start a comment.
- **Spamhaus DROP:** JSON lines with a `cidr` field.
- **Amazon Web Services** `ip-ranges.json`, **Google Cloud** `cloud.json`, **Oracle Cloud** `public_ip_ranges.json`.
- **Geofeed CSV** (RFC 8805), as DigitalOcean publishes it.

Limits for every list:

- at most 10 MB, counted after decompression; a larger download is stopped;
- at most 200,000 entries; parsing stops at the first one over;
- at most 1 % entries that are not address ranges;
- at least one range;
- at most 50 lists, the built-in ones included, downloaded every 6 hours by default (15 minutes to 7 days per list);
- at most 3 redirects, each to an `https://` address checked like the list's own; 10 seconds to connect, 60 seconds in all.

A list that fails any of these keeps the version it had.

## What a sync writes

Every download is parsed, sorted and merged into ranges that do not overlap. When these are the ranges in use, the sync succeeds without writing anything, also when the publisher sends neither an `ETag` nor a `Last-Modified` header: the cached answers for addresses stay valid. Only a list with other ranges is written as a new version, and every address is then looked up again. `occ intrusion:blocklists:sync <list> --force` writes the list again in any case. The rows of an old version are deleted a few minutes later, at most 1,000 per statement.

## Addresses the server may download from

The address of a list is checked when you save it, before every download and at every redirect: `https://` only, no user name or password in it, and a host that core's remote host check accepts, so not in the local network. Core also pins the resolved address of the host for the connection (DNS pinning), so a host name cannot point somewhere else between the check and the download.

Two core settings in `config.php` weaken this, and the app cannot tell:

- `allow_local_remote_servers => true` lets lists, like every other outgoing request of Nextcloud, point into the local network.
- `dns_pinning => false` leaves only the check of the host name, which a host whose DNS answer changes can get around.

## The firewall export folder

The export (`intrusion_detection.export_dir` in `config.php`) writes the active blocks and `bans.log` to a folder that your firewall reads. The app refuses a folder inside the data directory, inside the Nextcloud installation or an apps folder, a folder that contains the installation, and a world-writable one. It cannot know which other folders your web server serves: choose a folder outside every web root, for example `/var/lib/nextcloud-ids`, so that the list of blocked addresses is never public.

### In a cluster

The folder is on one server, but the background job runs on one server at a time: with several servers, each of them must write its own files. Run this from the cron of the web server user on every server, for example every five minutes like the background job:

```
*/5 * * * * php /var/www/nextcloud/occ intrusion:export:write --if-changed
```

It writes only when the blocks or the settings changed since the last write on that server, and prints nothing otherwise. Without `--if-changed` the files are written in any case. The background job keeps writing the files of the server it runs on; a single server needs nothing else.

What each server last wrote is kept separately. `occ intrusion:status` and the admin page list the servers once there is more than one, with the time of their last write, and say when the export did not run on a server for two hours. They learn about a server when the export runs there or when it handles a request that blocks an address. A server they have not heard of for two days leaves the list.

Servers are told apart by their host name. Containers often get a random one; then set a fixed name per server in its `config.php`:

```php
'intrusion_detection.export_node' => 'web1',
```

If several servers share one export folder, for example on a network file system, give all of them the same name.

**`bans.log` is different.** The other files are complete on every server that writes them. `bans.log` is appended to at once by the server that handled the request, so on each server it holds only the blocks and lifts of the requests that server handled, and a block and its lift can be in the logs of two servers. A block or lift from `occ`, or by a background job, is in the log of the server it ran on. `intrusion:export:write` does not add missing lines. So in a cluster, load `bans.nft`, `bans.ipset` or `bans.txt` into the firewall of each server, or let one fail2ban read the logs of all servers.
