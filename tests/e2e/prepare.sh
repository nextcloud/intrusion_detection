#!/bin/sh
# SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Prepares a test server for the browser tests. Only for an instance you can
# throw away: it ends learning mode, trusts the X-Forwarded-For header of
# requests from this machine (so that a test can come from another address) and
# sends all emails to the test's own mailbox.
#
#   tests/e2e/prepare.sh && E2E_BASE_URL=http://127.0.0.1:8080 npm run test:e2e
#
# The administrator is E2E_ADMIN / E2E_ADMIN_PASSWORD (admin / admin).
# The server needs more than one worker, e.g. PHP_CLI_SERVER_WORKERS=4 php -S ...

set -eu

occ="$(dirname "$0")/../../../../occ"

php "$occ" config:system:set trusted_proxies 0 --value=127.0.0.1
php "$occ" config:system:set mail_smtpmode --value=smtp
php "$occ" config:system:set mail_smtphost --value=127.0.0.1
php "$occ" config:system:set mail_smtpport --type=integer --value="${E2E_SMTP_PORT:-2525}"
php "$occ" config:system:set mail_from_address --value=nextcloud
php "$occ" config:system:set mail_domain --value=example.org
php "$occ" intrusion:learning --stop
