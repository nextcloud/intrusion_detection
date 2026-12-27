/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// The toasts alone: an import() of the package itself would bring all of it
export { showError, showSuccess, showWarning } from '@nextcloud/dialogs'
