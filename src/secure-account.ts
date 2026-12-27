/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { createApp } from 'vue'
import SecureAccount from './views/SecureAccount.vue'
import { loadLater } from './services/loadLater.ts'

import 'vite/modulepreload-polyfill'
import './styles/tokens.css'

createApp(SecureAccount).mount('#intrusion_detection-secure-account')
loadLater()
