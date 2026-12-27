/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { createApp } from 'vue'
import AdminSettings from './views/AdminSettings.vue'
import { loadLater } from './services/loadLater.ts'

import 'vite/modulepreload-polyfill'
import './styles/tokens.css'

createApp(AdminSettings).mount('#intrusion_detection-admin-settings')
loadLater()
