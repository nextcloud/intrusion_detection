/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { createApp } from 'vue'
import PersonalSettings from './views/PersonalSettings.vue'
import { initPersonalState } from './personal/store.ts'
import { loadLater } from './services/loadLater.ts'

import 'vite/modulepreload-polyfill'
import './styles/tokens.css'

initPersonalState()

createApp(PersonalSettings).mount('#intrusion-detection')
loadLater()
