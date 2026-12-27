<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { ConfirmationOverview } from '../../types.ts'

import { computed } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import ShowMore from '../common/ShowMore.vue'
import TimeStamp from '../common/TimeStamp.vue'
import { useAction } from '../../composables/useAction.ts'
import { saveSettings, state } from '../../store.ts'
import { APP_ID, formatNumber } from '../../utils/format.ts'
import { n, t } from '../../utils/l10n.ts'

const props = defineProps<{
	/** The networks administrators used app passwords from that are not known */
	uses: ConfirmationOverview['adminAppPasswords']
	/** Whether app passwords are refused there */
	refused: boolean
}>()

const TRUSTED_NETWORKS = 'risky_network_office_networks'

const { busy, run } = useAction()

const trusted = computed(() => {
	const value = state.settings.find((s) => s.name === TRUSTED_NETWORKS)?.value
	return Array.isArray(value) ? value : []
})
/** Without those trusted since the list was loaded */
const shown = computed(() => props.uses.filter((use) => !trusted.value.includes(use.network)))

/**
 * Add a network to the trusted networks.
 *
 * @param network - The network
 */
function trust(network: string) {
	run(network, () => saveSettings({ [TRUSTED_NETWORKS]: [...trusted.value, network] }), {
		done: t(APP_ID, 'Saved'),
		fallback: t(APP_ID, 'The change could not be saved. Please try again.'),
	})
}
</script>

<template>
	<ShowMore
		v-if="shown.length > 0"
		:label="refused
			? t(APP_ID, 'Networks where app passwords of administrators are refused')
			: t(APP_ID, 'Networks where app passwords of administrators would be refused')"
		:note="formatNumber(shown.length)"
		data-test="app-password-networks">
		<p :class="$style.text">
			{{ n(
				APP_ID,
				'Administrators used app passwords from this network in the last 30 days, and it is not a known one. Trust it if it is yours.',
				'Administrators used app passwords from these networks in the last 30 days, and they are not known ones. Trust those that are yours.',
				shown.length,
			) }}
		</p>
		<ul :class="$style.list">
			<li v-for="use in shown" :key="use.uid + use.network" :class="$style.item">
				<span :class="$style.item__network">{{ use.network }}</span>
				<span :class="$style.item__meta">{{ use.displayName }} · <TimeStamp :timestamp="use.lastUsedAt" /></span>
				<NcButton
					variant="tertiary"
					size="small"
					:disabled="busy !== null"
					:aria-label="t(APP_ID, 'Trust the network {network}', { network: use.network })"
					@click="trust(use.network)">
					{{ t(APP_ID, 'Trust') }}
				</NcButton>
			</li>
		</ul>
	</ShowMore>
</template>

<style module>
.text {
	composes: muted from '../../styles/shared.module.css';
	margin: 0;
}

.list {
	display: flex;
	flex-direction: column;
	margin: 0;
	padding: 0;
	list-style: none;
}

.item {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: var(--ids-space-1) var(--ids-space-3);
	padding-block: var(--ids-space-1);
}

.item__network {
	min-width: 11em;
	font-variant-numeric: tabular-nums;
	overflow-wrap: anywhere;
}

.item__meta {
	composes: muted from '../../styles/shared.module.css';
	flex: 1 1 auto;
}

.item > button {
	margin-inline-start: auto;
}
</style>
