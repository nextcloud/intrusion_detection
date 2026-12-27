<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { Status } from '../types.ts'

import { mdiAccountMultipleOutline, mdiCancel, mdiRadar, mdiShieldLockOutline } from '@mdi/js'
import { computed, useId } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import NcLoadingIcon from '@nextcloud/vue/components/NcLoadingIcon'
import IconTile from './common/IconTile.vue'
import { useAction } from '../composables/useAction.ts'
import { changeLearning, saveSettings, state } from '../store.ts'
import { APP_ID, formatNumber } from '../utils/format.ts'
import { n, t } from '../utils/l10n.ts'

const props = defineProps<{
	status: Status
}>()

const id = useId()
const { busy, run } = useAction()

/** How many checks protect, observe or are off */
const checksLine = computed(() => {
	const { checks } = props.status
	if (checks.protect + checks.observe + checks.off === 0) {
		return t(APP_ID, 'Blocks you add by hand are enforced. No checks are installed yet.')
	}
	return t(APP_ID, '{protecting}, {observing}, {off}.', {
		protecting: n(APP_ID, '%n check protects', '%n checks protect', checks.protect),
		observing: n(APP_ID, '%n observes', '%n observe', checks.observe),
		off: n(APP_ID, '%n is off', '%n are off', checks.off),
	})
})

const figures = computed(() => {
	const last = props.status.last24h
	const learning = props.status.state === 'learning'
	return [
		learning
			? { id: 'would', icon: mdiCancel, value: formatNumber(last.wouldHaveBlocked), label: t(APP_ID, 'addresses it would have blocked') }
			: { id: 'blocked', icon: mdiCancel, value: formatNumber(last.blockedAddresses), label: t(APP_ID, 'addresses blocked') },
		{
			id: 'detections',
			icon: mdiRadar,
			value: formatNumber(last.detections),
			label: n(APP_ID, 'detection', 'detections', last.detections),
			detail: last.observed > 0 ? n(APP_ID, '{count} only observed', '{count} only observed', last.observed, { count: formatNumber(last.observed) }) : undefined,
		},
		{ id: 'accounts', icon: mdiAccountMultipleOutline, value: formatNumber(last.accounts), label: n(APP_ID, 'account targeted', 'accounts targeted', last.accounts) },
		{ id: 'bans', icon: mdiShieldLockOutline, value: formatNumber(props.status.activeBans), label: n(APP_ID, 'block active now', 'blocks active now', props.status.activeBans) },
	]
})

/**
 * Run an action of the banner.
 *
 * @param id - Which action, for the loading state
 * @param action - The change
 * @param done - The message when it worked
 */
function act(id: string, action: () => Promise<void>, done: string) {
	run(id, action, { done, toast: true, fallback: t(APP_ID, 'That did not work. Please reload the page and try again.') })
}

const startProtecting = () => act('protect', () => changeLearning('stop'), t(APP_ID, 'Protection is active. Checks set to Protect act from now on.'))
const observeLonger = () => act('extend', () => changeLearning('extend', 7), t(APP_ID, 'Learning mode was extended by 7 days.'))
const turnOn = () => act('on', () => saveSettings({ protection_enabled: true }), t(APP_ID, 'Intrusion detection is on.'))
</script>

<template>
	<section :class="$style.banner" :aria-labelledby="`${id}-heading`" data-test="status-summary">
		<div :class="$style.banner__head">
			<div>
				<h3 :id="`${id}-heading`" :class="$style.banner__heading">
					{{ t(APP_ID, 'Last 24 hours') }}
				</h3>
				<p v-if="!state.readOnly" :class="$style.banner__muted">
					{{ checksLine }}
				</p>
			</div>
			<div v-if="!state.readOnly" :class="$style.banner__actions">
				<template v-if="status.state === 'learning'">
					<NcButton variant="primary" :disabled="busy !== null" @click="startProtecting">
						<template v-if="busy === 'protect'" #icon>
							<NcLoadingIcon />
						</template>
						{{ t(APP_ID, 'Start protecting now') }}
					</NcButton>
					<NcButton variant="secondary" :disabled="busy !== null" @click="observeLonger">
						<template v-if="busy === 'extend'" #icon>
							<NcLoadingIcon />
						</template>
						{{ t(APP_ID, 'Observe 7 more days') }}
					</NcButton>
				</template>
				<NcButton
					v-else-if="status.state === 'off'"
					variant="primary"
					:disabled="busy !== null"
					@click="turnOn">
					<template v-if="busy === 'on'" #icon>
						<NcLoadingIcon />
					</template>
					{{ t(APP_ID, 'Turn on') }}
				</NcButton>
			</div>
		</div>

		<dl :class="$style.figures" data-test="status-figures">
			<div v-for="figure in figures" :key="figure.id" :class="$style.figure">
				<IconTile :class="$style.figure__icon" :path="figure.icon" />
				<dt :class="$style.figure__label">
					{{ figure.label }}
				</dt>
				<dd :class="$style.figure__value">
					{{ figure.value }}
				</dd>
				<dd v-if="figure.detail" :class="$style.figure__detail">
					{{ figure.detail }}
				</dd>
			</div>
		</dl>
	</section>
</template>

<style module>
.banner {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-3);
}

.banner__head {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	justify-content: space-between;
	gap: var(--ids-space-3);
}

.banner__heading {
	margin: 0;
	font-size: 1.15em;
	font-weight: 700;
}

.banner__actions {
	display: flex;
	flex-wrap: wrap;
	gap: var(--ids-space-2);
}

.banner__muted {
	composes: muted from '../styles/shared.module.css';
	margin: 0;
}

.figures {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
	gap: var(--ids-space-4);
	margin: 0;
}

.figure {
	composes: card from '../styles/shared.module.css';
	display: grid;
	grid-template-columns: auto minmax(0, 1fr);
	grid-template-rows: auto auto 1fr;
	align-items: center;
	gap: 0 var(--ids-space-3);
	min-width: 0;
	padding: var(--ids-space-4);
}

.figure dd,
.figure dt {
	grid-column: 2;
	margin: 0;
	padding: 0;
	text-align: start;
}

.figure__icon {
	grid-row: 1 / span 2;
	grid-column: 1;
}

.figure .figure__value {
	grid-row: 1;
	font-size: 1.6em;
	font-weight: 700;
	line-height: 1.2;
	font-variant-numeric: tabular-nums;
}

.figure .figure__label {
	color: var(--color-text-maxcontrast);
	grid-row: 2;
	font-size: 0.92em;
	line-height: 1.35;
	overflow-wrap: anywhere;
}

.figure .figure__detail {
	color: var(--color-text-maxcontrast);
	grid-row: 3;
	font-size: 0.85em;
}

@media (max-width: 600px) {
	.figures {
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: var(--ids-space-2);
	}

	.figure {
		grid-template-columns: minmax(0, 1fr);
		padding: var(--ids-space-3);
	}

	.figure dd,
	.figure dt {
		grid-column: 1;
	}

	.figure__icon {
		display: none;
	}
}
</style>
