<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { KnownDevice } from '../types.ts'

import { mdiCellphone, mdiCheckCircleOutline, mdiDeleteOutline, mdiDevices, mdiLaptop, mdiMonitor } from '@mdi/js'
import { computed } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import NcLoadingIcon from '@nextcloud/vue/components/NcLoadingIcon'
import SectionCard from '../../components/common/SectionCard.vue'
import StateBadge from '../../components/common/StateBadge.vue'
import TimeStamp from '../../components/common/TimeStamp.vue'
import TranslatedText from '../../components/common/TranslatedText.vue'
import LoadError from './LoadError.vue'
import SkeletonRows from './SkeletonRows.vue'
import { useAction } from '../../composables/useAction.ts'
import { APP_ID } from '../../utils/format.ts'
import { t } from '../../utils/l10n.ts'
import { forgetDevice, personal, useKnownDevices } from '../store.ts'
import { date } from '../time.ts'

const { data: devices, error, reload: load } = useKnownDevices({ failure: () => t(APP_ID, 'Your remembered devices could not be loaded. Please try again.') })
const { busy, run } = useAction()
const timeZone = computed(() => personal.overview?.timezone)
/** Shown while loading, and while there is a device or an error */
const shown = computed(() => devices.value === null || devices.value.length > 0 || error.value !== null)

/**
 * @param device - The device
 */
function iconOf(device: KnownDevice): string {
	if (device.platform === 'android' || device.platform === 'ios') {
		return mdiCellphone
	}
	return device.platform === 'other' ? mdiMonitor : mdiLaptop
}

/**
 * Forget one device.
 *
 * @param device - The device
 */
function remove(device: KnownDevice) {
	run(device.id, () => forgetDevice(device.id), {
		done: t(APP_ID, '{device} is no longer remembered.', { device: device.label }),
		toast: true,
		fallback: t(APP_ID, 'The device could not be removed. Please try again.'),
	})
}
</script>

<template>
	<SectionCard
		v-if="shown"
		:heading="t(APP_ID, 'Remembered devices')"
		:icon="mdiDevices"
		level="h4"
		data-test="known-devices">
		<template #description>
			{{ t(APP_ID, 'Browsers you chose to remember after confirming a login. Logins from them are not asked again, unless your password itself is at risk.') }}
		</template>

		<LoadError v-if="error" :text="error" @retry="load" />
		<SkeletonRows v-else-if="devices === null" :rows="2" />
		<ul v-else :class="$style.list">
			<li
				v-for="device in devices"
				:key="device.id"
				:class="$style.device"
				:data-test="`device-${device.id}`">
				<span :class="$style.device__icon" aria-hidden="true">
					<NcIconSvgWrapper :path="iconOf(device)" :size="20" />
				</span>
				<div :class="$style.device__main">
					<p :class="$style.device__title">
						<span :class="$style.device__label">{{ device.label }}</span>
						<StateBadge v-if="device.current" type="active" :icon="mdiCheckCircleOutline">
							{{ t(APP_ID, 'This browser') }}
						</StateBadge>
					</p>
					<p :class="$style.device__meta">
						{{ t(APP_ID, 'First used {date}', { date: date(device.createdAt, timeZone) }) }}
					</p>
					<p :class="$style.device__meta">
						<TranslatedText :text="t(APP_ID, 'Last used {time}')">
							<template #time>
								<TimeStamp :timestamp="device.lastSeenAt" :timeZone="timeZone" />
							</template>
						</TranslatedText>
					</p>
				</div>
				<NcButton
					variant="tertiary"
					:aria-label="t(APP_ID, 'Remove {device}', { device: device.label })"
					:title="t(APP_ID, 'Remove')"
					:disabled="busy !== null"
					data-test="remove-device"
					@click="remove(device)">
					<template #icon>
						<NcLoadingIcon v-if="busy === device.id" :size="20" />
						<NcIconSvgWrapper v-else :path="mdiDeleteOutline" />
					</template>
				</NcButton>
			</li>
		</ul>
	</SectionCard>
</template>

<style module>
.list {
	composes: plainList from '../../styles/shared.module.css';
	display: flex;
	flex-direction: column;
}

.device {
	display: flex;
	align-items: flex-start;
	gap: var(--ids-space-3);
	padding-block: var(--ids-space-3);
	border-block-start: 1px solid var(--color-border);
}

.device:first-child {
	padding-block-start: 0;
	border-block-start: none;
}

.device__icon {
	composes: muted from '../../styles/shared.module.css';
	display: inline-flex;
	flex: 0 0 auto;
	align-items: center;
	justify-content: center;
	width: 36px;
	height: 36px;
	border-radius: 50%;
	background-color: var(--color-background-dark);
}

.device__main {
	display: flex;
	flex: 1 1 auto;
	flex-direction: column;
	gap: var(--ids-space-half);
	min-width: 0;
}

.device__title {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: var(--ids-space-2);
	margin: 0;
}

.device__label {
	font-weight: 600;
}

.device__meta {
	composes: muted from '../../styles/shared.module.css';
	margin: 0;
	font-size: 0.92em;
	line-height: 1.5;
}
</style>
