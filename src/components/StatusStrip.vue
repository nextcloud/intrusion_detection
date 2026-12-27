<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { Status } from '../types.ts'

import { mdiAlertOutline } from '@mdi/js'
import { getCanonicalLocale } from '@nextcloud/l10n'
import { computed } from 'vue'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import { APP_ID } from '../utils/format.ts'
import { n, t } from '../utils/l10n.ts'

const props = defineProps<{
	status: Status
	/** Logins that wait for this administrator's approval */
	waiting?: number
	/** On the Overview, which lists it already */
	hideAttention?: boolean
}>()

const emit = defineEmits<{
	/** The admin wants to see what needs attention */
	attention: []
}>()

const sentence = computed(() => {
	switch (props.status.state) {
		case 'learning': {
			const until = new Date(props.status.learning.until * 1000).toLocaleDateString(getCanonicalLocale(), { weekday: 'long', day: 'numeric', month: 'long' })
			return t(APP_ID, 'Learning until {date}: checks only record what they would do.', { date: until })
		}
		case 'off':
			return t(APP_ID, 'Off: nothing is checked and nobody is blocked.')
		default:
			return t(APP_ID, 'Protecting this server.')
	}
})

const attention = computed(() => props.status.problems.filter((problem) => problem.level !== 'info').length + (props.waiting ?? 0))
</script>

<template>
	<div
		:class="$style.strip"
		role="status"
		data-test="status-strip">
		<span :class="$style.strip__sentence">{{ sentence }}</span>
		<button
			v-if="attention > 0 && !hideAttention"
			type="button"
			:class="$style.strip__link"
			@click="emit('attention')">
			<NcIconSvgWrapper inline :path="mdiAlertOutline" :size="18" />
			{{ n(APP_ID, '%n thing needs attention', '%n things need attention', attention) }}
		</button>
	</div>
</template>

<style module>
.strip {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: 0 var(--ids-space-2);
	/* As high as with the link, so the page does not move between tabs */
	min-height: calc(var(--default-clickable-area) - var(--ids-space-2));
}

.strip__sentence {
	min-width: 0;
	color: var(--color-text-maxcontrast);
}

.strip button.strip__link {
	display: inline-flex;
	align-items: center;
	gap: var(--ids-space-1);
	min-height: calc(var(--default-clickable-area) - var(--ids-space-2));
	margin: 0;
	padding-inline: var(--ids-space-2);
	border: none;
	border-radius: var(--border-radius-element);
	background: transparent;
	color: var(--color-warning-text);
	font-weight: 600;
	cursor: pointer;
}

.strip button.strip__link:hover {
	background-color: var(--color-background-hover);
}

.strip button.strip__link:focus-visible {
	outline: var(--ids-focus-ring);
	outline-offset: 2px;
}
</style>
