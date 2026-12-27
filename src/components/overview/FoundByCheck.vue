<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { computed, inject } from 'vue'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import { state } from '../../store.ts'
import { checkIcon } from '../../utils/checkIcons.ts'
import { APP_ID, formatNumber } from '../../utils/format.ts'
import { n, t } from '../../utils/l10n.ts'

/** The checks that found the most; more would only repeat the Protection tab */
const MAX = 5

const checks = computed(() => state.checks
	.filter((check) => check.stats.detections > 0)
	.sort((a, b) => b.stats.detections - a.stats.detections)
	.slice(0, MAX))
/** Lists the detections of a check, also when the page is at that link already */
const showTab = inject<(link: string) => void>('ids-show-tab', () => undefined)
const most = computed(() => checks.value[0]?.stats.detections ?? 1)
</script>

<template>
	<p v-if="checks.length === 0" :class="$style.none">
		{{ t(APP_ID, 'No check found anything.') }}
	</p>
	<ul v-else :class="$style.found" data-test="found-by-check">
		<li v-for="check in checks" :key="check.id">
			<a
				:class="$style.item"
				:href="`#detections/${check.id}`"
				:title="t(APP_ID, 'Show the detections of this check')"
				@click.prevent="showTab(`detections/${check.id}`)">
				<NcIconSvgWrapper
					inline
					:class="$style.item__icon"
					:path="checkIcon(check.id)"
					:size="20" />
				<span :class="$style.item__name">{{ check.texts.name }}</span>
				<span :class="$style.item__count">
					<span aria-hidden="true">{{ formatNumber(check.stats.detections) }}</span>
					<span class="hidden-visually">{{ n(APP_ID, '%n detection', '%n detections', check.stats.detections) }}</span>
				</span>
				<span :class="$style.item__track" aria-hidden="true">
					<span :class="$style.item__bar" :style="{ width: `${Math.max(2, check.stats.detections / most * 100)}%` }" />
				</span>
			</a>
		</li>
	</ul>
</template>

<style module>
.none {
	composes: muted from '../../styles/shared.module.css';
	margin: 0;
}

.found {
	composes: plainList from '../../styles/shared.module.css';
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-1);
}

.item {
	display: grid;
	grid-template-columns: 20px minmax(0, 1fr) auto;
	align-items: center;
	gap: var(--ids-space-1) var(--ids-space-3);
	padding: var(--ids-space-2);
	border-radius: var(--border-radius-element);
	color: var(--color-main-text);
}

.item:hover {
	background-color: var(--color-background-hover);
}

.item:focus-visible {
	outline: var(--ids-focus-ring);
	outline-offset: -2px;
}

.item__icon {
	color: var(--color-text-maxcontrast);
}

.item__name {
	overflow: hidden;
	text-overflow: ellipsis;
	white-space: nowrap;
}

.item__count {
	font-weight: 600;
	font-variant-numeric: tabular-nums;
}

.item__track {
	grid-column: 2 / -1;
	height: 6px;
	border-radius: 3px;
	background-color: var(--color-background-dark);
}

.item__bar {
	display: block;
	height: 100%;
	border-radius: 3px;
	background-color: var(--color-primary-element);
}
</style>
