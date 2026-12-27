<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { Ban, Detection } from '../../types.ts'

import { mdiChevronDown } from '@mdi/js'
import { computed, ref, useId, watch } from 'vue'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import IconTile from '../common/IconTile.vue'
import OutcomeBadge from '../common/OutcomeBadge.vue'
import SeverityPill from '../common/SeverityPill.vue'
import TimeStamp from '../common/TimeStamp.vue'
import DetectionRow from './DetectionRow.vue'
import { checkIcon, severityTone } from '../../utils/checkIcons.ts'
import { detectionSubject, severityFact } from '../../utils/facts.ts'
import { APP_ID, formatNumber } from '../../utils/format.ts'
import { commonSummary, groupSpan, highestSeverity } from '../../utils/groups.ts'
import { n, t } from '../../utils/l10n.ts'

const props = defineProps<{
	/** Detections that read the same, newest first */
	detections: Detection[]
	/** A detection to open, e.g. from a link */
	openId?: string | null
}>()

const emit = defineEmits<{
	lift: [ban: Ban]
}>()

const id = useId()
const contains = (detectionId: string | null | undefined) => typeof detectionId === 'string' && props.detections.some((d) => d.id === detectionId)
const expanded = ref(contains(props.openId))
watch(() => props.openId, (openId) => {
	if (contains(openId)) {
		expanded.value = true
	}
})

const first = computed(() => props.detections[0]!)
const shared = computed(() => commonSummary(props.detections))
/** The sentence every detection of the group shares, else "17 × Admin change alerts" */
const title = computed(() => shared.value
	?? t(APP_ID, '{count} × {check}', { count: formatNumber(props.detections.length), check: first.value.checkName }))
const severity = computed(() => highestSeverity(props.detections))
/** What the title does not say: the address and the account, how often, and in what time */
const facts = computed(() => [
	...severityFact(severity.value),
	...detectionSubject(first.value, title.value),
	...(shared.value ? [n(APP_ID, '%n time', '%n times', props.detections.length)] : []),
	groupSpan(props.detections),
])
</script>

<template>
	<li :class="[$style.group, { [$style.group_expanded]: expanded }]" data-test="detection-group">
		<button
			type="button"
			:class="$style.group__summary"
			:aria-expanded="expanded ? 'true' : 'false'"
			:aria-controls="`${id}-items`"
			@click="expanded = !expanded">
			<IconTile :path="checkIcon(first.checkId)" :tone="severityTone(severity)" />
			<span :class="$style.group__main">
				<span :class="$style.group__title" data-test="detection-summary">{{ title }}</span>
				<span :class="$style.group__facts">
					<span v-for="fact in facts" :key="fact">{{ fact }}</span>
				</span>
			</span>
			<!-- What was done is in the sentence; that nothing was done is worth a mark -->
			<OutcomeBadge v-if="first.outcome === 'observed'" :class="$style.group__outcome" :outcome="first.outcome" />
			<SeverityPill v-if="severityTone(severity) !== 'neutral'" :class="$style.group__severity" :severity="severity" />
			<TimeStamp :class="$style.group__time" :timestamp="first.lastSeenAt" short />
			<NcIconSvgWrapper
				inline
				:class="$style.group__chevron"
				:path="mdiChevronDown"
				:size="20" />
		</button>
		<ul v-if="expanded" :id="`${id}-items`" :class="$style.group__items">
			<DetectionRow
				v-for="detection in detections"
				:key="detection.id"
				:detection="detection"
				:open="openId === detection.id"
				@lift="emit('lift', $event)" />
		</ul>
	</li>
</template>

<style module>
.group {
	border-bottom: 1px solid var(--color-border);
}

.group:last-child {
	border-bottom: none;
}

.group button.group__summary {
	display: grid;
	grid-template-columns: 36px minmax(0, 1fr) auto auto 7em 20px;
	grid-template-areas: "icon main outcome severity time chevron";
	align-items: center;
	gap: var(--ids-space-3);
	width: 100%;
	min-height: 60px;
	margin: 0;
	padding: var(--ids-space-2) var(--ids-space-3);
	border: none;
	border-radius: var(--border-radius-element);
	background: transparent;
	color: var(--color-main-text);
	font-weight: normal;
	text-align: start;
	cursor: pointer;
}

.group button.group__summary:hover {
	background-color: var(--color-background-hover);
}

.group button.group__summary:focus-visible {
	outline: var(--ids-focus-ring);
	outline-offset: -2px;
}

.group__summary > :first-child {
	grid-area: icon;
}

.group__severity {
	grid-area: severity;
	justify-self: end;
}

.group__main {
	grid-area: main;
	display: flex;
	flex-direction: column;
	min-width: 0;
}

.group__title {
	font-weight: 500;
	overflow-wrap: anywhere;
}

.group__facts {
	composes: muted from '../../styles/shared.module.css';
	display: flex;
	flex-wrap: wrap;
	gap: 0 var(--ids-space-3);
	font-size: 0.9em;
}

.group__outcome {
	grid-area: outcome;
	justify-self: end;
}

.group__time {
	grid-area: time;
	justify-self: end;
	color: var(--color-text-maxcontrast);
	font-size: 0.9em;
	white-space: nowrap;
}

.group .group__chevron {
	grid-area: chevron;
	color: var(--color-text-maxcontrast);
	transition: transform 180ms ease;
}

.group_expanded .group__chevron {
	transform: rotate(180deg);
}

.group__items {
	margin: 0 0 var(--ids-space-2);
	margin-inline-start: var(--ids-space-6);
	padding: 0;
	border-inline-start: 2px solid var(--color-border);
	list-style: none;
}

@media (max-width: 600px) {
	.group button.group__summary {
		grid-template-columns: 36px minmax(0, 1fr) auto auto 20px;
		grid-template-areas:
			"icon time outcome severity chevron"
			"icon main main main main";
		align-items: start;
		gap: var(--ids-space-half) var(--ids-space-3);
		padding-inline: 0;
	}

	.group .group__time {
		justify-self: start;
	}

	.group__items {
		margin-inline-start: var(--ids-space-2);
	}
}

@media (prefers-reduced-motion: reduce) {
	.group .group__chevron {
		transition: none;
	}
}
</style>
