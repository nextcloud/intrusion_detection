<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { Ban, ReviewState } from '../../types.ts'

import { mdiClose, mdiDownload, mdiFilterOutline, mdiShieldCheckOutline } from '@mdi/js'
import debounce from 'debounce'
import { computed, nextTick, onBeforeUnmount, ref, useId, useTemplateRef, watch } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import NcLoadingIcon from '@nextcloud/vue/components/NcLoadingIcon'
import NcNoteCard from '@nextcloud/vue/components/NcNoteCard'
import NcTextField from '@nextcloud/vue/components/NcTextField'
import EmptyNote from '../common/EmptyNote.vue'
import SelectField from '../common/SelectField.vue'
import SkeletonBlock from '../common/SkeletonBlock.vue'
import DetectionGroup from './DetectionGroup.vue'
import DetectionRow from './DetectionRow.vue'
import { useAction } from '../../composables/useAction.ts'
import { detectionFilters, filterDetections, openDetectionId, severityLabel, state } from '../../store.ts'
import { allDetections, showNewDetections, useDetectionList, useNewDetections } from '../../stores/overview.ts'
import { csvTime, downloadCsv } from '../../utils/csv.ts'
import { APP_ID, outcomeLabel, reviewLabel } from '../../utils/format.ts'
import { detectionDays, groupDetections } from '../../utils/groups.ts'
import { n, t } from '../../utils/l10n.ts'

const emit = defineEmits<{
	lift: [ban: Ban]
}>()

defineSlots<{
	/** Between the heading and the list */
	search?: () => unknown
}>()

const id = useId()
const list = useDetectionList({ failure: () => t(APP_ID, 'The detections could not be loaded. Please reload the page.') })
const detections = computed(() => list.data.value?.detections ?? [])
const hasMore = computed(() => list.data.value?.hasMore ?? false)
const more = useAction()
const download = useAction()

/** The CSV holds at most this many detections */
const CSV_MAX = 5000
const arrived = useNewDetections(() => list.data.value?.latest)
const arrivedCount = computed(() => arrived.data.value?.detections.length ?? 0)
const heading = useTemplateRef<HTMLElement>('heading')
const loading = computed(() => list.data.value === null && list.error.value === null)
const loadingMore = computed(() => more.busy.value !== null)
const error = computed(() => list.error.value ?? more.error.value)
const address = ref(detectionFilters.address)
const user = ref(detectionFilters.user)

const severityOptions = [
	{ value: '', label: () => t(APP_ID, 'Any severity') },
	{ value: 'medium,high,critical', label: () => t(APP_ID, 'Medium and above') },
	{ value: 'high,critical', label: () => t(APP_ID, 'High and above') },
	{ value: 'critical', label: () => t(APP_ID, 'Critical only') },
]

const reviewStates: ReviewState[] = ['open', 'reviewed', 'false_alarm']

const periodOptions = [
	{ value: '', label: () => t(APP_ID, 'Any time') },
	{ value: '1', label: () => t(APP_ID, 'Last 24 hours') },
	{ value: '7', label: () => t(APP_ID, 'Last 7 days') },
	{ value: '30', label: () => t(APP_ID, 'Last 30 days') },
]

/** Configurable checks plus any other check seen in the list, e.g. "Shared address not blocked" */
const checkOptions = computed(() => {
	const options = new Map(state.checks.map((check) => [check.id, check.texts.name]))
	for (const detection of detections.value) {
		if (!options.has(detection.checkId)) {
			options.set(detection.checkId, detection.checkName)
		}
	}
	if (detectionFilters.check !== '' && !options.has(detectionFilters.check)) {
		options.set(detectionFilters.check, detectionFilters.check)
	}
	return [...options.entries()].map(([value, label]) => ({ value, label })).sort((a, b) => a.label.localeCompare(b.label))
})

/** By day; runs of detections that read the same are folded into one row */
const days = computed(() => detectionDays(groupDetections(detections.value)))

const filterCount = computed(() => Object.values(detectionFilters).filter((value) => value !== '').length)
const filtered = computed(() => filterCount.value > 0)
/** The filters are out of the way until someone wants them, or a link sets one */
const filtersOpen = ref(filtered.value)
watch(filtered, (on) => {
	filtersOpen.value ||= on
})

/**
 * Append the next page.
 */
function loadMore() {
	more.run('more', list.loadMore, { fallback: t(APP_ID, 'More detections could not be loaded.'), inline: true })
}

/**
 * Show the detections that arrived. The link is gone then, so the focus
 * goes to the heading of the list.
 */
async function showArrived() {
	await showNewDetections()
	await nextTick()
	heading.value?.focus()
}

const applyTyped = debounce(() => {
	detectionFilters.address = address.value.trim()
	detectionFilters.user = user.value.trim()
}, 400)
watch([address, user], applyTyped)
onBeforeUnmount(() => applyTyped.clear())

watch(() => ({ ...detectionFilters }), () => {
	address.value = detectionFilters.address
	user.value = detectionFilters.user
	more.error.value = null
})

/**
 * Download the detections that match the filters.
 */
function downloadList() {
	download.run('download', async () => {
		const { detections: rows, cut } = await allDetections(CSV_MAX)
		downloadCsv('detections', [
			[t(APP_ID, 'First seen'), t(APP_ID, 'Last seen'), t(APP_ID, 'Severity'), t(APP_ID, 'Check'), t(APP_ID, 'What happened'), t(APP_ID, 'Outcome'), t(APP_ID, 'Address'), t(APP_ID, 'Account'), t(APP_ID, 'Failures'), t(APP_ID, 'Accounts tried'), t(APP_ID, 'Status'), t(APP_ID, 'Note'), t(APP_ID, 'Reviewed by'), t(APP_ID, 'Reviewed at')],
			...rows.map((row) => [
				csvTime(row.createdAt),
				csvTime(row.lastSeenAt),
				severityLabel(row.severity),
				row.checkName,
				row.summary,
				outcomeLabel(row.outcome),
				row.ip ?? '',
				row.uid ?? '',
				String(row.counts.failures ?? ''),
				String(row.counts.accounts ?? ''),
				reviewLabel((row.review?.state ?? 'open') as ReviewState),
				row.review?.note ?? '',
				row.review?.by ?? '',
				csvTime(row.review?.at ?? null),
			]),
		])
		return cut
	}, {
		done: (cut) => cut
			? n(APP_ID, 'The file has the latest %n detection. Use the filters to get the others.', 'The file has the latest %n detections. Use the filters to get the others.', CSV_MAX)
			: t(APP_ID, 'The detections were downloaded.'),
		toast: true,
		fallback: t(APP_ID, 'The detections could not be downloaded. Please try again.'),
	})
}

/** A detection opened from a link or the lookup that is not on the first page */
const pinned = computed(() => openDetectionId.value !== null && !detections.value.some((d) => d.id === openDetectionId.value) ? openDetectionId.value : null)
</script>

<template>
	<section :class="$style.detections" :aria-labelledby="`${id}-heading`">
		<header :class="$style.detections__head">
			<h3
				:id="`${id}-heading`"
				ref="heading"
				tabindex="-1"
				:class="$style.detections__heading">
				{{ t(APP_ID, 'Recent activity') }}
			</h3>
			<div :class="$style.detections__tools">
				<span v-if="!loading" :class="$style.detections__count" aria-live="polite">
					{{ detections.length === 0 ? '' : n(APP_ID, 'Showing %n detection', 'Showing %n detections', detections.length) }}
				</span>
				<NcButton
					variant="tertiary"
					size="small"
					:aria-expanded="filtersOpen ? 'true' : 'false'"
					:aria-controls="`${id}-filters`"
					data-test="filters-toggle"
					@click="filtersOpen = !filtersOpen">
					<template #icon>
						<NcIconSvgWrapper :path="mdiFilterOutline" :size="18" />
					</template>
					{{ filterCount > 0 ? t(APP_ID, 'Filter ({count})', { count: filterCount }) : t(APP_ID, 'Filter') }}
				</NcButton>
				<NcButton
					v-if="detections.length > 0"
					variant="tertiary"
					size="small"
					:disabled="download.busy.value !== null"
					data-test="detections-download"
					@click="downloadList">
					<template #icon>
						<NcLoadingIcon v-if="download.busy.value !== null" :size="18" />
						<NcIconSvgWrapper v-else :path="mdiDownload" :size="18" />
					</template>
					{{ t(APP_ID, 'Download as CSV') }}
				</NcButton>
			</div>
		</header>

		<slot name="search" />

		<div
			v-show="filtersOpen"
			:id="`${id}-filters`"
			:class="$style.filters"
			role="group"
			:aria-label="t(APP_ID, 'Filter detections')"
			data-test="detection-filters">
			<SelectField
				v-model="detectionFilters.check"
				:class="$style.filter"
				:label="t(APP_ID, 'Check')"
				:options="[{ value: '', label: t(APP_ID, 'All checks') }, ...checkOptions]" />
			<SelectField
				v-model="detectionFilters.severity"
				:class="$style.filter"
				:label="t(APP_ID, 'Severity')"
				:options="severityOptions.map((option) => ({ value: option.value, label: option.label() }))" />
			<SelectField
				v-model="detectionFilters.mode"
				:class="$style.filter"
				:label="t(APP_ID, 'Outcome')"
				:options="[{ value: '', label: t(APP_ID, 'All outcomes') }, { value: 'enforced', label: t(APP_ID, 'Acted on, notified or recorded') }, { value: 'observed', label: t(APP_ID, 'Observed') }]" />
			<SelectField
				v-model="detectionFilters.review"
				:class="$style.filter"
				:label="t(APP_ID, 'Status')"
				:options="[{ value: '', label: t(APP_ID, 'Any status') }, ...reviewStates.map((value) => ({ value, label: reviewLabel(value) }))]"
				data-test="filter-review" />
			<SelectField
				v-model="detectionFilters.days"
				:class="$style.filter"
				:label="t(APP_ID, 'Period')"
				:options="periodOptions.map((option) => ({ value: option.value, label: option.label() }))"
				data-test="filter-period" />
			<div :class="[$style.filter, $style.filter_text]">
				<label :for="`${id}-address`">{{ t(APP_ID, 'Address') }}</label>
				<NcTextField
					:id="`${id}-address`"
					v-model="address"
					labelOutside
					:placeholder="t(APP_ID, 'e.g. {example}', { example: '203.0.113.5' })"
					autocomplete="off"
					spellcheck="false" />
			</div>
			<div :class="[$style.filter, $style.filter_text]">
				<label :for="`${id}-user`">{{ t(APP_ID, 'Account') }}</label>
				<NcTextField
					:id="`${id}-user`"
					v-model="user"
					labelOutside
					:placeholder="t(APP_ID, 'e.g. {example}', { example: 'alice' })"
					autocomplete="off"
					spellcheck="false" />
			</div>
			<NcButton
				v-if="filtered"
				variant="tertiary"
				:class="$style.filters__clear"
				@click="filterDetections()">
				<template #icon>
					<NcIconSvgWrapper :path="mdiClose" />
				</template>
				{{ t(APP_ID, 'Clear filters') }}
			</NcButton>
		</div>

		<NcNoteCard v-if="error" type="error" :text="error" />

		<div role="status" :class="$style.detections__arrived">
			<NcButton
				v-if="arrivedCount > 0"
				variant="tertiary"
				size="small"
				data-test="new-detections"
				@click="showArrived">
				{{ arrived.data.value?.hasMore
					? n(APP_ID, 'More than %n new detection', 'More than %n new detections', arrivedCount)
					: n(APP_ID, '%n new detection', '%n new detections', arrivedCount) }}
			</NcButton>
		</div>

		<ul v-if="pinned !== null" :class="[$style.detections__list, $style.detections__list_pinned]" :aria-label="t(APP_ID, 'Opened detection')">
			<DetectionRow
				:key="pinned"
				:detectionId="pinned"
				open
				@lift="emit('lift', $event)" />
		</ul>

		<div v-if="loading" :class="$style.detections__skeleton" aria-busy="true">
			<SkeletonBlock v-for="i in 5" :key="i" height="44px" />
		</div>

		<EmptyNote
			v-else-if="detections.length === 0 && !error"
			:name="filtered ? t(APP_ID, 'No detections match these filters') : t(APP_ID, 'No attacks recorded')"
			:description="filtered ? t(APP_ID, 'Try fewer filters.') : t(APP_ID, 'When a check finds something, it is listed here with an explanation. Nextcloud is watching.')"
			:icon="mdiShieldCheckOutline" />

		<div v-else :class="$style.detections__days">
			<section v-for="(day, index) in days" :key="`${day.key}-${index}`" :aria-labelledby="`${id}-day-${index}`">
				<h4 :id="`${id}-day-${index}`" :class="$style.detections__day">
					{{ day.name }}
				</h4>
				<ul :class="$style.detections__list">
					<template v-for="entry in day.entries" :key="entry.key">
						<DetectionRow
							v-if="entry.type === 'single'"
							:detection="entry.detection"
							:open="openDetectionId === entry.detection.id"
							@lift="emit('lift', $event)" />
						<DetectionGroup
							v-else
							:detections="entry.detections"
							:openId="openDetectionId"
							@lift="emit('lift', $event)" />
					</template>
				</ul>
			</section>
		</div>

		<div v-if="!loading && hasMore" :class="$style.detections__more">
			<NcButton variant="secondary" :disabled="loadingMore" @click="loadMore">
				<template v-if="loadingMore" #icon>
					<NcLoadingIcon />
				</template>
				{{ t(APP_ID, 'Show more') }}
			</NcButton>
		</div>
	</section>
</template>

<style module>
.detections {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-4);
}

.detections__head {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	justify-content: space-between;
	gap: var(--ids-space-2);
}

.detections__heading {
	margin: 0;
	font-size: 1.15em;
	font-weight: 700;
}

.detections__heading:focus {
	outline: none;
}

/* Always there, so screen readers hear the link appear; without a gap of its own while empty */
.detections__arrived {
	display: flex;
	justify-content: center;
}

.detections__arrived:empty {
	margin-block-end: calc(-1 * var(--ids-space-4));
}

.detections__tools {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: var(--ids-space-2);
}

.detections__count {
	composes: muted from '../../styles/shared.module.css';
	font-size: 0.9em;
}

.filters {
	display: grid;
	grid-template-columns: repeat(auto-fill, minmax(min(100%, 170px), 1fr));
	align-items: start;
	gap: var(--ids-space-3);
}

.filters .filter {
	min-width: 0;
	margin: 0;
}

.filter_text {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-1);
}

.filter_text label {
	font-weight: 600;
}

/* The text fields line up with the selects: no extra space around them */
.filter_text :global(.input-field) {
	margin: 0;
}

.filters .filters__clear {
	align-self: end;
	justify-self: start;
}

.detections__days {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-4);
}

.detections__day {
	composes: muted from '../../styles/shared.module.css';
	margin: 0 0 var(--ids-space-1);
	padding-bottom: var(--ids-space-1);
	border-bottom: 1px solid var(--color-border);
	font-size: 0.92em;
	font-weight: 600;
}

.detections__list {
	composes: plainList from '../../styles/shared.module.css';
}

.detections__list_pinned {
	border: 1px solid color-mix(in srgb, var(--color-primary-element) 40%, var(--color-border));
	border-radius: var(--border-radius-large);
}

.detections__skeleton {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-2);
}

.detections__more {
	display: flex;
	justify-content: center;
}

@media (max-width: 600px) {
	.detections__count {
		display: none;
	}
}
</style>
