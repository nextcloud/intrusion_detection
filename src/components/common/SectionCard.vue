<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { mdiChevronDown } from '@mdi/js'
import { inject, provide, ref, useId, watch } from 'vue'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import IconTile from './IconTile.vue'

const props = withDefaults(defineProps<{
	heading: string
	/** An outline icon path (mdi), shown in a soft circle */
	icon?: string
	level?: 'h3' | 'h4' | 'h5'
	/** In a FoldList: how the section is set, in a few words, e.g. "Weekly" */
	summary?: string
	/** In a FoldList: what the section is for, in a few words under its name */
	hint?: string
	/** In a FoldList: open from the start, e.g. while something waits there */
	unfolded?: boolean
}>(), {
	icon: undefined,
	level: 'h3',
	summary: undefined,
	hint: undefined,
})

defineSlots<{
	default?: () => unknown
	/** One or two sentences under the heading */
	description?: () => unknown
	/** Buttons and switches on the right of the heading */
	actions?: () => unknown
}>()

const id = useId()
/** Flat sections without a card, as on the personal settings page, which follows core's flat sections */
const flat = inject('ids-flat-sections', false)
/** One line that opens, see FoldList */
const folds = inject('ids-fold-sections', false)
const open = ref(!folds || props.unfolded)
watch(() => props.unfolded, (unfolded) => {
	open.value ||= unfolded
})
/** The content is there from the first opening on, and keeps what was typed while folded */
const opened = ref(open.value)
watch(open, (now) => {
	opened.value ||= now
})

if (folds) {
	// Sections within this one are parts of it, not lines of the list.
	provide('ids-fold-sections', false)
	provide('ids-flat-sections', true)
}
</script>

<template>
	<!-- A link to the section opens it, see utils/unfold.ts -->
	<section
		v-if="folds"
		:class="$style.fold"
		:aria-labelledby="id"
		data-fold
		@ids-unfold="open = true">
		<component :is="level" :class="$style.fold__heading">
			<button
				type="button"
				:class="$style.fold__toggle"
				:aria-expanded="open ? 'true' : 'false'"
				:aria-controls="`${id}-content`"
				data-test="fold-toggle"
				@click="open = !open">
				<IconTile v-if="icon" :class="$style.fold__icon" :path="icon" />
				<span :class="$style.fold__title">
					<span :id="id" :class="$style.fold__name">{{ heading }}</span>
					<span v-if="hint" :class="$style.fold__hint">{{ hint }}</span>
				</span>
				<span v-if="summary" :class="$style.fold__summary" data-test="fold-summary">{{ summary }}</span>
				<NcIconSvgWrapper
					inline
					:class="[$style.fold__chevron, { [$style.fold__chevron_open]: open }]"
					:path="mdiChevronDown"
					:size="20" />
			</button>
		</component>
		<div v-show="open" :id="`${id}-content`">
			<div v-if="opened" :class="$style.fold__content">
				<div v-if="$slots.description || $slots.actions" :class="$style.card__head">
					<p v-if="$slots.description" :class="[$style.card__description, $style.fold__description]">
						<slot name="description" />
					</p>
					<div v-if="$slots.actions" :class="$style.card__actions">
						<slot name="actions" />
					</div>
				</div>
				<slot />
			</div>
		</div>
	</section>
	<section v-else :class="[$style.card, { [$style.card_flat]: flat }]" :aria-labelledby="id">
		<header :class="$style.card__head">
			<div :class="$style.card__title">
				<span v-if="icon && !flat" :class="$style.card__icon" aria-hidden="true">
					<NcIconSvgWrapper inline :path="icon" :size="20" />
				</span>
				<div :class="$style.card__titleText">
					<component :is="level" :id="id" :class="$style.card__heading">
						{{ heading }}
					</component>
					<p v-if="$slots.description" :class="$style.card__description">
						<slot name="description" />
					</p>
				</div>
			</div>
			<div v-if="$slots.actions" :class="$style.card__actions">
				<slot name="actions" />
			</div>
		</header>
		<slot />
	</section>
</template>

<style module>
.card {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-4);
	min-width: 0;
	padding: var(--ids-space-5);
	border: 1px solid var(--color-border);
	border-radius: var(--border-radius-large);
	background-color: var(--color-main-background);
}

.card__head {
	display: flex;
	flex-wrap: wrap;
	align-items: flex-start;
	justify-content: space-between;
	gap: var(--ids-space-3);
}

.card__title {
	display: flex;
	flex: 1 1 280px;
	align-items: flex-start;
	gap: var(--ids-space-3);
	min-width: 0;
}

.card__titleText {
	min-width: 0;
}

.card__icon {
	display: inline-flex;
	flex: 0 0 auto;
	align-items: center;
	justify-content: center;
	width: 36px;
	height: 36px;
	border-radius: 50%;
	background-color: var(--color-primary-element-light);
	color: var(--color-primary-element-light-text);
}

.card__heading {
	margin: 0;
	font-size: 1.15em;
	font-weight: 700;
	line-height: 1.4;
}

.card__description {
	composes: muted from '../../styles/shared.module.css';
	margin: var(--ids-space-1) 0 0;
	max-width: 75ch;
	line-height: 1.5;
}

.card__actions {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: var(--ids-space-2);
}

.card_flat {
	gap: var(--ids-space-3);
	padding: 0;
	border: none;
	border-radius: 0;
	background-color: transparent;
}

.card_flat .card__heading {
	font-size: 1.05em;
}

.fold {
	min-width: 0;
	scroll-margin-top: calc(var(--default-clickable-area) + var(--ids-space-4));
}

.fold__heading {
	margin: 0;
	font-size: 1em;
	font-weight: normal;
}

.fold button.fold__toggle {
	display: flex;
	align-items: center;
	gap: var(--ids-space-4);
	width: 100%;
	min-height: 68px;
	margin: 0;
	padding: var(--ids-space-3) var(--ids-space-5);
	border: none;
	border-radius: 0;
	background: transparent;
	color: var(--color-main-text);
	font-weight: normal;
	text-align: start;
	cursor: pointer;
}

.fold button.fold__toggle:hover {
	background-color: var(--color-background-hover);
}

.fold button.fold__toggle:focus-visible {
	outline: var(--ids-focus-ring);
	outline-offset: -2px;
}

.fold__chevron {
	flex: 0 0 auto;
	color: var(--color-text-maxcontrast);
}

.fold__title {
	display: flex;
	flex: 1 1 auto;
	flex-direction: column;
	min-width: 0;
}

.fold__name {
	font-weight: 600;
}

.fold__hint {
	composes: muted from '../../styles/shared.module.css';
	font-size: 0.92em;
	line-height: 1.4;
}

.fold__summary {
	composes: muted from '../../styles/shared.module.css';
	flex: 0 1 auto;
	min-width: 0;
	text-align: end;
	overflow-wrap: anywhere;
}

.fold__chevron {
	transition: transform 180ms ease;
}

.fold__chevron_open {
	transform: rotate(180deg);
}

.fold__content {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-4);
	min-width: 0;
	padding: var(--ids-space-2) var(--ids-space-5) var(--ids-space-6);
	padding-inline-start: calc(var(--ids-space-5) + 36px + var(--ids-space-4));
}

.fold__content .fold__description {
	flex: 1 1 280px;
	margin: 0;
}

@media (max-width: 600px) {
	.card:not(.card_flat) {
		padding: var(--ids-space-3);
	}

	.fold button.fold__toggle {
		display: grid;
		grid-template-columns: auto minmax(0, 1fr) auto;
		grid-template-areas:
			"icon name chevron"
			"icon summary chevron";
		align-content: center;
		gap: 0 var(--ids-space-3);
		padding-inline: var(--ids-space-3);
	}

	.fold__icon {
		grid-area: icon;
	}

	.fold__title {
		grid-area: name;
	}

	.fold__chevron {
		grid-area: chevron;
	}

	/* The value goes under the name */
	.fold__summary {
		grid-area: summary;
		font-size: 0.9em;
		text-align: start;
	}

	.fold .fold__content {
		padding-inline: var(--ids-space-3);
	}
}

@media (prefers-reduced-motion: reduce) {
	.fold__chevron {
		transition: none;
	}
}
</style>
