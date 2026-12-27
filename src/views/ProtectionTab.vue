<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { Ref } from 'vue'
import type { Check, Mode } from '../types.ts'

import { mdiEyeOutline, mdiPowerOff, mdiShieldCheckOutline, mdiShieldOutline } from '@mdi/js'
import { computed, inject, nextTick, ref, watch } from 'vue'
import NcEmptyContent from '@nextcloud/vue/components/NcEmptyContent'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import CheckRow from '../components/checks/CheckRow.vue'
import ProtectionLevelPicker from '../components/checks/ProtectionLevelPicker.vue'
import RiskScoreSection from '../components/checks/RiskScoreSection.vue'
import FoldList from '../components/common/FoldList.vue'
import IconTile from '../components/common/IconTile.vue'
import { modeLabel, state } from '../store.ts'
import { shownMode } from '../utils/checkState.ts'
import { APP_ID } from '../utils/format.ts'
import { n, t } from '../utils/l10n.ts'
import { protectionGroups } from '../utils/protection.ts'

const openCheckId = inject<Ref<string | null>>('ids-open-check', ref(null))

const groups = computed(() => protectionGroups(state.checks))

/** From doing nothing to acting */
const modes: { id: Mode, icon: string, text: string }[] = [
	{ id: 'off', icon: mdiPowerOff, text: t(APP_ID, 'The check does not look at all.') },
	{ id: 'observe', icon: mdiEyeOutline, text: t(APP_ID, 'It records what it finds and can tell you, but blocks nothing.') },
	{ id: 'protect', icon: mdiShieldCheckOutline, text: t(APP_ID, 'It also acts, for example blocks the address.') },
]

/**
 * How many checks of a group act.
 *
 * @param checks - The checks of the group
 */
function protecting(checks: Check[]): string {
	return n(APP_ID, '{count} of %n protects', '{count} of %n protect', checks.length, { count: checks.filter((check) => shownMode(check) === 'protect').length })
}

watch(openCheckId, async (checkId) => {
	if (checkId) {
		await nextTick()
		document.getElementById(`check-${checkId}`)?.scrollIntoView({ block: 'start', behavior: 'smooth' })
	}
}, { immediate: true })
</script>

<template>
	<div :class="$style.protection">
		<div :class="$style.protection__top">
			<div :class="$style.card">
				<ProtectionLevelPicker />
			</div>
			<section :class="$style.card" aria-labelledby="ids-modes-heading">
				<h3 id="ids-modes-heading" :class="$style.modes__heading">
					{{ t(APP_ID, 'What the modes mean') }}
				</h3>
				<dl :class="$style.modes">
					<div v-for="mode in modes" :key="mode.id" :class="$style.modes__item">
						<NcIconSvgWrapper
							inline
							:class="$style.modes__icon"
							:path="mode.icon"
							:size="20" />
						<dt>{{ modeLabel(mode.id) }}</dt>
						<dd>{{ mode.text }}</dd>
					</div>
				</dl>
			</section>
		</div>

		<NcEmptyContent
			v-if="groups.length === 0"
			:name="t(APP_ID, 'No checks are installed yet')"
			:description="t(APP_ID, 'Blocks you add by hand on the Blocks tab still apply.')">
			<template #icon>
				<NcIconSvgWrapper :path="mdiShieldOutline" />
			</template>
		</NcEmptyContent>

		<section
			v-for="group in groups"
			:key="group.id"
			:class="$style.card"
			:aria-labelledby="`ids-group-${group.id}`"
			data-test="protection-group">
			<header :class="$style.group__head">
				<IconTile :path="group.icon" />
				<h3 :id="`ids-group-${group.id}`" :class="$style.group__heading">
					{{ group.name }}
				</h3>
				<span :class="$style.group__count" data-test="group-count">{{ protecting(group.checks) }}</span>
			</header>
			<ul :class="$style.group__list">
				<CheckRow
					v-for="check in group.checks"
					:key="check.id"
					:check="check"
					:open="openCheckId === check.id" />
			</ul>
		</section>

		<FoldList>
			<RiskScoreSection />
		</FoldList>
	</div>
</template>

<style module>
.protection {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-5);
}

.protection__top {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(min(100%, 380px), 1fr));
	gap: var(--ids-space-4);
}

.modes__heading {
	margin: 0 0 var(--ids-space-3);
	font-size: 1.15em;
	font-weight: 700;
}

.modes {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-2);
	margin: 0;
}

.modes__item {
	display: grid;
	grid-template-columns: 20px 5.5em minmax(0, 1fr);
	align-items: start;
	gap: var(--ids-space-3);
}

.modes__item dt,
.modes__item dd {
	margin: 0;
	padding: 0;
	line-height: 1.45;
	text-align: start;
}

.modes__item dt {
	font-weight: 600;
}

.modes__item dd {
	color: var(--color-text-maxcontrast);
}

.modes__icon {
	color: var(--color-text-maxcontrast);
}

.card {
	composes: card from '../styles/shared.module.css';
	min-width: 0;
	padding: var(--ids-space-5);
}

.group__head {
	display: flex;
	align-items: center;
	gap: var(--ids-space-3);
	padding-bottom: var(--ids-space-3);
	border-bottom: 1px solid var(--color-border);
}

.group__count {
	composes: muted from '../styles/shared.module.css';
	font-size: 0.92em;
}

.group__heading {
	flex: 1 1 auto;
	margin: 0;
	font-size: 1.15em;
	font-weight: 700;
}

.group__list {
	composes: plainList from '../styles/shared.module.css';
}

@media (max-width: 600px) {
	.card {
		padding: var(--ids-space-3) var(--ids-space-4);
	}
}
</style>
