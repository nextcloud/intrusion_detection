<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { CheckRef } from '../../types.ts'

import { mdiCloudOutline, mdiPlaylistRemove, mdiPlus, mdiShieldAlertOutline } from '@mdi/js'
import { computed, ref } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import NcNoteCard from '@nextcloud/vue/components/NcNoteCard'
import CheckStateNote from '../common/CheckStateNote.vue'
import SectionCard from '../common/SectionCard.vue'
import SkeletonBlock from '../common/SkeletonBlock.vue'
import AddBlocklistDialog from './AddBlocklistDialog.vue'
import BlocklistRow from './BlocklistRow.vue'
import { useAction } from '../../composables/useAction.ts'
import { modeLabel, saveCheck, state } from '../../store.ts'
import { useBlocklists } from '../../stores/blocks.ts'
import { APP_ID } from '../../utils/format.ts'
import { n, t } from '../../utils/l10n.ts'

const { data, error: loadError } = useBlocklists({ failure: () => t(APP_ID, 'The lists could not be loaded. Please reload the page.') })
const adding = ref(false)
const { busy, run } = useAction()

const lists = computed(() => data.value?.lists ?? [])
const denyLists = computed(() => lists.value.filter((l) => l.purpose === 'deny'))
const attributeLists = computed(() => lists.value.filter((l) => l.purpose !== 'deny'))
const checkRuns = computed(() => data.value?.check.mode.effective !== 'off')
const enabledDeny = computed(() => denyLists.value.some((l) => l.enabled))
const enabledAttribute = computed(() => attributeLists.value.some((l) => l.enabled))
const networkCheckRuns = computed(() => data.value?.networkCheck.mode.effective !== 'off')
const riskEnabled = computed(() => state.settings.find((s) => s.name === 'risk_enabled')?.value !== false)

/**
 * Set a check that is off to Observe, so that the lists it uses are downloaded and counted.
 *
 * @param which - The check of the blocklists or the one of the network lists
 */
function observeWith(which: 'check' | 'networkCheck') {
	if (data.value === null) {
		return
	}
	const check: CheckRef = data.value[which]
	run('observe', () => saveCheck(check.id, { mode: 'observe' }), {
		done: t(APP_ID, 'Saved: {check} is set to {mode}.', { check: check.name, mode: modeLabel('observe') }),
		fallback: t(APP_ID, 'The mode could not be changed. Please try again.'),
	})
}

/** How the section is set, while it is folded */
const summary = computed(() => data.value === null ? '' : n(APP_ID, '%n list on', '%n lists on', lists.value.filter((l) => l.enabled).length))
</script>

<template>
	<SectionCard
		:heading="t(APP_ID, 'Blocklists and network lists')"
		:hint="t(APP_ID, 'Networks known for attacks or hosting, published by others')"
		:icon="mdiPlaylistRemove"
		:summary="summary">
		<template #description>
			{{ t(APP_ID, 'Lists that others publish. Nextcloud downloads the ones you switch on and checks against its own copy, so nothing about your users is sent anywhere.') }}
		</template>
		<template #actions>
			<NcButton variant="secondary" :disabled="data === null || data.lists.length >= data.maxLists" @click="adding = true">
				<template #icon>
					<NcIconSvgWrapper :path="mdiPlus" />
				</template>
				{{ t(APP_ID, 'Add a list') }}
			</NcButton>
		</template>

		<NcNoteCard v-if="loadError" type="error" :text="loadError" />
		<div v-else-if="data === null" :class="$style.skeleton" aria-busy="true">
			<SkeletonBlock v-for="i in 3" :key="i" height="72px" />
		</div>

		<template v-else>
			<section :class="$style.group" aria-labelledby="ids-deny-lists">
				<div :class="$style.group__head">
					<div>
						<h4 id="ids-deny-lists" :class="$style.group__heading">
							<NcIconSvgWrapper inline :path="mdiShieldAlertOutline" :size="20" />
							{{ t(APP_ID, 'Blocklists') }}
						</h4>
						<p :class="$style.group__text">
							{{ t(APP_ID, 'Addresses known for attacks. Observe only counts them; Protect shows them an error page with a reference.') }}
						</p>
					</div>
					<CheckStateNote :check="data.check" />
				</div>
				<NcNoteCard v-if="enabledDeny && !checkRuns" type="warning" data-test="deny-check-off">
					<p>{{ t(APP_ID, 'The check "{check}" is off, so the blocklists you switched on are not downloaded and do nothing.', { check: data.check.name }) }}</p>
					<NcButton
						v-if="data.check.mode.configured === 'off'"
						:class="$style.note__action"
						variant="secondary"
						:disabled="busy !== null"
						@click="observeWith('check')">
						{{ t(APP_ID, 'Set it to Observe') }}
					</NcButton>
				</NcNoteCard>
				<NcNoteCard v-else-if="enabledDeny && !data.countsMatches" type="info">
					{{ t(APP_ID, 'Matches are counted only with a memory cache, so no counts are shown here.') }}
				</NcNoteCard>
				<ul :class="$style.group__list">
					<BlocklistRow
						v-for="list in denyLists"
						:key="list.id"
						:list="list"
						:days="data.matchDays"
						:countsMatches="data.countsMatches"
						:minInterval="data.minInterval"
						:maxInterval="data.maxInterval" />
				</ul>
			</section>

			<section :class="$style.group" aria-labelledby="ids-attribute-lists">
				<div :class="$style.group__head">
					<div>
						<h4 id="ids-attribute-lists" :class="$style.group__heading">
							<NcIconSvgWrapper inline :path="mdiCloudOutline" :size="20" />
							{{ t(APP_ID, 'Network lists') }}
						</h4>
						<p :class="$style.group__text">
							{{ t(APP_ID, 'These never block anyone. A password login from a hosting provider or the Tor network needs extra confirmation.') }}
						</p>
					</div>
					<CheckStateNote :check="data.networkCheck" />
				</div>
				<NcNoteCard v-if="enabledAttribute && !networkCheckRuns && !riskEnabled" type="warning" data-test="network-check-off">
					<p>{{ t(APP_ID, 'The check "{check}" is off and the risk score is off, so the network lists you switched on are not used.', { check: data.networkCheck.name }) }}</p>
					<NcButton
						v-if="data.networkCheck.mode.configured === 'off'"
						:class="$style.note__action"
						variant="secondary"
						:disabled="busy !== null"
						@click="observeWith('networkCheck')">
						{{ t(APP_ID, 'Set it to Observe') }}
					</NcButton>
				</NcNoteCard>
				<ul :class="$style.group__list">
					<BlocklistRow
						v-for="list in attributeLists"
						:key="list.id"
						:list="list"
						:days="data.matchDays"
						:countsMatches="data.countsMatches"
						:minInterval="data.minInterval"
						:maxInterval="data.maxInterval" />
				</ul>
			</section>
		</template>

		<AddBlocklistDialog
			v-model:open="adding"
			:existing="data?.lists.map((l) => l.id) ?? []"
			:formats="data?.formats ?? ['cidr']" />
	</SectionCard>
</template>

<style module>
.skeleton {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-2);
}

.group {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-3);
	padding-top: var(--ids-space-4);
	border-top: 1px solid var(--color-border);
}

.group__head {
	display: flex;
	flex-wrap: wrap;
	align-items: flex-end;
	justify-content: space-between;
	gap: var(--ids-space-3);
}

.group__head > :first-child {
	flex: 1 1 400px;
}

.group__heading {
	display: flex;
	align-items: center;
	gap: var(--ids-space-2);
	margin: 0;
	font-size: 1em;
	font-weight: 700;
}

.group__text {
	composes: muted from '../../styles/shared.module.css';
	margin: var(--ids-space-1) 0 0;
	max-width: 80ch;
	line-height: 1.5;
}

.note__action {
	margin-top: var(--ids-space-2);
}

.group__list {
	composes: plainList from '../../styles/shared.module.css';
	display: grid;
	grid-template-columns: repeat(auto-fill, minmax(min(100%, 460px), 1fr));
	gap: var(--ids-space-3);
	align-items: start;
}
</style>
