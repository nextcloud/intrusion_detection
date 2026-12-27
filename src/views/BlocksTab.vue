<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { Ban } from '../types.ts'

import { mdiClose, mdiDownload, mdiLockOpenVariantOutline, mdiPlus, mdiShieldCheckOutline } from '@mdi/js'
import debounce from 'debounce'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import NcCheckboxRadioSwitch from '@nextcloud/vue/components/NcCheckboxRadioSwitch'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import NcLoadingIcon from '@nextcloud/vue/components/NcLoadingIcon'
import NcNoteCard from '@nextcloud/vue/components/NcNoteCard'
import NcTextField from '@nextcloud/vue/components/NcTextField'
import AddBanDialog from '../components/blocks/AddBanDialog.vue'
import BlocklistsPanel from '../components/blocks/BlocklistsPanel.vue'
import FirewallExportPanel from '../components/blocks/FirewallExportPanel.vue'
import LiftBanDialog from '../components/blocks/LiftBanDialog.vue'
import LiveSentence from '../components/checks/LiveSentence.vue'
import BlockEnd from '../components/common/BlockEnd.vue'
import EmptyNote from '../components/common/EmptyNote.vue'
import ReferencePill from '../components/common/ReferencePill.vue'
import SettingsGroup from '../components/common/SettingsGroup.vue'
import SkeletonBlock from '../components/common/SkeletonBlock.vue'
import TimeStamp from '../components/common/TimeStamp.vue'
import TranslatedText from '../components/common/TranslatedText.vue'
import DecoyCredentials from '../components/decoys/DecoyCredentials.vue'
import ReservedNamesCard from '../components/decoys/ReservedNamesCard.vue'
import TrapPathsCard from '../components/decoys/TrapPathsCard.vue'
import { useAction } from '../composables/useAction.ts'
import { openDetectionId, state } from '../store.ts'
import { allBans, useBanList, useTraps } from '../stores/blocks.ts'
import { csvTime, downloadCsv } from '../utils/csv.ts'
import { APP_ID, formatAddress } from '../utils/format.ts'
import { n, t } from '../utils/l10n.ts'

const showAll = ref(false)
const search = ref('')
/** What is searched for; follows the field once typing pauses */
const query = ref('')
const liftTargets = ref<Ban[]>([])
const adding = ref(false)

const failure = () => t(APP_ID, 'The blocks could not be loaded. Please reload the page.')
const { data: banList, error, loadMore: nextPage } = useBanList(showAll, query, { failure })
const bans = computed(() => banList.value?.bans ?? [])
const loading = computed(() => banList.value === null && error.value === null)
const { busy, run } = useAction()

/** Blocks lifted at once; the server takes no more */
const MAX_LIFT = 100
/** The CSV holds at most this many blocks */
const CSV_MAX = 5000

const applySearch = debounce(() => {
	query.value = search.value.trim()
}, 400)
watch(search, applySearch)
onBeforeUnmount(() => applySearch.clear())

/** Ids of the selected blocks; only active ones can be lifted */
const selected = ref<string[]>([])
const liftable = computed(() => bans.value.filter((ban) => ban.active))
const selectedBans = computed(() => liftable.value.filter((ban) => selected.value.includes(ban.id)))
const allSelected = computed(() => liftable.value.length > 0 && selectedBans.value.length === liftable.value.length)
// A block that is not listed any more is not lifted by accident.
watch(liftable, (listed) => {
	if (banList.value !== null) {
		selected.value = selected.value.filter((id) => listed.some((ban) => ban.id === id))
	}
})
watch([query, showAll], () => {
	selected.value = []
})

/**
 * @param id - A block
 */
function toggle(id: string) {
	selected.value = selected.value.includes(id) ? selected.value.filter((other) => other !== id) : [...selected.value, id]
}

/**
 * Select every listed block that can be lifted, or none.
 */
function toggleAll() {
	selected.value = allSelected.value ? [] : liftable.value.map((ban) => ban.id)
}

const { data: traps, error: trapsError } = useTraps({ failure: () => t(APP_ID, 'The decoys could not be loaded. Please reload the page.') })

const escalationSettings = computed(() => state.settings.filter((s) => ['ban_duration_1', 'ban_duration_2', 'ban_duration_3', 'ban_history_days', 'ban_net_after'].includes(s.name)))
const valveSettings = computed(() => state.settings.filter((s) => s.name === 'ban_shared_ip_users'))
const blockedPageSettings = computed(() => state.settings.filter((s) => s.name === 'blocked_page_contact'))

/**
 * Add the next page of blocks.
 */
function loadMore() {
	run('more', nextPage, { fallback: failure() })
}

/**
 * Download the blocks that match the search and the switch.
 */
function download() {
	run('download', async () => {
		const { bans: rows, cut } = await allBans(showAll.value, query.value, CSV_MAX)
		downloadCsv('blocks', [
			[t(APP_ID, 'Address'), t(APP_ID, 'Reference'), t(APP_ID, 'Check'), t(APP_ID, 'Level'), t(APP_ID, 'Blocked at'), t(APP_ID, 'Ends at'), t(APP_ID, 'Blocked by'), t(APP_ID, 'Note'), t(APP_ID, 'Lifted at'), t(APP_ID, 'Lifted by'), t(APP_ID, 'Reason for lifting')],
			...rows.map((ban) => [formatAddress(ban.cidr), ban.reference, ban.checkName, String(ban.level), csvTime(ban.createdAt), csvTime(ban.expiresAt), ban.createdBy ?? '', ban.note ?? '', csvTime(ban.liftedAt), ban.liftedBy ?? '', ban.liftNote ?? '']),
		])
		return cut
	}, {
		done: (cut) => cut ? n(APP_ID, 'The file has the first %n block. Search for fewer to get the others.', 'The file has the first %n blocks. Search for fewer to get the others.', CSV_MAX) : t(APP_ID, 'The blocks were downloaded.'),
		toast: true,
		fallback: t(APP_ID, 'The blocks could not be downloaded. Please try again.'),
	})
}

/**
 * @param ban - A block
 */
function levelLabel(ban: Ban): string {
	return {
		1: t(APP_ID, 'First block'),
		2: t(APP_ID, 'Second block'),
		3: t(APP_ID, 'Repeat offender'),
	}[ban.level] ?? String(ban.level)
}

/**
 * @param ban - A block
 */
function openDetection(ban: Ban) {
	if (ban.detectionId !== null) {
		window.location.hash = `detection-${ban.detectionId}`
		openDetectionId.value = ban.detectionId
	}
}
</script>

<template>
	<div :class="$style.blocks">
		<section id="blocks-active" :class="$style.card" aria-labelledby="ids-bans-heading">
			<header :class="$style.card__head">
				<div>
					<h3 id="ids-bans-heading" :class="$style.card__heading">
						{{ showAll ? t(APP_ID, 'All blocks') : t(APP_ID, 'Active blocks') }}
					</h3>
					<p :class="$style.card__muted">
						{{ n(APP_ID, '%n address or network is blocked right now.', '%n addresses or networks are blocked right now.', banList?.activeCount ?? 0) }}
					</p>
				</div>
				<div :class="$style.card__actions">
					<NcCheckboxRadioSwitch v-model="showAll" type="switch">
						{{ t(APP_ID, 'Show ended and lifted blocks') }}
					</NcCheckboxRadioSwitch>
					<NcButton variant="primary" @click="adding = true">
						<template #icon>
							<NcIconSvgWrapper :path="mdiPlus" />
						</template>
						{{ t(APP_ID, 'Block an address') }}
					</NcButton>
				</div>
			</header>

			<div :class="$style.tools">
				<NcTextField
					v-model="search"
					type="search"
					:class="$style.tools__search"
					:label="t(APP_ID, 'Search by address, reference or check')"
					autocomplete="off"
					spellcheck="false"
					data-test="ban-search" />
				<NcButton
					variant="tertiary"
					:disabled="busy !== null || bans.length === 0"
					data-test="ban-download"
					@click="download">
					<template #icon>
						<NcLoadingIcon v-if="busy === 'download'" :size="20" />
						<NcIconSvgWrapper v-else :path="mdiDownload" />
					</template>
					{{ t(APP_ID, 'Download as CSV') }}
				</NcButton>
			</div>

			<div v-if="liftable.length > 1" :class="$style.selection">
				<NcCheckboxRadioSwitch
					:modelValue="allSelected"
					:indeterminate="selectedBans.length > 0 && !allSelected"
					data-test="ban-select-all"
					@update:modelValue="toggleAll">
					{{ selectedBans.length === 0 ? t(APP_ID, 'Select all listed blocks') : n(APP_ID, '%n selected', '%n selected', selectedBans.length) }}
				</NcCheckboxRadioSwitch>
				<template v-if="selectedBans.length > 0">
					<NcButton
						variant="tertiary"
						:disabled="selectedBans.length > MAX_LIFT"
						data-test="ban-lift-selected"
						@click="liftTargets = selectedBans">
						<template #icon>
							<NcIconSvgWrapper :path="mdiLockOpenVariantOutline" />
						</template>
						{{ t(APP_ID, 'Lift selected') }}
					</NcButton>
					<NcButton variant="tertiary" @click="selected = []">
						<template #icon>
							<NcIconSvgWrapper :path="mdiClose" />
						</template>
						{{ t(APP_ID, 'Clear selection') }}
					</NcButton>
					<span v-if="selectedBans.length > MAX_LIFT" :class="$style.selection__limit">
						{{ n(APP_ID, 'At most %n block can be lifted at once.', 'At most %n blocks can be lifted at once.', MAX_LIFT) }}
					</span>
				</template>
			</div>

			<NcNoteCard v-if="error" type="error" :text="error" />

			<div v-if="loading" :class="$style.skeleton" aria-busy="true">
				<SkeletonBlock v-for="i in 4" :key="i" height="40px" />
			</div>

			<EmptyNote
				v-else-if="bans.length === 0 && !error && query !== ''"
				:name="t(APP_ID, 'No block matches')"
				:description="showAll ? t(APP_ID, 'Search for an address, the beginning of one, a reference, or the name of a check.') : t(APP_ID, 'Only active blocks were searched. Turn on “Show ended and lifted blocks” to search the others too.')"
				:icon="mdiShieldCheckOutline" />

			<EmptyNote
				v-else-if="bans.length === 0 && !error"
				:name="showAll ? t(APP_ID, 'No blocks yet') : t(APP_ID, 'No address is blocked right now')"
				:description="t(APP_ID, 'Addresses that attack are blocked here automatically. You can also block one by hand.')"
				:icon="mdiShieldCheckOutline" />

			<ul v-else :class="$style.bans" :aria-label="showAll ? t(APP_ID, 'All blocks') : t(APP_ID, 'Active blocks')">
				<li
					v-for="ban in bans"
					:key="ban.id"
					:class="[$style.ban, { [$style.ban_ended]: !ban.active }]"
					data-test="ban-row">
					<NcCheckboxRadioSwitch
						v-if="ban.active && liftable.length > 1"
						:class="$style.ban__select"
						:modelValue="selected.includes(ban.id)"
						:aria-label="t(APP_ID, 'Select the block of {address}', { address: formatAddress(ban.cidr) })"
						data-test="ban-select"
						@update:modelValue="toggle(ban.id)" />
					<div :class="$style.ban__address">
						<code :class="$style.cidr">{{ formatAddress(ban.cidr) }}</code>
						<span v-if="ban.scope === 'net'" :class="$style.tag">{{ t(APP_ID, 'network') }}</span>
					</div>
					<div :class="$style.ban__reason">
						<button
							v-if="ban.detectionId !== null"
							type="button"
							:class="$style.link"
							@click="openDetection(ban)">
							{{ ban.checkName }}
						</button>
						<span v-else>{{ ban.checkName }}</span>
						<span v-if="ban.createdBy" :class="$style.card__muted"> · {{ t(APP_ID, 'by {admin}', { admin: ban.createdBy }) }}</span>
						<span v-if="ban.note" :class="$style.note">{{ ban.note }}</span>
					</div>
					<div :class="$style.ban__until">
						<template v-if="ban.liftedAt">
							{{ t(APP_ID, 'Lifted by {admin}', { admin: ban.liftedBy ?? '' }) }}
						</template>
						<BlockEnd v-else-if="ban.active" :timestamp="ban.expiresAt" short />
						<TranslatedText v-else :text="t(APP_ID, 'Ended {time}')">
							<template #time>
								<TimeStamp :timestamp="ban.expiresAt" short />
							</template>
						</TranslatedText>
						<span :class="$style.ban__level">{{ levelLabel(ban) }}</span>
					</div>
					<ReferencePill :class="$style.ban__reference" :reference="ban.reference" />
					<div :class="$style.ban__actions">
						<NcButton
							v-if="ban.active"
							variant="tertiary"
							:aria-label="t(APP_ID, 'Lift the block of {address}', { address: formatAddress(ban.cidr) })"
							:title="t(APP_ID, 'Lift block')"
							data-test="ban-lift"
							@click="liftTargets = [ban]">
							<template #icon>
								<NcIconSvgWrapper :path="mdiLockOpenVariantOutline" />
							</template>
						</NcButton>
					</div>
				</li>
			</ul>

			<div v-if="banList?.hasMore" :class="$style.more">
				<NcButton variant="secondary" :disabled="busy !== null" @click="loadMore">
					<template v-if="busy === 'more'" #icon>
						<NcLoadingIcon />
					</template>
					{{ t(APP_ID, 'Show more') }}
				</NcButton>
			</div>
		</section>

		<BlocklistsPanel id="blocks-lists" />

		<NcNoteCard v-if="trapsError" type="error" :text="trapsError" />
		<div v-else-if="traps === null" :class="$style.skeleton" aria-busy="true">
			<SkeletonBlock v-for="i in 2" :key="i" height="160px" />
		</div>
		<template v-else>
			<DecoyCredentials
				id="blocks-decoys"
				:decoys="traps.decoys"
				:check="traps.decoyCheck"
				:collisions="traps.decoyCollisions"
				:limits="traps.limits" />
			<ReservedNamesCard
				id="blocks-reserved"
				:reserved="traps.reservedNames"
				:check="traps.reservedCheck" />
			<TrapPathsCard
				id="blocks-trap-paths"
				:paths="traps.trapPaths"
				:check="traps.trapCheck" />
		</template>

		<FirewallExportPanel id="blocks-firewall" />

		<div id="blocks-escalation" :class="$style.blocks__explain">
			<section :class="$style.card" aria-labelledby="ids-escalation-heading">
				<h3 id="ids-escalation-heading" :class="$style.card__heading">
					{{ t(APP_ID, 'How blocks escalate') }}
				</h3>
				<SettingsGroup :settings="escalationSettings" :collapsedLabel="t(APP_ID, 'Change the durations')">
					<template #default="{ fill, changed }">
						<p :class="$style.card__text">
							<LiveSentence :segments="fill(state.templates.escalation ?? '')" :changed="changed" />
						</p>
					</template>
				</SettingsGroup>
			</section>

			<section :class="$style.card" aria-labelledby="ids-valve-heading">
				<h3 id="ids-valve-heading" :class="$style.card__heading">
					{{ t(APP_ID, 'Addresses that are never blocked') }}
				</h3>
				<SettingsGroup :settings="valveSettings">
					<template #default="{ fill, changed }">
						<p :class="$style.card__text">
							<LiveSentence
								:segments="fill(Number(state.settings.find((s) => s.name === 'ban_shared_ip_users')?.value) === 0 ? (state.templates.safetyValveOff ?? '') : (state.templates.safetyValve ?? ''))"
								:changed="changed" />
						</p>
						<p :class="$style.card__text">
							{{ state.templates.neverBlocked }}
							<a v-if="state.bruteForceSettingsUrl" :href="state.bruteForceSettingsUrl">{{ t(APP_ID, 'Edit the brute-force allowlist') }}</a>
						</p>
					</template>
				</SettingsGroup>
			</section>

			<section id="blocks-page" :class="$style.card" aria-labelledby="ids-blocked-page-heading">
				<h3 id="ids-blocked-page-heading" :class="$style.card__heading">
					{{ t(APP_ID, 'What blocked visitors see') }}
				</h3>
				<SettingsGroup :settings="blockedPageSettings">
					<p :class="$style.card__text">
						{{ t(APP_ID, 'People in a browser see a short page that says how long the block lasts and shows its reference. Apps and sync clients get the same as plain text.') }}
					</p>
				</SettingsGroup>
			</section>

			<NcNoteCard type="info">
				<p>
					<strong>{{ t(APP_ID, 'Locked yourself out?') }}</strong>
					{{ t(APP_ID, 'Run occ intrusion:bans:lift with the address or the reference. To turn off every check of requests at once, set intrusion_detection.disable_guards to true in config.php.') }}
				</p>
			</NcNoteCard>
		</div>

		<LiftBanDialog :bans="liftTargets" @close="liftTargets = []" />
		<AddBanDialog v-model:open="adding" :limits="banList?.limits ?? null" />
	</div>
</template>

<style module>
.blocks {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-5);
}

.blocks__explain {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(min(100%, 380px), 1fr));
	gap: var(--ids-space-5);
	align-items: start;
}

.card {
	composes: card from '../styles/shared.module.css';
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-4);
	min-width: 0;
	padding: var(--ids-space-5);
}

.card__head {
	display: flex;
	flex-wrap: wrap;
	align-items: flex-start;
	justify-content: space-between;
	gap: var(--ids-space-3);
}

.card__heading {
	margin: 0;
	font-size: 1.15em;
	font-weight: 700;
}

.card__muted {
	composes: muted from '../styles/shared.module.css';
	margin: var(--ids-space-1) 0 0;
}

.card__text {
	margin: 0;
	line-height: 1.6;
}

.card__actions {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: var(--ids-space-3);
}

.tools,
.selection {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: var(--ids-space-2) var(--ids-space-3);
}

/* The label sits on the border of the field, so the button lines up with its box */
.tools {
	align-items: flex-end;
}

.tools .tools__search {
	flex: 1 1 260px;
	max-width: 420px;
}

.selection {
	min-height: var(--default-clickable-area);
}

.selection__limit {
	composes: muted from '../styles/shared.module.css';
}

.skeleton {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-2);
}

/* One row per block. The columns line up across rows, and Lift always stays in view. */
.bans {
	display: flex;
	flex-direction: column;
	margin: 0;
	padding: 0;
	list-style: none;
	container-type: inline-size;
}

.ban {
	display: grid;
	grid-template-columns: auto minmax(11em, 1fr) minmax(0, 2fr) minmax(8em, 14em) auto var(--default-clickable-area);
	grid-template-areas: 'select address reason until reference actions';
	align-items: center;
	gap: var(--ids-space-1) var(--ids-space-4);
	padding-block: var(--ids-space-2);
	border-bottom: 1px solid var(--color-border);
}

.ban:last-child {
	border-bottom: none;
}

.ban__select {
	grid-area: select;
}

.ban__address {
	grid-area: address;
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: var(--ids-space-1) var(--ids-space-2);
	min-width: 0;
}

.ban__reason {
	grid-area: reason;
	min-width: 0;
	overflow-wrap: anywhere;
}

.ban__until {
	grid-area: until;
	display: flex;
	flex-direction: column;
	font-variant-numeric: tabular-nums;
}

.ban__level {
	composes: muted from '../styles/shared.module.css';
	font-size: 0.85em;
}

.ban__reference {
	grid-area: reference;
	justify-self: start;
}

.ban__actions {
	grid-area: actions;
	display: flex;
	justify-content: flex-end;
}

.ban_ended {
	composes: muted from '../styles/shared.module.css';
}

/* Narrow: two compact lines, the address and the time first, Lift on the right */
@container (max-width: 720px) {
	.ban {
		grid-template-columns: auto minmax(0, 1fr) fit-content(11em) var(--default-clickable-area);
		grid-template-areas:
			'select address until actions'
			'select reason reference actions';
		gap: var(--ids-space-half) var(--ids-space-3);
		padding-block: var(--ids-space-1-5);
	}

	.ban__until {
		align-items: flex-end;
		font-size: 0.9em;
		text-align: end;
	}

	.ban__level {
		display: none;
	}

	.ban__reason {
		overflow: hidden;
		color: var(--color-text-maxcontrast);
		font-size: 0.9em;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.ban__reason .note {
		display: inline;
	}

	.ban__reason .note::before {
		content: ' · ';
	}
}

.card__text a {
	color: var(--color-main-text);
	text-decoration: underline;
	text-underline-offset: 3px;
}

.cidr {
	font-family: var(--font-face-monospace, ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace);
	white-space: nowrap;
}

.tag {
	composes: muted from '../styles/shared.module.css';
	margin-inline-start: var(--ids-space-2);
	padding-inline: var(--ids-space-1-5);
	border-radius: var(--border-radius-element);
	background-color: var(--color-background-dark);
	font-size: 0.8em;
}

.note {
	composes: muted from '../styles/shared.module.css';
	display: block;
	font-size: 0.9em;
}

.ban__reason button.link {
	margin: 0;
	text-align: start;
	white-space: normal;
	padding: 0;
	min-height: 0;
	border: none;
	background: none;
	color: var(--color-main-text);
	font-weight: normal;
	text-decoration: underline;
	text-decoration-color: var(--color-border-dark, var(--color-border));
	text-underline-offset: 3px;
	cursor: pointer;
}

.ban__reason button.link:hover,
.ban__reason button.link:focus-visible {
	text-decoration-color: currentColor;
}

.more {
	display: flex;
	justify-content: center;
}

@media (max-width: 600px) {
	.card {
		padding: var(--ids-space-3);
	}
}
</style>
