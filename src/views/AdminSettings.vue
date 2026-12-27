<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { mdiEyeOutline } from '@mdi/js'
import { computed, nextTick, onBeforeUnmount, onMounted, provide, ref, watch } from 'vue'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import NcNoteCard from '@nextcloud/vue/components/NcNoteCard'
import AdminTabs from '../components/AdminTabs.vue'
import IconTile from '../components/common/IconTile.vue'
import MasterSwitch from '../components/MasterSwitch.vue'
import StatusStrip from '../components/StatusStrip.vue'
import { useAnnouncer } from '../composables/useAnnouncer.ts'
import { tabs } from '../extensions.ts'
import { approvableGrants, decidableLogins, filterDetections, openDetectionId, state, useWaitingRequests } from '../store.ts'
import { resolveLink } from '../utils/deepLinks.ts'
import { APP_ID } from '../utils/format.ts'
import { t } from '../utils/l10n.ts'
import { statusIcon, statusTone } from '../utils/status.ts'
import { unfold } from '../utils/unfold.ts'

const activeTab = ref('overview')
/** The tabs this person may use */
const shownTabs = computed(() => tabs.filter((tab) => !state.readOnly || tab.readOnly))
const currentTab = computed(() => shownTabs.value.find((tab) => tab.id === activeTab.value) ?? shownTabs.value[0]!)
const openCheckId = ref<string | null>(null)
const { message } = useAnnouncer()

/** Set when the page goes away, so that pending section lookups stop */
let unmounted = false

const counts = computed(() => ({ blocks: state.status?.activeBans ?? 0 }))

/**
 * Scroll to a section of the current tab once it is rendered; tabs load
 * their parts asynchronously, so it is looked for a few times.
 *
 * @param section - The element id of the section, e.g. "settings-privacy"
 */
async function scrollToSection(section: string) {
	for (let attempt = 0; attempt < 20 && !unmounted; attempt++) {
		await nextTick()
		if (unmounted) {
			return
		}
		const element = document.getElementById(section)
		if (element) {
			unfold(element)
			await nextTick()
			element.scrollIntoView({ block: 'start', behavior: 'smooth' })
			return
		}
		await new Promise((resolve) => setTimeout(resolve, 100))
	}
}

/**
 * Follow a link of the page, e.g. "#settings-notifications", "#incidents"
 * or a link of a former tab such as "#decoys".
 *
 * @param link - The link, with or without "#"
 * @return whether the page knows the link and shows its tab to this person
 */
function follow(link: string): boolean {
	const target = resolveLink(link)
	if (target === null || !shownTabs.value.some((tab) => tab.id === target.tab)) {
		return false
	}
	activeTab.value = target.tab
	openCheckId.value = target.tab === 'protection' ? target.check : null
	if (target.tab === 'overview' && target.check !== null) {
		filterDetections({ check: target.check })
	}
	if (target.detection !== null) {
		openDetectionId.value = target.detection
	}
	if (target.section !== null) {
		scrollToSection(target.section)
	}
	return true
}

/**
 * Switch tabs from inside a tab, e.g. "Show recent detections" on a check
 * card; also takes a section, e.g. "settings-notifications".
 *
 * @param link - The tab id, or a link of the page
 */
function showTab(link: string) {
	if (follow(link) && resolveLink(link)?.section === null) {
		document.getElementById('ids-tabs')?.scrollIntoView({ block: 'start', behavior: 'smooth' })
	}
}
provide('ids-show-tab', showTab)
provide('ids-open-check', openCheckId)

/**
 * The header's "things need attention": the list on the Overview.
 */
function showAttention() {
	activeTab.value = 'overview'
	scrollToSection('overview-attention')
}

/**
 * Deep links: #protection, #protection/credential_stuffing, #settings-privacy, #detection-42, …
 */
function readHash() {
	let link: string
	try {
		link = decodeURIComponent(window.location.hash.slice(1))
	} catch {
		// A malformed escape such as `#%E0` is a link the page does not know
		return
	}
	follow(link)
}

watch(activeTab, (tab) => {
	const hash = '#' + tab
	if (window.location.hash !== hash && !window.location.hash.startsWith(hash + '/')) {
		window.history.replaceState(null, '', hash)
	}
})

if (!state.readOnly) {
	useWaitingRequests()
}

onMounted(() => {
	readHash()
	window.addEventListener('hashchange', readHash)
})
onBeforeUnmount(() => {
	unmounted = true
	window.removeEventListener('hashchange', readHash)
})
</script>

<template>
	<div :class="$style.page">
		<header :class="$style.page__header">
			<IconTile
				v-if="state.status"
				:class="$style.page__shield"
				:path="statusIcon(state.status.state)"
				:tone="statusTone(state.status.state)"
				size="large" />
			<div :class="$style.page__heading">
				<h2 :class="$style.page__title">
					{{ t(APP_ID, 'Intrusion detection') }}
				</h2>
				<StatusStrip
					v-if="state.status"
					:status="state.status"
					:hideAttention="currentTab.id === 'overview'"
					:waiting="decidableLogins.length + approvableGrants.length"
					@attention="showAttention" />
			</div>
			<p v-if="state.readOnly" :class="$style.page__readOnly" data-test="read-only">
				<NcIconSvgWrapper inline :path="mdiEyeOutline" :size="18" />
				{{ t(APP_ID, 'You have read-only access') }}
			</p>
			<MasterSwitch v-else />
		</header>

		<div id="ids-tabs" :class="$style.page__tabs">
			<AdminTabs v-model="activeTab" :tabs="shownTabs" :counts="counts" />
			<div
				:id="`ids-panel-${currentTab.id}`"
				:class="$style.page__panel"
				role="tabpanel"
				:aria-labelledby="`ids-tab-${currentTab.id}`">
				<NcNoteCard v-if="!state.status" type="error" :text="t(APP_ID, 'The status could not be loaded. Please reload the page.')" />
				<KeepAlive>
					<component :is="currentTab.component" :key="currentTab.id" />
				</KeepAlive>
			</div>
		</div>

		<div class="hidden-visually" aria-live="polite" aria-atomic="true">
			{{ message }}
		</div>
	</div>
</template>

<style module>
.page {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-6);
	width: min(1200px, 100% - var(--default-grid-baseline) * 14);
	margin: var(--ids-space-7);
	padding-bottom: var(--ids-space-10);
}

.page__header {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: var(--ids-space-3) var(--ids-space-4);
}

.page__heading {
	display: flex;
	flex: 1 1 240px;
	flex-direction: column;
	gap: var(--ids-space-half);
	min-width: 0;
}

.page__readOnly {
	display: flex;
	align-items: center;
	gap: var(--ids-space-2);
	margin: 0;
	color: var(--color-text-maxcontrast);
}

.page__title {
	margin: 0;
	font-size: 1.5em;
	font-weight: 700;
	line-height: 1.3;
}

.page__tabs {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-5);
	min-width: 0;
	scroll-margin-top: var(--ids-space-4);
}

.page__panel {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-5);
	min-width: 0;
}

@media (max-width: 600px) {
	.page {
		width: calc(100% - var(--ids-space-8));
		margin: var(--ids-space-4);
		/* Below the button of the navigation */
		margin-top: calc(var(--default-clickable-area) + var(--ids-space-4));
	}

	.page__heading {
		flex-basis: calc(100% - 52px - var(--ids-space-4));
	}
}
</style>
