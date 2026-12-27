<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { LearningRecap, RecapSource } from '../../types.ts'

import { computed, ref } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import NcDialog from '@nextcloud/vue/components/NcDialog'
import { useAction } from '../../composables/useAction.ts'
import { modeLabel, saveCheck } from '../../store.ts'
import { neverBlock } from '../../stores/overview.ts'
import { APP_ID } from '../../utils/format.ts'
import { n, t } from '../../utils/l10n.ts'

/** The own people who would have been blocked: from where, by which check, and what can be done about it */
const props = defineProps<{
	recap: LearningRecap
}>()

const { busy, run } = useAction()

/** The address to put on the allowlist, once the administrator agreed */
const target = ref<string | null>(null)
const asking = computed({
	get: () => target.value !== null,
	set: (open: boolean) => {
		if (!open) {
			target.value = null
		}
	},
})

/** People who are not named */
const unnamed = computed(() => props.recap.ownPeople - props.recap.accounts.length)

const buttons = computed(() => [
	{ label: t(APP_ID, 'Cancel'), callback: () => undefined },
	{ label: t(APP_ID, 'Never block it'), variant: 'primary' as const, callback: allow },
])

/**
 * Put the address on the brute-force allowlist.
 */
function allow() {
	const address = target.value
	if (address === null) {
		return
	}
	run('allow:' + address, () => neverBlock(address, t(APP_ID, 'Added from the learning recap of Intrusion detection')), {
		done: t(APP_ID, '{address} is never blocked from now on.', { address }),
		toast: true,
		fallback: t(APP_ID, 'The address could not be added to the allowlist. Please try again.'),
	})
}

/**
 * Set a check to Observe. Learning mode only holds back what a check is set
 * to, so it stays there when learning ends.
 *
 * @param check - The check
 */
function observe(check: RecapSource['checks'][number]) {
	run('observe:' + check.checkId, () => saveCheck(check.checkId, { mode: 'observe' }), {
		done: t(APP_ID, 'Saved: {check} is set to {mode}.', { check: check.name, mode: modeLabel('observe') }),
		toast: true,
		fallback: t(APP_ID, 'The mode could not be changed. Please try again.'),
	})
}
</script>

<template>
	<ul :class="$style.people" data-test="recap-accounts">
		<li v-for="account in recap.accounts" :key="account.uid" :class="$style.person">
			<span :class="$style.person__name">
				<strong>{{ account.displayName }}</strong>
				<span v-if="account.displayName !== account.uid" :class="$style.muted">({{ account.uid }})</span>
			</span>
			<ul :class="$style.sources">
				<li
					v-for="source in account.sources"
					:key="source.address"
					:class="$style.source"
					data-test="recap-source">
					<div :class="$style.line">
						<code>{{ source.address }}</code>
						<span v-if="source.neverBlocked" :class="$style.muted">{{ t(APP_ID, 'is never blocked now') }}</span>
						<NcButton
							v-else-if="recap.canAllowlist"
							size="small"
							variant="tertiary"
							:disabled="busy !== null"
							:aria-label="t(APP_ID, 'Never block this address: {address}', { address: source.address })"
							@click="target = source.address">
							{{ t(APP_ID, 'Never block this address') }}
						</NcButton>
					</div>
					<div v-for="check in source.checks" :key="check.checkId" :class="$style.line">
						<span>{{ check.name }}</span>
						<span v-if="!check.protects" :class="$style.muted">{{ t(APP_ID, 'does not block any more') }}</span>
						<NcButton
							v-else-if="check.canObserve && !source.neverBlocked"
							size="small"
							variant="tertiary"
							:disabled="busy !== null"
							:aria-label="t(APP_ID, 'Only observe this check: {check}', { check: check.name })"
							@click="observe(check)">
							{{ t(APP_ID, 'Only observe this check') }}
						</NcButton>
					</div>
				</li>
				<li v-if="account.moreSources > 0" :class="$style.muted">
					{{ n(APP_ID, 'and from %n more address', 'and from %n more addresses', account.moreSources) }}
				</li>
			</ul>
		</li>
		<li v-if="unnamed > 0" :class="$style.muted">
			{{ n(APP_ID, 'and %n more', 'and %n more', unnamed) }}
		</li>
	</ul>
	<p v-if="recap.handled < recap.ownPeople" :class="[$style.muted, $style.hint]">
		{{ t(APP_ID, 'A check that only observes blocks nobody, also after learning mode ended.') }}
	</p>

	<NcDialog
		v-model:open="asking"
		:name="t(APP_ID, 'Never block {address}?', { address: target ?? '' })"
		:message="t(APP_ID, 'The address is added to the brute-force allowlist of Nextcloud. It is then never blocked or slowed down, and attacks from it are not recorded. Only do this for an address you know, such as your office.')"
		:buttons="buttons"
		size="normal" />
</template>

<style module>
.people,
.sources {
	composes: plainList from '../../styles/shared.module.css';
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-3);
}

.sources {
	gap: var(--ids-space-2);
}

.person {
	display: grid;
	grid-template-columns: minmax(0, 1fr) minmax(0, 2.5fr);
	gap: var(--ids-space-1) var(--ids-space-4);
	padding-bottom: var(--ids-space-3);
	border-bottom: 1px solid var(--color-border);
}

.person__name {
	display: flex;
	flex-wrap: wrap;
	align-content: flex-start;
	gap: 0 var(--ids-space-1);
	line-height: 30px;
	overflow-wrap: anywhere;
}

.source {
	display: flex;
	flex-direction: column;
}

.line {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: 0 var(--ids-space-2);
	min-height: 30px;
}

.line code {
	overflow-wrap: anywhere;
}

.line > :last-child:not(:first-child) {
	margin-inline-start: auto;
}

.muted {
	composes: muted from '../../styles/shared.module.css';
}

.hint {
	margin: 0;
	font-size: 0.92em;
}

@media (max-width: 600px) {
	.person {
		grid-template-columns: minmax(0, 1fr);
	}
}
</style>
