<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { AccountRestriction } from '../../types.ts'

import { computed, ref, useId } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import NcDialog from '@nextcloud/vue/components/NcDialog'
import NcNoteCard from '@nextcloud/vue/components/NcNoteCard'
import { useAction } from '../../composables/useAction.ts'
import { endAccountRestriction } from '../../services/api.ts'
import { APP_ID } from '../../utils/format.ts'
import { t } from '../../utils/l10n.ts'

const props = defineProps<{
	uid: string
	/** What applies to the account, in the words of the server */
	restrictions: AccountRestriction[]
}>()

const emit = defineEmits<{
	/** Something was ended: the list is out of date */
	changed: []
}>()

const id = useId()
const { busy, error, run } = useAction()
/** What the dialog asks about */
const asked = ref<AccountRestriction | null>(null)

const open = computed({
	get: () => asked.value !== null,
	set: (value: boolean) => {
		if (!value) {
			asked.value = null
		}
	},
})

const buttons = computed(() => [
	{ label: t(APP_ID, 'Cancel'), callback: () => undefined },
	{
		label: asked.value?.action ?? '',
		variant: 'primary' as const,
		callback: () => {
			if (asked.value !== null) {
				end(asked.value)
			}
		},
	},
])

/**
 * @param restriction - What to end
 */
async function end(restriction: AccountRestriction) {
	const ended = await run(restriction.kind, () => endAccountRestriction(props.uid, restriction.kind), {
		done: t(APP_ID, 'Done. This no longer applies to the account.'),
		fallback: t(APP_ID, 'This could not be ended. Please try again.'),
		inline: true,
	})
	if (ended) {
		emit('changed')
	}
}
</script>

<template>
	<section :class="$style.restrictions" data-test="account-restrictions">
		<h5 :class="$style.restrictions__heading">
			{{ t(APP_ID, 'What applies to this account') }}
		</h5>
		<ul :class="$style.restrictions__list">
			<li v-for="restriction in restrictions" :key="restriction.kind" :class="$style.restrictions__item">
				<span :id="`${id}-${restriction.kind}`">
					{{ restriction.text }}
					<span v-if="restriction.refusal" :class="$style.restrictions__muted">{{ restriction.refusal }}</span>
				</span>
				<NcButton
					v-if="restriction.canEnd"
					variant="tertiary"
					size="small"
					:disabled="busy !== null"
					:aria-describedby="`${id}-${restriction.kind}`"
					@click="asked = restriction">
					{{ restriction.action }}
				</NcButton>
			</li>
		</ul>
		<NcNoteCard v-if="error" type="error" :text="error" />

		<NcDialog
			v-if="asked"
			v-model:open="open"
			:name="asked.question"
			:message="asked.ending"
			:buttons="buttons"
			size="small" />
	</section>
</template>

<style module>
.restrictions {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-2);
}

.restrictions__heading {
	composes: eyebrow from '../../styles/shared.module.css';
	margin: 0;
}

.restrictions__list {
	composes: plainList from '../../styles/shared.module.css';
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-1);
}

.restrictions__item {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: var(--ids-space-3);
}

.restrictions__item > span {
	min-width: 0;
}

.restrictions__item > :last-child:not(span) {
	flex: none;
}

.restrictions__muted {
	color: var(--color-text-maxcontrast);
}
</style>
