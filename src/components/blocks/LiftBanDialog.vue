<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { Ban } from '../../types.ts'

import { computed, ref, shallowRef, watch } from 'vue'
import NcDialog from '@nextcloud/vue/components/NcDialog'
import NcNoteCard from '@nextcloud/vue/components/NcNoteCard'
import NcTextArea from '@nextcloud/vue/components/NcTextArea'
import { useAction } from '../../composables/useAction.ts'
import { banLift, banLiftMany } from '../../store.ts'
import { APP_ID, formatAddress } from '../../utils/format.ts'
import { n, t } from '../../utils/l10n.ts'

const props = defineProps<{
	/** The blocks to lift; none closes the dialog */
	bans: Ban[]
}>()

const emit = defineEmits<{
	close: []
}>()

const note = ref('')
const { busy, error, run } = useAction()

/** The blocks still to lift: after some failed, only those */
const targets = shallowRef<Ban[]>([])
const single = computed(() => targets.value.length === 1 ? targets.value[0]! : null)
const isOpen = computed(() => targets.value.length > 0)
/** What was lifted and what not, when only some were */
const partial = ref<string | null>(null)

watch(() => props.bans.map((ban) => ban.id).join(), () => {
	targets.value = props.bans
	note.value = ''
	error.value = null
	partial.value = null
}, { immediate: true })

const open = computed({
	get: () => isOpen.value,
	set: (value: boolean) => {
		if (!value) {
			emit('close')
		}
	},
})

const buttons = computed(() => [
	{ label: t(APP_ID, 'Cancel'), callback: () => undefined },
	// Returning false keeps the dialog open; the form's submit event does the work.
	{ label: n(APP_ID, 'Lift block', 'Lift %n blocks', targets.value.length), variant: 'primary' as const, type: 'submit' as const, disabled: note.value.trim() === '' || busy.value !== null, callback: () => false },
])

/**
 * Lift the blocks with the note. When some fail, the dialog stays open for them.
 */
async function submit() {
	if (!isOpen.value || note.value.trim() === '') {
		return
	}
	if (single.value === null) {
		await submitSeveral(targets.value)
		return
	}
	const ban = single.value
	const lifted = await run('lift', () => banLift(ban.id, note.value.trim()), {
		done: (result) => t(APP_ID, 'The block of {address} was lifted.', { address: formatAddress(result.cidr) }),
		fallback: t(APP_ID, 'The block could not be lifted. Please try again.'),
		inline: true,
	})
	if (lifted) {
		emit('close')
	}
}

/**
 * @param bans - The blocks
 */
async function submitSeveral(bans: Ban[]) {
	partial.value = null
	let failed = 0
	const worked = await run('lift', () => banLiftMany(bans.map((ban) => ban.id), note.value.trim()), {
		done: (result) => {
			failed = result.failed.length
			if (failed > 0) {
				const addresses = new Map(bans.map((ban) => [ban.id, formatAddress(ban.cidr)]))
				partial.value = [
					n(APP_ID, '%n block was lifted.', '%n blocks were lifted.', result.lifted.length),
					...result.failed.map(({ id, message }) => t(APP_ID, '{address}: {problem}', { address: addresses.get(id) ?? id, problem: message })),
				].join('\n')
				targets.value = bans.filter((ban) => result.failed.some(({ id }) => id === ban.id))
				return ''
			}
			return n(APP_ID, '%n block was lifted.', '%n blocks were lifted.', result.lifted.length)
		},
		fallback: t(APP_ID, 'The blocks could not be lifted. Please try again.'),
		inline: true,
	})
	if (worked && failed === 0) {
		emit('close')
	}
}
</script>

<template>
	<NcDialog
		v-model:open="open"
		:name="single ? t(APP_ID, 'Lift the block of {address}?', { address: formatAddress(single.cidr) }) : n(APP_ID, 'Lift %n block?', 'Lift %n blocks?', targets.length)"
		isForm
		:buttons="buttons"
		size="normal"
		@submit="submit">
		<div :class="$style.dialog">
			<p>{{ single ? t(APP_ID, 'Visitors from this address can reach the server again at once. If the address attacks again, the next block lasts longer.') : t(APP_ID, 'Visitors from these addresses can reach the server again at once. If an address attacks again, its next block lasts longer.') }}</p>
			<NcTextArea
				v-model="note"
				:label="single ? t(APP_ID, 'Why are you lifting it?') : t(APP_ID, 'Why are you lifting them?')"
				:helperText="single ? t(APP_ID, 'Required. Kept with the block and in the audit log.') : t(APP_ID, 'Required. Kept with each block and in the audit log.')"
				resize="vertical"
				required />
			<NcNoteCard v-if="partial" type="warning" data-test="lift-partial">
				<p :class="$style.dialog__partial">
					{{ partial }}
				</p>
			</NcNoteCard>
			<NcNoteCard v-if="error" type="error" :text="error" />
		</div>
	</NcDialog>
</template>

<style module>
.dialog {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-3);
	padding-bottom: var(--ids-space-2);
}

.dialog p {
	margin: 0;
	line-height: 1.5;
}

.dialog .dialog__partial {
	white-space: pre-line;
}
</style>
