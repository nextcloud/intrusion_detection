<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { Detection, ReviewState } from '../../types.ts'

import { mdiBellOffOutline, mdiCheck } from '@mdi/js'
import { computed, ref } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import NcDialog from '@nextcloud/vue/components/NcDialog'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import NcNoteCard from '@nextcloud/vue/components/NcNoteCard'
import NcTextField from '@nextcloud/vue/components/NcTextField'
import TimeStamp from '../common/TimeStamp.vue'
import { useAction } from '../../composables/useAction.ts'
import { state as page } from '../../store.ts'
import { decideDetection } from '../../stores/overview.ts'
import { APP_ID } from '../../utils/format.ts'
import { t } from '../../utils/l10n.ts'

/** What an administrator decided about a detection, and the buttons to decide, which read-only access does not have */
const props = defineProps<{
	detection: Detection
}>()

const MAX_NOTE = 255

const { busy, error, run } = useAction()
/** The decision the dialog asks a note for */
const deciding = ref<'reviewed' | 'false_alarm' | null>(null)
const note = ref('')

const review = computed(() => props.detection.review)
const sentence = computed(() => {
	const by = review.value?.by
	if (review.value?.state === 'false_alarm') {
		return by ? t(APP_ID, 'Marked as a false alarm by {admin}', { admin: by }) : t(APP_ID, 'Marked as a false alarm')
	}
	return by ? t(APP_ID, 'Reviewed by {admin}', { admin: by }) : t(APP_ID, 'Reviewed')
})

const open = computed({
	get: () => deciding.value !== null,
	set: (value: boolean) => {
		if (!value) {
			deciding.value = null
		}
	},
})

const buttons = computed(() => [
	{ label: t(APP_ID, 'Cancel'), callback: () => undefined },
	// Returning false keeps the dialog open; the form's submit event does the work.
	{ label: deciding.value === 'false_alarm' ? t(APP_ID, 'Mark as false alarm') : t(APP_ID, 'Mark as reviewed'), variant: 'primary' as const, type: 'submit' as const, disabled: busy.value !== null, callback: () => false },
])

/**
 * Ask for the note.
 *
 * @param state - The decision
 */
function ask(state: 'reviewed' | 'false_alarm') {
	note.value = ''
	error.value = null
	deciding.value = state
}

/**
 * @param state - The decision
 */
async function decide(state: ReviewState) {
	const saved = await run('review', () => decideDetection(props.detection.id, state, state === 'open' ? '' : note.value.trim()), {
		done: state === 'open' ? t(APP_ID, 'The detection is open again.') : t(APP_ID, 'Your decision was saved.'),
		fallback: t(APP_ID, 'Your decision could not be saved. Please try again.'),
		inline: true,
	})
	if (saved) {
		deciding.value = null
	}
}
</script>

<template>
	<div v-if="review || !page.readOnly" :class="$style.review" data-test="detection-review">
		<template v-if="review">
			<span :class="$style.review__state" data-test="review-state">
				{{ sentence }} <TimeStamp v-if="review.at" :timestamp="review.at" />
			</span>
			<span v-if="review.note" :class="$style.review__note" data-test="review-note">{{ review.note }}</span>
			<NcButton
				v-if="!page.readOnly"
				variant="tertiary"
				size="small"
				data-test="review-open"
				:disabled="busy !== null"
				@click="decide('open')">
				{{ t(APP_ID, 'Open again') }}
			</NcButton>
		</template>
		<template v-else>
			<NcButton
				variant="tertiary"
				size="small"
				data-test="review-reviewed"
				@click="ask('reviewed')">
				<template #icon>
					<NcIconSvgWrapper :path="mdiCheck" :size="18" />
				</template>
				{{ t(APP_ID, 'Mark as reviewed') }}
			</NcButton>
			<NcButton
				variant="tertiary"
				size="small"
				data-test="review-false-alarm"
				@click="ask('false_alarm')">
				<template #icon>
					<NcIconSvgWrapper :path="mdiBellOffOutline" :size="18" />
				</template>
				{{ t(APP_ID, 'False alarm') }}
			</NcButton>
		</template>
		<NcNoteCard v-if="error && !open" type="error" :text="error" />

		<NcDialog
			v-model:open="open"
			:name="deciding === 'false_alarm' ? t(APP_ID, 'Was this a false alarm?') : t(APP_ID, 'Mark this detection as reviewed?')"
			isForm
			:buttons="buttons"
			size="normal"
			@submit="deciding && decide(deciding)">
			<div :class="$style.dialog">
				<p>
					{{ deciding === 'false_alarm'
						? t(APP_ID, 'This is only a note for you and the other administrators. Blocks stay, and the check works as before. To change that, lift the block or adjust the check.')
						: t(APP_ID, 'The other administrators see that you looked at it. Nothing else changes.') }}
				</p>
				<NcTextField
					v-model="note"
					:label="t(APP_ID, 'Note (optional)')"
					:maxlength="MAX_NOTE"
					autocomplete="off" />
				<NcNoteCard v-if="error" type="error" :text="error" />
			</div>
		</NcDialog>
	</div>
</template>

<style module>
.review {
	display: flex;
	flex-wrap: wrap;
	align-items: center;
	gap: var(--ids-space-1) var(--ids-space-2);
}

.review__state {
	composes: muted from '../../styles/shared.module.css';
}

.review__note {
	overflow-wrap: anywhere;
}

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
</style>
