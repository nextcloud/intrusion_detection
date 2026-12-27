<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { UndoNote } from '../types.ts'

import { mdiCheck, mdiInformationOutline } from '@mdi/js'
import { useId } from 'vue'
import NcButton from '@nextcloud/vue/components/NcButton'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import { APP_ID } from '../../utils/format.ts'
import { t } from '../../utils/l10n.ts'

/** What taking "No, it was not me" back undid, and what it could not */
defineProps<{
	note: UndoNote
}>()

const emit = defineEmits<{
	/** The user closed the note */
	close: []
}>()

const id = useId()
</script>

<template>
	<li
		:class="$style.note"
		role="group"
		:aria-labelledby="`${id}-title`"
		:data-test="`undone-${note.id}`">
		<h4 :id="`${id}-title`" :class="$style.note__title">
			{{ t(APP_ID, 'You took your answer back') }}
		</h4>
		<p :class="$style.note__text">
			{{ t(APP_ID, 'The question is open again. If it was you, answer "Yes, it was me".') }}
		</p>
		<ul :class="$style.note__list">
			<li
				v-for="line in note.restored"
				:key="line"
				:class="$style.note__line"
				data-test="restored">
				<NcIconSvgWrapper :path="mdiCheck" :size="18" :class="$style.note__check" />
				<span>{{ line }}</span>
			</li>
			<li
				v-for="line in note.kept"
				:key="line"
				:class="$style.note__line"
				data-test="kept">
				<NcIconSvgWrapper :path="mdiInformationOutline" :size="18" :class="$style.note__info" />
				<span>{{ line }}</span>
			</li>
		</ul>
		<div>
			<NcButton variant="tertiary" data-test="undone-close" @click="emit('close')">
				{{ t(APP_ID, 'Close') }}
			</NcButton>
		</div>
	</li>
</template>

<style module>
.note {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-2);
	padding: var(--ids-space-4);
	border: 1px solid var(--color-border);
	border-radius: var(--border-radius-large);
	background-color: var(--color-main-background);
}

.note__title {
	margin: 0;
	font-size: 1em;
	font-weight: 600;
	line-height: 1.4;
}

.note__text {
	margin: 0;
	max-width: 75ch;
	line-height: 1.5;
}

.note__list {
	composes: plainList from '../../styles/shared.module.css';
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-1);
}

.note__line {
	display: flex;
	align-items: flex-start;
	gap: var(--ids-space-2);
	line-height: 1.5;
}

.note__check {
	flex: 0 0 auto;
	color: var(--color-success-text);
}

.note__info {
	composes: muted from '../../styles/shared.module.css';
	flex: 0 0 auto;
}

@media (max-width: 480px) {
	.note {
		padding: var(--ids-space-3);
	}
}
</style>
