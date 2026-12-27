<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import TimeStamp from './TimeStamp.vue'
import TranslatedText from './TranslatedText.vue'
import { APP_ID, formatMoment } from '../../utils/format.ts'
import { t } from '../../utils/l10n.ts'

const props = defineProps<{
	/** When the block ends, Unix time in seconds */
	timestamp: number
	/** "Until … (in 4 hr.)", for the rows of a list of blocks */
	short?: boolean
}>()

const text = props.short
	// TRANSLATORS For example "Until 18:32 (in 4 hr.)", in a list of blocks
	? t(APP_ID, 'Until {time} ({relative})')
	// TRANSLATORS For example "Blocked until 18:32 (in 4 hours)"
	: t(APP_ID, 'Blocked until {time} ({relative})')
</script>

<template>
	<TranslatedText :text="text">
		<template #time>
			{{ formatMoment(timestamp) }}
		</template>
		<template #relative>
			<TimeStamp :timestamp="timestamp" :short="short" />
		</template>
	</TranslatedText>
</template>
