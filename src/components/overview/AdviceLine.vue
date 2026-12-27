<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { mdiLightbulbOnOutline } from '@mdi/js'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import { APP_ID } from '../../utils/format.ts'
import { t } from '../../utils/l10n.ts'

defineProps<{
	/** What the administrator can do about a detection, as a sentence */
	advice: string
}>()
</script>

<template>
	<p :class="$style.advice" data-test="advice">
		<NcIconSvgWrapper
			:class="$style.advice__icon"
			:path="mdiLightbulbOnOutline"
			:size="18"
			inline />
		<span>
			<span class="hidden-visually">{{ t(APP_ID, 'What you can do:') }}</span>
			{{ advice }}
		</span>
	</p>
</template>

<style module>
.advice {
	display: flex;
	gap: var(--ids-space-2);
	margin: 0;
	max-width: 80ch;
	line-height: 1.5;
}

.advice__icon {
	flex: none;
	color: var(--color-text-maxcontrast);
}
</style>
