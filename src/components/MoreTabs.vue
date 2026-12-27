<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { TabDefinition } from '../extensions.ts'

import { mdiChevronDown } from '@mdi/js'
import NcActionButton from '@nextcloud/vue/components/NcActionButton'
import NcActions from '@nextcloud/vue/components/NcActions'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'
import { APP_ID } from '../utils/format.ts'
import { t } from '../utils/l10n.ts'

defineProps<{
	/** The tabs that do not fit into the bar */
	tabs: TabDefinition[]
	/** Counts shown next to tab names, by tab id */
	counts?: Record<string, number>
}>()

const emit = defineEmits<{
	/** The tab to open */
	pick: [id: string]
}>()
</script>

<template>
	<NcActions
		variant="tertiary"
		:menuName="t(APP_ID, 'More')"
		:aria-label="t(APP_ID, 'More tabs')"
		data-test="more-tabs">
		<template #icon>
			<NcIconSvgWrapper :path="mdiChevronDown" :size="20" />
		</template>
		<NcActionButton
			v-for="tab in tabs"
			:key="tab.id"
			closeAfterClick
			@click="emit('pick', tab.id)">
			<template #icon>
				<NcIconSvgWrapper :path="tab.icon" :size="20" />
			</template>
			{{ tab.name() }}{{ counts?.[tab.id] ? ` (${counts[tab.id]})` : '' }}
		</NcActionButton>
	</NcActions>
</template>
