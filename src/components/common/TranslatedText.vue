<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { computed } from 'vue'
import { splitPlaceholders } from '../../utils/l10n.ts'

const props = defineProps<{
	/** A translated text whose `{name}` placeholders are left in it */
	text: string
}>()

/** One slot per placeholder, with the element that takes its place */
const slots = defineSlots<Record<string, () => unknown>>()

const parts = computed(() => splitPlaceholders(props.text, Object.keys(slots)))
</script>

<template>
	<!-- A whole sentence for the translators, with elements inside it and without v-html -->
	<span>
		<template v-for="(part, index) in parts" :key="index">
			<slot v-if="part.name !== undefined" :name="part.name" />
			<template v-else>{{ part.text }}</template>
		</template>
	</span>
</template>
