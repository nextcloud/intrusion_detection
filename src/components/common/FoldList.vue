<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { provide } from 'vue'

/**
 * Section cards as one list: each is a line with its name and how it is set,
 * and opens where it is.
 */
defineSlots<{
	default: () => unknown
}>()

provide('ids-fold-sections', true)
</script>

<template>
	<div :class="$style.list" data-test="fold-list">
		<slot />
	</div>
</template>

<style module>
.list {
	composes: card from '../../styles/shared.module.css';
	display: flex;
	flex-direction: column;
	min-width: 0;
	overflow: clip;
}

.list > :not(:last-child) {
	border-bottom: 1px solid var(--color-border);
}
</style>
