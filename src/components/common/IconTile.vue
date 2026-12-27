<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import { computed } from 'vue'
import NcIconSvgWrapper from '@nextcloud/vue/components/NcIconSvgWrapper'

/** An icon on a tinted square, so that a topic is found again at a glance. It is decoration: the text next to it says the same. */
const props = defineProps<{
	/** The path of the icon */
	path: string
	/** Colour is for a state; without one the tile has the light accent colour */
	tone?: 'accent' | 'neutral' | 'success' | 'info' | 'warning' | 'error'
	size?: 'normal' | 'large'
}>()

const large = computed(() => props.size === 'large')
</script>

<template>
	<span :class="[$style.tile, $style[`tile_${tone ?? 'accent'}`], { [$style.tile_large]: large }]" aria-hidden="true">
		<NcIconSvgWrapper inline :path="path" :size="large ? 28 : 20" />
	</span>
</template>

<style module>
.tile {
	--tile-background: var(--color-primary-element-light);
	--tile-color: var(--color-primary-element-light-text);
	display: inline-flex;
	flex: 0 0 auto;
	align-items: center;
	justify-content: center;
	width: 36px;
	height: 36px;
	border-radius: var(--border-radius-large);
	background-color: var(--tile-background);
	color: var(--tile-color);
}

.tile_large {
	width: 52px;
	height: 52px;
}

.tile_neutral {
	--tile-background: var(--color-background-dark);
	--tile-color: var(--color-text-maxcontrast);
}

.tile_success {
	--tile-background: color-mix(in srgb, var(--color-element-success, var(--color-success)) 15%, var(--color-main-background));
	--tile-color: var(--color-success-text);
}

.tile_info {
	--tile-background: color-mix(in srgb, var(--color-element-info, var(--color-info)) 15%, var(--color-main-background));
	--tile-color: var(--color-info-text);
}

.tile_warning {
	--tile-background: color-mix(in srgb, var(--color-element-warning, var(--color-warning)) 16%, var(--color-main-background));
	--tile-color: var(--color-warning-text);
}

.tile_error {
	--tile-background: color-mix(in srgb, var(--color-element-error, var(--color-error)) 14%, var(--color-main-background));
	--tile-color: var(--color-error-text);
}
</style>
