<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { Severity } from '../../types.ts'

import { computed } from 'vue'
import { severityLabel } from '../../store.ts'
import { APP_ID } from '../../utils/format.ts'
import { t } from '../../utils/l10n.ts'

const props = defineProps<{
	severity: Severity
}>()

const label = computed(() => severityLabel(props.severity))
</script>

<template>
	<span :class="[$style.pill, $style[`pill_${severity}`]]">
		<span :class="$style.pill__dot" aria-hidden="true" />
		<span class="hidden-visually">{{ t(APP_ID, 'Severity:') }}</span>
		{{ label }}
	</span>
</template>

<style module>
.pill {
	--pill-color: var(--color-text-maxcontrast);
	--pill-tint: var(--color-text-maxcontrast);
	display: inline-flex;
	align-items: center;
	gap: var(--ids-space-1-5);
	padding-block: var(--ids-space-half);
	padding-inline: var(--ids-space-2);
	border: 1px solid color-mix(in srgb, var(--pill-tint) 40%, var(--color-main-background));
	border-radius: var(--border-radius-pill, 100px);
	color: var(--pill-color);
	font-size: 0.85em;
	line-height: 1.4;
	white-space: nowrap;
}

.pill__dot {
	width: 7px;
	height: 7px;
	border-radius: 50%;
	background-color: var(--pill-tint);
}

/* Only what needs attention has a colour */
.pill_high,
.pill_critical {
	background-color: color-mix(in srgb, var(--pill-tint) 16%, var(--color-main-background));
	font-weight: 600;
}

.pill_high {
	--pill-color: var(--color-warning-text);
	--pill-tint: var(--color-element-warning, var(--color-warning));
}

.pill_critical {
	--pill-color: var(--color-error-text);
	--pill-tint: var(--color-element-error, var(--color-error));
}
</style>
