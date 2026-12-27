<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import type { DetectionOutcome } from '../../types.ts'

import { computed } from 'vue'
import { outcomeLabel } from '../../utils/format.ts'

/** What Nextcloud did about a detection, in one word */
const props = defineProps<{
	outcome: DetectionOutcome
}>()

const label = computed(() => outcomeLabel(props.outcome))
</script>

<template>
	<span :class="[$style.badge, $style[`badge_${outcome}`]]" data-test="outcome">{{ label }}</span>
</template>

<style module>
.badge {
	display: inline-block;
	padding-inline: var(--ids-space-2);
	border: 1px solid transparent;
	border-radius: var(--border-radius-element);
	color: var(--color-text-maxcontrast);
	font-size: 0.85em;
	line-height: 22px;
	white-space: nowrap;
}

/* No colour of their own: colour is for the severity. A dashed border says that nothing was done. */
.badge_acted {
	background-color: var(--color-background-dark);
	color: var(--color-main-text);
}

.badge_notified,
.badge_recorded {
	border-color: var(--color-border);
}

.badge_observed {
	border-style: dashed;
	border-color: var(--color-border-dark, var(--color-border));
}
</style>
