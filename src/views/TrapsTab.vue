<!--
  - SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
  - SPDX-License-Identifier: AGPL-3.0-or-later
-->

<script setup lang="ts">
import NcNoteCard from '@nextcloud/vue/components/NcNoteCard'
import BlocklistsPanel from '../components/blocks/BlocklistsPanel.vue'
import FoldList from '../components/common/FoldList.vue'
import SkeletonBlock from '../components/common/SkeletonBlock.vue'
import DecoyCredentials from '../components/decoys/DecoyCredentials.vue'
import ReservedNamesCard from '../components/decoys/ReservedNamesCard.vue'
import TrapPathsCard from '../components/decoys/TrapPathsCard.vue'
import { useTraps } from '../stores/blocks.ts'
import { APP_ID } from '../utils/format.ts'
import { t } from '../utils/l10n.ts'

const { data: traps, error } = useTraps({ failure: () => t(APP_ID, 'The decoys could not be loaded. Please reload the page.') })
</script>

<template>
	<div :class="$style.traps">
		<p :class="$style.traps__intro">
			{{ t(APP_ID, 'Only an attacker touches a trap, so touching one blocks the address at once. The lists are published by others and name networks known for attacks.') }}
		</p>
		<NcNoteCard v-if="error" type="error" :text="error" />
		<FoldList>
			<template v-if="traps !== null">
				<TrapPathsCard id="traps-paths" :paths="traps.trapPaths" :check="traps.trapCheck" />
				<ReservedNamesCard id="traps-reserved" :reserved="traps.reservedNames" :check="traps.reservedCheck" />
				<DecoyCredentials
					id="traps-decoys"
					:decoys="traps.decoys"
					:check="traps.decoyCheck"
					:collisions="traps.decoyCollisions"
					:limits="traps.limits" />
			</template>
			<div v-else-if="!error" :class="$style.traps__skeleton" aria-busy="true">
				<SkeletonBlock v-for="i in 3" :key="i" height="40px" />
			</div>
			<BlocklistsPanel id="traps-lists" />
		</FoldList>
	</div>
</template>

<style module>
.traps {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-4);
}

.traps__intro {
	composes: muted from '../styles/shared.module.css';
	margin: 0;
	max-width: 80ch;
	line-height: 1.5;
}

.traps__skeleton {
	display: flex;
	flex-direction: column;
	gap: var(--ids-space-3);
	padding: var(--ids-space-4) var(--ids-space-5);
}
</style>
