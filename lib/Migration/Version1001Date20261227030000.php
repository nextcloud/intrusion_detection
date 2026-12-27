<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\Migration\Attributes\AddIndex;
use OCP\Migration\Attributes\IndexType;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

/**
 * Deleting an account takes it out of the changes it made to other accounts
 * ({@see \OCA\IntrusionDetection\Privacy\UserDataCleanup}). Without this
 * index, each deleted account read the whole history of security changes.
 */
#[AddIndex(table: 'ids_security_changes', type: IndexType::INDEX, description: 'Finds the changes an account made, when it is deleted')]
class Version1001Date20261227030000 extends SimpleMigrationStep {
	/**
	 * @param Closure(): ISchemaWrapper $schemaClosure
	 */
	#[\Override]
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper {
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		$table = $schema->getTable('ids_security_changes');
		if ($table->hasIndex('ids_sc_actor')) {
			return null;
		}
		$table->addIndex(['actor_uid'], 'ids_sc_actor');
		return $schema;
	}
}
