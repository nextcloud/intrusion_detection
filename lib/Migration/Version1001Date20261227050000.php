<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\DB\Types;
use OCP\Migration\Attributes\AddColumn;
use OCP\Migration\Attributes\AddIndex;
use OCP\Migration\Attributes\ColumnType;
use OCP\Migration\Attributes\IndexType;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

/**
 * What an administrator decided about a detection: reviewed, or a false
 * alarm. The index finds the reviews of an account when it is deleted
 * ({@see \OCA\IntrusionDetection\Privacy\UserDataCleanup}).
 */
#[AddColumn(table: 'ids_detections', name: 'review', type: ColumnType::STRING, description: 'What an administrator decided: reviewed or false_alarm')]
#[AddColumn(table: 'ids_detections', name: 'review_note', type: ColumnType::STRING, description: 'The note the administrator wrote about it')]
#[AddColumn(table: 'ids_detections', name: 'reviewed_by', type: ColumnType::STRING, description: 'The administrator who decided')]
#[AddColumn(table: 'ids_detections', name: 'reviewed_at', type: ColumnType::BIGINT, description: 'When it was decided')]
#[AddIndex(table: 'ids_detections', type: IndexType::INDEX, description: 'Finds the reviews of an account, when it is deleted')]
class Version1001Date20261227050000 extends SimpleMigrationStep {
	/**
	 * @param Closure(): ISchemaWrapper $schemaClosure
	 */
	#[\Override]
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper {
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		$table = $schema->getTable('ids_detections');
		if ($table->hasColumn('review')) {
			return null;
		}
		$table->addColumn('review', Types::STRING, ['notnull' => false, 'length' => 16]);
		$table->addColumn('review_note', Types::STRING, ['notnull' => false, 'length' => 255]);
		$table->addColumn('reviewed_by', Types::STRING, ['notnull' => false, 'length' => 64]);
		$table->addColumn('reviewed_at', Types::BIGINT, ['notnull' => false, 'unsigned' => true]);
		$table->addIndex(['reviewed_by'], 'ids_det_reviewer');
		return $schema;
	}
}
