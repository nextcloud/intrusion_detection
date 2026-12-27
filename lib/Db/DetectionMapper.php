<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Db;

use OCA\IntrusionDetection\Net\SourceKey;
use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Db\QBMapper;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;

/**
 * @template-extends QBMapper<Detection>
 */
class DetectionMapper extends QBMapper {
	public const TABLE = 'ids_detections';

	public function __construct(IDBConnection $db) {
		parent::__construct($db, self::TABLE, Detection::class);
	}

	/**
	 * The most recent detection with this merge key seen since the given time.
	 */
	public function findMergeable(string $mergeKey, int $since): ?Detection {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')
			->from(self::TABLE)
			->where($qb->expr()->eq('merge_key', $qb->createNamedParameter($mergeKey)))
			->andWhere($qb->expr()->gte('last_seen_at', $qb->createNamedParameter($since, IQueryBuilder::PARAM_INT)))
			->orderBy('last_seen_at', 'DESC')
			->setMaxResults(1);
		$entities = $this->findEntities($qb);
		return $entities[0] ?? null;
	}

	/**
	 * Which of the given checks had an enforced detection for the address
	 * that was seen since a time: the address itself for IPv4, its /64 for
	 * IPv6. Detections only observed (learning mode, Observe) do not count.
	 *
	 * @param list<string> $checkIds
	 * @return list<string> check ids
	 */
	public function checksSeenFrom(SourceKey $source, array $checkIds, int $since): array {
		if ($checkIds === []) {
			return [];
		}
		$qb = $this->db->getQueryBuilder();
		$qb->selectDistinct('check_id')
			->from(self::TABLE)
			->where($source->family === 4
				? $qb->expr()->eq('ip', $qb->createNamedParameter($source->ip))
				: $qb->expr()->eq('net_key', $qb->createNamedParameter($source->netKey)))
			->andWhere($qb->expr()->in('check_id', $qb->createNamedParameter($checkIds, IQueryBuilder::PARAM_STR_ARRAY)))
			->andWhere($qb->expr()->gte('last_seen_at', $qb->createNamedParameter($since, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('enforced', $qb->createNamedParameter(true, IQueryBuilder::PARAM_BOOL)));
		$result = $qb->executeQuery();
		$ids = [];
		while (($id = $result->fetchOne()) !== false) {
			$ids[] = (string)$id;
		}
		$result->closeCursor();
		sort($ids);
		return $ids;
	}

	/**
	 * @throws DoesNotExistException
	 */
	public function findById(string $id): Detection {
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')
			->from(self::TABLE)
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id)));
		return $this->findEntity($qb);
	}

	/**
	 * @return list<Detection> newest first
	 */
	public function findList(DetectionFilter $filter): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('d.*')->from(self::TABLE, 'd');
		$this->applyFilter($qb, $filter);
		$qb->orderBy('d.created_at', 'DESC')
			->addOrderBy('d.id', 'DESC')
			->setMaxResults($filter->limit)
			->setFirstResult($filter->offset);
		return $this->findEntities($qb);
	}

	public function count(DetectionFilter $filter): int {
		$qb = $this->db->getQueryBuilder();
		$qb->select($qb->func()->count('*', 'n'))->from(self::TABLE, 'd');
		$this->applyFilter($qb, $filter);
		$result = $qb->executeQuery();
		$count = (int)$result->fetchOne();
		$result->closeCursor();
		return $count;
	}

	/**
	 * The id of the latest detection, "0" without any.
	 */
	public function lastId(): string {
		$qb = $this->db->getQueryBuilder();
		$qb->select($qb->func()->max('id'))->from(self::TABLE);
		$result = $qb->executeQuery();
		$id = $result->fetchOne();
		$result->closeCursor();
		return $id === false || $id === null ? '0' : (string)$id;
	}

	/**
	 * @param list<string> $ids
	 * @return list<Detection> in id order
	 */
	public function findByIds(array $ids): array {
		if ($ids === []) {
			return [];
		}
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')
			->from(self::TABLE)
			->where($qb->expr()->in('id', $qb->createNamedParameter($ids, IQueryBuilder::PARAM_STR_ARRAY)))
			->orderBy('id', 'ASC');
		return $this->findEntities($qb);
	}

	/**
	 * Record a user's answer to "Was this you?", only if the detection is
	 * theirs and has no answer yet, in one statement.
	 *
	 * @param Detection::VERDICT_* $verdict
	 * @return bool whether this answer was recorded
	 */
	public function setVerdict(string $id, string $uid, string $verdict, int $now): bool {
		$qb = $this->db->getQueryBuilder();
		$qb->update(self::TABLE)
			->set('user_verdict', $qb->createNamedParameter($verdict))
			->set('verdict_at', $qb->createNamedParameter($now, IQueryBuilder::PARAM_INT))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id)))
			->andWhere($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->isNull('user_verdict'));
		return $qb->executeStatement() === 1;
	}

	/**
	 * Take the user's answer back, unless it is another one by now or older
	 * than `$since`. Of several requests at once, one succeeds.
	 *
	 * @param Detection::VERDICT_* $verdict
	 * @return bool whether the detection waits for an answer again
	 */
	public function clearVerdict(string $id, string $uid, string $verdict, int $since): bool {
		$qb = $this->db->getQueryBuilder();
		$qb->update(self::TABLE)
			->set('user_verdict', $qb->createNamedParameter(null, IQueryBuilder::PARAM_NULL))
			->set('verdict_at', $qb->createNamedParameter(null, IQueryBuilder::PARAM_NULL))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id)))
			->andWhere($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('user_verdict', $qb->createNamedParameter($verdict)))
			->andWhere($qb->expr()->gte('verdict_at', $qb->createNamedParameter($since, IQueryBuilder::PARAM_INT)));
		return $qb->executeStatement() === 1;
	}

	/**
	 * Write a merged hit: the changed fields, with `hits` raised by `$hits`
	 * and `last_seen_at` moved on to `$seenAt`, in one statement that keeps
	 * the hits other requests add at the same time ({@see addHits()}). The
	 * entity takes the new values and has no changed field afterwards.
	 */
	public function updateMerged(Detection $detection, int $hits, int $seenAt): void {
		$qb = $this->db->getQueryBuilder();
		$qb->update(self::TABLE);
		foreach (array_keys($detection->getUpdatedFields()) as $property) {
			if (in_array($property, ['id', 'hits', 'lastSeenAt'], true)) {
				continue;
			}
			$qb->set($detection->propertyToColumn($property), $qb->createNamedParameter($detection->{'get' . ucfirst($property)}(), $this->getParameterTypeForProperty($detection, $property)));
		}
		$this->countHits($qb, $hits, $seenAt)
			->where($qb->expr()->eq('id', $qb->createNamedParameter((string)$detection->getId())))
			->executeStatement();
		$detection->setHits((int)$detection->getHits() + $hits);
		$detection->setLastSeenAt(max((int)$detection->getLastSeenAt(), $seenAt));
		$detection->resetUpdatedFields();
	}

	/**
	 * Add hits to a detection and move its `last_seen_at` on to `$seenAt`,
	 * unless it is later already.
	 */
	public function addHits(string $id, int $hits, int $seenAt): void {
		$qb = $this->db->getQueryBuilder();
		$qb->update(self::TABLE);
		$this->countHits($qb, $hits, $seenAt)
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id)))
			->executeStatement();
	}

	private function countHits(IQueryBuilder $qb, int $hits, int $seenAt): IQueryBuilder {
		$lastSeen = $qb->getColumnName('last_seen_at');
		$seen = $qb->createNamedParameter($seenAt, IQueryBuilder::PARAM_INT);
		return $qb->set('hits', $qb->func()->add('hits', $qb->createNamedParameter($hits, IQueryBuilder::PARAM_INT)))
			->set('last_seen_at', $qb->createFunction('CASE WHEN ' . $lastSeen . ' < ' . $seen . ' THEN ' . $seen . ' ELSE ' . $lastSeen . ' END'));
	}

	/**
	 * Detections of an account, or of an address, that were active in a
	 * period: started before its end and last seen after its start. An
	 * account matches the detections recorded for it
	 * ({@see DetectionAccountMapper}): its own and those that named it, which
	 * callers check in the decoded facts. An address matches by `ip`, an IPv6
	 * network by `net_key`. Oldest first, after a detection for the next page.
	 *
	 * @return list<Detection>
	 */
	public function findForIncident(?string $uid, ?string $ip, ?string $netKey, int $since, int $until, int $limit, ?Detection $after = null): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('d.*')->from(self::TABLE, 'd');
		if ($uid !== null) {
			$qb->innerJoin('d', DetectionAccountMapper::TABLE, 'a', $qb->expr()->eq('a.detection_id', 'd.id'))
				->where($qb->expr()->eq('a.uid', $qb->createNamedParameter($uid)));
		} elseif ($ip !== null) {
			$qb->where($qb->expr()->eq('d.ip', $qb->createNamedParameter($ip)));
		} elseif ($netKey !== null) {
			$qb->where($qb->expr()->eq('d.net_key', $qb->createNamedParameter($netKey)));
		} else {
			return [];
		}
		$qb->andWhere($qb->expr()->lte('d.created_at', $qb->createNamedParameter($until, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->gte('d.last_seen_at', $qb->createNamedParameter($since, IQueryBuilder::PARAM_INT)));
		self::after($qb, $after);
		$qb->orderBy('d.created_at', 'ASC')
			->addOrderBy('d.id', 'ASC')
			->setMaxResults($limit);
		return $this->findEntities($qb);
	}

	/**
	 * Detections of one check created in a period, oldest first, after a
	 * detection for the next page: of an account (recorded for it, e.g. as
	 * the actor of an administration change), or whose explanation contains
	 * a text. Callers check the decoded facts as well, as the account or the
	 * text may also occur elsewhere.
	 *
	 * @return list<Detection>
	 */
	public function findOfCheckFor(string $checkId, ?string $uid, ?string $jsonText, int $since, int $until, int $limit, ?Detection $after = null): array {
		$qb = $this->db->getQueryBuilder();
		$qb->select('d.*')
			->from(self::TABLE, 'd')
			->where($qb->expr()->eq('d.check_id', $qb->createNamedParameter($checkId)))
			->andWhere($qb->expr()->gte('d.created_at', $qb->createNamedParameter($since, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->lte('d.created_at', $qb->createNamedParameter($until, IQueryBuilder::PARAM_INT)));
		if ($uid !== null) {
			$qb->innerJoin('d', DetectionAccountMapper::TABLE, 'a', $qb->expr()->eq('a.detection_id', 'd.id'))
				->andWhere($qb->expr()->eq('a.uid', $qb->createNamedParameter($uid)));
		}
		if ($jsonText !== null) {
			$qb->andWhere($qb->expr()->like('d.explanation', $qb->createNamedParameter('%' . $this->db->escapeLikeParameter($jsonText) . '%')));
		}
		self::after($qb, $after);
		$qb->orderBy('d.created_at', 'ASC')
			->addOrderBy('d.id', 'ASC')
			->setMaxResults($limit);
		return $this->findEntities($qb);
	}

	/**
	 * Only rows after a detection in (created_at, id) order.
	 */
	private static function after(IQueryBuilder $qb, ?Detection $after): void {
		if ($after === null) {
			return;
		}
		$createdAt = $qb->createNamedParameter((int)$after->getCreatedTime(), IQueryBuilder::PARAM_INT);
		$qb->andWhere($qb->expr()->orX(
			$qb->expr()->gt('d.created_at', $createdAt),
			$qb->expr()->andX(
				$qb->expr()->eq('d.created_at', $createdAt),
				$qb->expr()->gt('d.id', $qb->createNamedParameter((string)$after->getId())),
			),
		));
	}

	/**
	 * The key of a check, severity and enforcement in the running totals.
	 */
	public static function labelKey(string $checkId, string $severity, bool $enforced): string {
		return $checkId . '|' . $severity . '|' . ($enforced ? '1' : '0');
	}

	/**
	 * Delete the detections created before a time, in batches, with the
	 * accounts recorded for them.
	 */
	public function deleteCreatedBefore(int $before): int {
		return BatchedDelete::run(
			$this->db,
			self::TABLE,
			'id',
			'created_at',
			static fn (IQueryBuilder $qb): IQueryBuilder => $qb->where($qb->expr()->lt('created_at', $qb->createNamedParameter($before, IQueryBuilder::PARAM_INT))),
			beforeDelete: function (array $ids): void {
				$qb = $this->db->getQueryBuilder();
				$qb->delete(DetectionAccountMapper::TABLE)
					->where($qb->expr()->in('detection_id', $qb->createNamedParameter($ids, IQueryBuilder::PARAM_STR_ARRAY)))
					->executeStatement();
			},
		);
	}

	/**
	 * Join only the detections about an account or naming it, each once: the
	 * union of those recorded for it ({@see DetectionAccountMapper}) and of
	 * those with it as their own account, which old rows may have without a
	 * record. Each half is read through its own index, on every database.
	 */
	private function joinAccount(IQueryBuilder $qb, string $uid): void {
		$param = $qb->createNamedParameter($uid);
		$named = $this->db->getQueryBuilder();
		$named->select('detection_id')
			->from(DetectionAccountMapper::TABLE)
			->where($named->expr()->eq('uid', $param));
		$own = $this->db->getQueryBuilder();
		$own->select('id')
			->from(self::TABLE)
			->where($own->expr()->eq('uid', $param));
		$qb->innerJoin('d', $qb->createFunction('(' . $named->getSQL() . ' UNION ' . $own->getSQL() . ')'), 'm', $qb->expr()->eq('m.detection_id', 'd.id'));
	}

	private function applyFilter(IQueryBuilder $qb, DetectionFilter $filter): void {
		$expr = $qb->expr();
		if ($filter->account !== null) {
			$this->joinAccount($qb, $filter->account);
		}
		if ($filter->checkIds !== []) {
			$qb->andWhere($expr->in('d.check_id', $qb->createNamedParameter($filter->checkIds, IQueryBuilder::PARAM_STR_ARRAY)));
		}
		if ($filter->severities !== []) {
			$qb->andWhere($expr->in('d.severity', $qb->createNamedParameter($filter->severities, IQueryBuilder::PARAM_STR_ARRAY)));
		}
		if ($filter->uid !== null) {
			$qb->andWhere($expr->eq('d.uid', $qb->createNamedParameter($filter->uid)));
		}
		if ($filter->ip !== null) {
			$qb->andWhere($expr->eq('d.ip', $qb->createNamedParameter($filter->ip)));
		}
		if ($filter->enforced !== null) {
			$qb->andWhere($filter->enforced
				? $expr->eq('d.enforced', $qb->createNamedParameter(true, IQueryBuilder::PARAM_BOOL))
				: $expr->orX(
					$expr->eq('d.enforced', $qb->createNamedParameter(false, IQueryBuilder::PARAM_BOOL)),
					$expr->isNull('d.enforced'),
				));
		}
		if ($filter->since !== null) {
			$qb->andWhere($expr->gte('d.created_at', $qb->createNamedParameter($filter->since, IQueryBuilder::PARAM_INT)));
		}
		if ($filter->until !== null) {
			$qb->andWhere($expr->lte('d.created_at', $qb->createNamedParameter($filter->until, IQueryBuilder::PARAM_INT)));
		}
		if ($filter->afterId !== null) {
			$qb->andWhere($expr->gt('d.id', $qb->createNamedParameter($filter->afterId)));
		}
		if ($filter->answered !== null) {
			$qb->andWhere($filter->answered ? $expr->isNotNull('d.user_verdict') : $expr->isNull('d.user_verdict'));
		}
		if ($filter->review !== null) {
			$qb->andWhere($filter->review === DetectionFilter::REVIEW_OPEN
				? $expr->isNull('review')
				: $expr->eq('review', $qb->createNamedParameter($filter->review)));
		}
	}
}
