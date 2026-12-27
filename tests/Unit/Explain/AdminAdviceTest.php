<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Unit\Explain;

use OCA\IntrusionDetection\Check\CheckRegistry;
use OCA\IntrusionDetection\Check\Checks\AdminChange\AdminChange;
use OCA\IntrusionDetection\Check\Checks\TrapUrl\TrapUrl;
use OCA\IntrusionDetection\Check\Checks\UserDenied\UserDenied;
use OCA\IntrusionDetection\Db\Detection;
use OCA\IntrusionDetection\Definition\ResponseType;
use OCA\IntrusionDetection\Explain\AdminAdvice;
use OCA\IntrusionDetection\Explain\IAdvisesAdmin;
use OCA\IntrusionDetection\Response\ResponseOutcome;
use OCP\IL10N;
use OCP\L10N\IFactory;
use OCP\Server;
use PHPUnit\Framework\Attributes\DataProvider;
use Test\TestCase;

/**
 * Every check tells the administrators what to do, whatever it found and
 * whatever was done about it, and says "Nothing to do" only about an attack
 * that was stopped.
 */
class AdminAdviceTest extends TestCase {
	private const NOTHING = 'Nothing to do';
	/** The only checks whose detections can need nothing: attacks from outside in which no login succeeded */
	private const MAY_NEED_NOTHING = [
		'password_spraying', 'credential_stuffing', 'manual', 'share_bruteforce', 'injection_probe',
		'reset_probing', 'reserved_name', 'trap_url',
	];
	/** The rules of those checks that are about a login that succeeded */
	private const SUCCEEDED = ['login'];

	private IL10N $l;

	protected function setUp(): void {
		parent::setUp();
		$this->l = Server::get(IFactory::class)->get('intrusion_detection', 'en');
	}

	/**
	 * @return array<string, array{class-string}>
	 */
	public static function checks(): array {
		$checks = [];
		foreach (CheckRegistry::CHECKS as $class) {
			$checks[substr((string)strrchr($class, '\\'), 1)] = [$class];
		}
		return $checks;
	}

	/**
	 * @param class-string $class
	 */
	#[DataProvider('checks')]
	public function testEveryCheckAdvisesWhateverItFoundAndDid(string $class): void {
		$this->assertTrue(is_a($class, IAdvisesAdmin::class, true), $class . ' has no advice for administrators: implement IAdvisesAdmin');
		$check = Server::get($class);
		$id = $check->definition()->id;
		foreach (self::variants($class) as $name => $facts) {
			foreach (['alice', null] as $uid) {
				foreach (self::outcomes($check->definition()->responses) as $outcome => [$enforced, $actions]) {
					$advice = $check->adminAdvice(self::detection($id, $facts, $enforced, $actions, $uid), $this->l);
					$case = "$id, $name, $outcome: $advice";
					$this->assertMatchesRegularExpression('/^[A-Z].+\.$/u', $advice, $case);
					$this->assertStringNotContainsString("\n", $advice, $case);
					$this->assertLessThanOrEqual(260, mb_strlen($advice), $case);
					$this->assertDoesNotMatchRegularExpression('/%\d?\$?s|%n|  | ,/', $advice, $case);
					if (str_contains($advice, self::NOTHING)) {
						$this->assertSame('done', $outcome, 'Only observed, or not everything was done: ' . $case);
						$this->assertContains($id, self::MAY_NEED_NOTHING, 'A login may have succeeded: ' . $case);
						$this->assertNotContains($facts['rule'] ?? '', self::SUCCEEDED, 'A login succeeded: ' . $case);
						$this->assertFalse($facts['authenticated'] ?? false, 'It came from an account: ' . $case);
					}
				}
			}
		}
	}

	public function testABlockedAddressNeedsNothingAndAnObservedOneDoes(): void {
		$check = Server::get(TrapUrl::class);
		$blocked = ['type' => ResponseType::Ban->value, 'enforced' => true, 'ref' => ['bans' => [], 'counts' => ['banned' => 1, 'skipped' => 0]]];
		$this->assertStringStartsWith(self::NOTHING, $check->adminAdvice(self::detection(TrapUrl::ID, [], true, [$blocked]), $this->l));

		$observed = $check->adminAdvice(self::detection(TrapUrl::ID, [], false, [['type' => ResponseType::Ban->value, 'enforced' => false]]), $this->l);
		$this->assertStringContainsString('only watched', $observed);

		$partly = ['type' => ResponseType::Ban->value, 'enforced' => true, 'ref' => ['bans' => [], 'counts' => ['banned' => 1, 'skipped' => 2]]];
		$this->assertStringContainsString('Not every address was blocked', $check->adminAdvice(self::detection(TrapUrl::ID, [], true, [$partly]), $this->l));

		$lure = ['type' => ResponseType::Ban->value, 'enforced' => false, 'note' => ResponseOutcome::NOTE_HELD_BACK, 'ref' => ['bans' => [], 'counts' => ['lure' => 1]]];
		$this->assertStringContainsString('Another website', $check->adminAdvice(self::detection(TrapUrl::ID, [], true, [$lure]), $this->l));
	}

	public function testAnAnswerThatWasTakenBackIsNotReportedAsAnAttack(): void {
		$check = Server::get(UserDenied::class);
		$facts = ['detection' => '1', 'check' => 'new_login'];
		$this->assertStringContainsString('someone else used their account', $check->adminAdvice(self::detection(UserDenied::ID, $facts, true, []), $this->l));
		$this->assertStringContainsString('took it back themselves', $check->adminAdvice(self::detection(UserDenied::ID, $facts + ['undoneAt' => 1_790_000_000], true, []), $this->l));
	}

	public function testAResponseCountsOnlyWhenItRan(): void {
		$action = ['type' => ResponseType::ForcePasswordChange->value, 'enforced' => true];
		$this->assertTrue(AdminAdvice::did(self::detection('x', [], true, [$action]), ResponseType::ForcePasswordChange));
		$this->assertFalse(AdminAdvice::did(self::detection('x', [], true, [$action]), ResponseType::Ban));
		foreach ([ResponseOutcome::NOTE_FAILED, ResponseOutcome::NOTE_UNAVAILABLE, ResponseOutcome::NOTE_NOTHING_TO_DO] as $note) {
			$this->assertFalse(AdminAdvice::did(self::detection('x', [], true, [$action + ['note' => $note]]), ResponseType::ForcePasswordChange), $note);
		}
	}

	/**
	 * The facts of each thing the check can find: each case of its rule and
	 * of the other enums and flags of its facts class.
	 *
	 * @param class-string $class
	 * @return array<string, array<string, mixed>>
	 */
	private static function variants(string $class): array {
		$variants = ['no facts' => []];
		if ($class === AdminChange::class) {
			foreach ((new \ReflectionClass($class))->getConstants() as $name => $kind) {
				if (str_starts_with($name, 'KIND_')) {
					$variants[$name] = ['kind' => $kind, 'app' => 'intrusion_detection'];
				}
			}
			$variants['waiting request'] = ['kind' => AdminChange::KIND_GRANT_REQUESTED, 'approval' => '7'];
			$variants['failed request'] = ['kind' => AdminChange::KIND_GRANT_REQUESTED, 'revertFailed' => true];
			$variants['watch'] = ['kind' => AdminChange::KIND_SETTING_CHANGED, 'watch' => true];
			return $variants;
		}
		$facts = $class . 'Facts';
		if (!class_exists($facts)) {
			return $variants;
		}
		foreach ((new \ReflectionClass($facts))->getConstructor()?->getParameters() ?? [] as $parameter) {
			$type = $parameter->getType();
			if (!$type instanceof \ReflectionNamedType) {
				continue;
			}
			if (enum_exists($type->getName())) {
				foreach ($type->getName()::cases() as $case) {
					$variants[$parameter->getName() . ' ' . $case->value] = [$parameter->getName() => $case->value, 'sources' => 3, 'banTargets' => 3];
				}
			} elseif ($type->getName() === 'bool') {
				$variants[$parameter->getName()] = [$parameter->getName() => true];
			}
		}
		return $variants;
	}

	/**
	 * @param list<ResponseType> $responses
	 * @return array<string, array{bool, list<array{type: string, enforced: bool, ref?: mixed, note?: string}>}>
	 */
	private static function outcomes(array $responses): array {
		$actions = static fn (bool $enforced, ?string $note, array $counts): array => array_map(static fn (ResponseType $type): array => [
			'type' => $type->value,
			'enforced' => $enforced,
		] + ($type === ResponseType::Ban && $counts !== [] ? ['ref' => ['bans' => [], 'counts' => $counts]] : []) + ($note === null ? [] : ['note' => $note]), $responses);
		return [
			'done' => [true, $actions(true, null, ['banned' => 1])],
			'partly' => [true, $actions(true, null, ['banned' => 1, 'trusted' => 1])],
			'failed' => [true, $actions(true, ResponseOutcome::NOTE_FAILED, [])],
			'held back' => [true, $actions(false, ResponseOutcome::NOTE_HELD_BACK, ['trusted' => 1])],
			'nothing chosen' => [true, []],
			'observed' => [false, $actions(false, null, [])],
		];
	}

	/**
	 * @param array<string, mixed> $facts
	 * @param list<array{type: string, enforced: bool, ref?: mixed, note?: string}> $actions
	 */
	private static function detection(string $id, array $facts, bool $enforced, array $actions, ?string $uid = 'alice'): Detection {
		$detection = new Detection();
		$detection->setCheckId($id);
		$detection->setSeverity('high');
		$detection->setEnforced($enforced);
		$detection->setIp('203.0.113.5');
		$detection->setUid($uid);
		$detection->setHits(1);
		$detection->setCreatedTime(1790000000);
		$detection->setLastSeenAt(1790000000);
		$detection->setExplanationData(['facts' => $facts]);
		$detection->setActionList($actions);
		return $detection;
	}
}
