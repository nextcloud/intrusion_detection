<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Unit\Settings;

use OCA\IntrusionDetection\Admin\CheckList;
use OCA\IntrusionDetection\Admin\GlobalSettingsPresenter;
use OCA\IntrusionDetection\Admin\StatusService;
use OCA\IntrusionDetection\Configure\SettingsEditor;
use OCA\IntrusionDetection\Definition\ProtectionLevel;
use OCA\IntrusionDetection\Net\RemoteAddressResolver;
use OCA\IntrusionDetection\Net\SourceKey;
use OCA\IntrusionDetection\Settings\Admin;
use OCA\IntrusionDetection\Settings\AdminSection;
use OCP\AppFramework\Services\IInitialState;
use OCP\IGroupManager;
use OCP\IL10N;
use OCP\IURLGenerator;
use OCP\IUser;
use OCP\IUserSession;
use Test\TestCase;

class AdminTest extends TestCase {
	public function testThePageComesWithItsStateAndMountPoint(): void {
		$status = $this->createMock(StatusService::class);
		$status->method('status')->willReturn(['state' => 'protecting']);
		$checks = $this->createMock(CheckList::class);
		$checks->method('all')->willReturn(['checks' => [], 'categories' => []]);
		$settings = $this->createMock(GlobalSettingsPresenter::class);
		$settings->method('present')->willReturn(['settings' => [], 'templates' => []]);
		$addresses = $this->createMock(RemoteAddressResolver::class);
		$addresses->method('current')->willReturn(SourceKey::fromIp('192.0.2.10'));
		$state = $this->createMock(IInitialState::class);
		$state->expects($this->once())->method('provideInitialState')->with('admin', $this->callback(
			static fn (array $data): bool => $data['readOnly'] === false
				&& $data['status'] === ['state' => 'protecting']
				&& $data['checks'] === ['checks' => [], 'categories' => []]
				&& $data['ownAddress'] === '192.0.2.10'
				&& $data['protectionLevel'] === 'strict'
				&& array_key_exists('docUrl', $data),
		));

		$values = $this->createMock(SettingsEditor::class);
		$values->method('protectionLevel')->willReturn(ProtectionLevel::Strict);

		$user = $this->createMock(IUser::class);
		$user->method('getUID')->willReturn('root');
		$session = $this->createMock(IUserSession::class);
		$session->method('getUser')->willReturn($user);
		$groups = $this->createMock(IGroupManager::class);
		$groups->method('isAdmin')->with('root')->willReturn(true);

		$admin = new Admin($status, $checks, $settings, $addresses, $state, $this->createMock(IURLGenerator::class), $this->createMock(IL10N::class), $values, $session, $groups);
		$response = $admin->getForm();

		$this->assertSame('settings-admin', $response->getTemplateName());
		$this->assertSame('intrusion_detection', $admin->getSection());
		$this->assertStringContainsString('id="intrusion_detection-admin-settings"', $response->render());
	}

	/**
	 * Whoever is not known to be an administrator gets the reduced page, and
	 * the settings are not even read for them.
	 */
	public function testAnyoneElseGetsTheReadOnlyPage(): void {
		$status = $this->createMock(StatusService::class);
		$status->expects($this->never())->method('status');
		$status->method('activity')->willReturn(['state' => 'protecting']);
		$checks = $this->createMock(CheckList::class);
		$checks->expects($this->never())->method('all');
		$settings = $this->createMock(GlobalSettingsPresenter::class);
		$settings->expects($this->never())->method('present');
		$state = $this->createMock(IInitialState::class);
		$state->expects($this->once())->method('provideInitialState')->with('admin', $this->callback(
			static fn (array $data): bool => array_keys($data) === ['readOnly', 'status', 'severities', 'docUrl'] && $data['readOnly'] === true,
		));

		$admin = new Admin($status, $checks, $settings, $this->createMock(RemoteAddressResolver::class), $state, $this->createMock(IURLGenerator::class), $this->createMock(IL10N::class), $this->createMock(SettingsEditor::class), $this->createMock(IUserSession::class), $this->createMock(IGroupManager::class));
		$admin->getForm();
		$this->assertSame([], $admin->getAuthorizedAppConfig());
	}

	public function testTheSectionFollowsSecurity(): void {
		$urls = $this->createMock(IURLGenerator::class);
		$urls->expects($this->once())->method('imagePath')->with('intrusion_detection', 'app-dark.svg')->willReturn('/icon.svg');
		$l = $this->createMock(IL10N::class);
		$l->method('t')->willReturnArgument(0);
		$section = new AdminSection($urls, $l);
		$this->assertSame('intrusion_detection', $section->getID());
		$this->assertSame('Intrusion detection', $section->getName());
		$this->assertSame(11, $section->getPriority());
		$this->assertSame('/icon.svg', $section->getIcon());
	}
}
