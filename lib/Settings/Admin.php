<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Settings;

use OCA\IntrusionDetection\Admin\CheckList;
use OCA\IntrusionDetection\Admin\GlobalSettingsPresenter;
use OCA\IntrusionDetection\Admin\StatusService;
use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Configure\SettingsEditor;
use OCA\IntrusionDetection\Controller\AdminOCSController;
use OCA\IntrusionDetection\Definition\Severity;
use OCA\IntrusionDetection\Net\RemoteAddressResolver;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\AppFramework\Services\IInitialState;
use OCP\IGroupManager;
use OCP\IL10N;
use OCP\IURLGenerator;
use OCP\IUserSession;
use OCP\Settings\IDelegatedSettings;
use OCP\Util;

/**
 * The admin page. The status, the checks and the settings come with the
 * page, so it shows at once; everything else is loaded from the admin API.
 *
 * Delegating this page to a group (Administration privileges) gives its
 * members a read-only view: the detections, their statistics, the lookup
 * and incident reports. They get none of the settings, and the admin API
 * answers them only on the routes marked for viewers
 * ({@see AdminOCSController}).
 */
class Admin implements IDelegatedSettings {
	public function __construct(
		private readonly StatusService $status,
		private readonly CheckList $checks,
		private readonly GlobalSettingsPresenter $globalSettings,
		private readonly RemoteAddressResolver $addresses,
		private readonly IInitialState $initialState,
		private readonly IURLGenerator $urlGenerator,
		private readonly IL10N $l,
		private readonly SettingsEditor $settings,
		private readonly IUserSession $userSession,
		private readonly IGroupManager $groupManager,
	) {
	}

	#[\Override]
	public function getForm(): TemplateResponse {
		$this->initialState->provideInitialState('admin', $this->isAdministrator() ? $this->administratorState() : $this->viewerState());
		Util::addStyle(Application::APP_ID, 'settings-admin');
		Util::addScript(Application::APP_ID, 'settings-admin');
		return new TemplateResponse(Application::APP_ID, 'settings-admin', renderAs: '');
	}

	/**
	 * The same question core asks before it answers an admin route. Anyone
	 * else who sees this page has it through the delegation.
	 */
	private function isAdministrator(): bool {
		$user = $this->userSession->getUser();
		return $user !== null && $this->groupManager->isAdmin($user->getUID());
	}

	/**
	 * @return array<string, mixed>
	 */
	private function administratorState(): array {
		return [
			'readOnly' => false,
			'status' => $this->status->status($this->l),
			'checks' => $this->checks->all($this->l),
			'protectionLevel' => $this->settings->protectionLevel()->value,
			'settings' => $this->globalSettings->present($this->l),
			'ownAddress' => $this->addresses->current()?->ip,
			'docUrl' => $this->urlGenerator->linkToDocs('admin-intrusion-detection'),
			'bruteForceSettingsUrl' => $this->urlGenerator->linkToRoute('settings.AdminSettings.index', ['section' => 'security']),
		];
	}

	/**
	 * Nothing about how the app is set up: no settings, no modes of checks
	 * and no setup problems, which would tell where the server is weak.
	 *
	 * @return array<string, mixed>
	 */
	private function viewerState(): array {
		return [
			'readOnly' => true,
			'status' => $this->status->activity($this->l),
			'severities' => array_map(fn (Severity $severity): array => ['value' => $severity->value, 'label' => $severity->label($this->l)], Severity::cases()),
			'docUrl' => $this->urlGenerator->linkToDocs('admin-intrusion-detection'),
		];
	}

	/**
	 * Shown next to the section's name where an administrator picks the groups.
	 */
	#[\Override]
	public function getName(): string {
		return $this->l->t('View detections and incident reports (read-only)');
	}

	/**
	 * Nothing: viewers may not write app settings through core's API either.
	 */
	#[\Override]
	public function getAuthorizedAppConfig(): array {
		return [];
	}

	#[\Override]
	public function getSection(): string {
		return Application::APP_ID;
	}

	#[\Override]
	public function getPriority(): int {
		return 10;
	}
}
