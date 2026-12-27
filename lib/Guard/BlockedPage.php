<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Guard;

use OCA\IntrusionDetection\AppInfo\Application;
use OCA\IntrusionDetection\Blocklist\SourceRepository;
use OCA\IntrusionDetection\Config\AppSettings;
use OCA\IntrusionDetection\Explain\TextRenderer;
use OCA\IntrusionDetection\Net\FetchMetadata;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\DataDisplayResponse;
use OCP\AppFramework\Http\Response;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\Defaults;
use OCP\IConfig;
use OCP\IL10N;
use OCP\IRequest;
use OCP\L10N\IFactory;
use OCP\Security\Guard\GuardDecision;
use Psr\Container\ContainerInterface;

/**
 * The page a blocked person sees in a browser: until when the block lasts,
 * the reference to give to the administrator, and the contact an
 * administrator may have set. Every other client keeps the plain text or
 * JSON it gets without this page. In a language the app is not translated to,
 * the page shows core's sentence, if core is.
 *
 * Attackers request it a lot, so it is one small static document without a
 * script, an image or any other request, and reads only settings that are
 * already in memory. Only a refused request loads this class.
 */
class BlockedPage {
	/** End times are rounded up to this many seconds, so "about 18:00" is never too early */
	private const ROUND_TO = 300;

	/** What core shows when a guard refuses a request, translated with core */
	private const CORE_TEXT = 'Access from your network is temporarily blocked. If you think this is a mistake, contact your administrator and give them this reference: %s';

	private const CSS = ':root{color-scheme:light dark;--bg:#f5f5f5;--card:#fff;--text:#222;--muted:#595959;--line:#dbdbdb;--link:#00679e}'
		. '@media(prefers-color-scheme:dark){:root{--bg:#171717;--card:#222;--text:#ebebeb;--muted:#a8a8a8;--line:#444;--link:#6cc0ee}}'
		. '*{box-sizing:border-box}'
		. 'body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Oxygen-Sans,Cantarell,Ubuntu,"Helvetica Neue",Arial,sans-serif}'
		. 'main{width:100%;max-width:480px;padding:32px;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow-wrap:anywhere}'
		. 'h1{margin:0 0 12px;font-size:22px;line-height:1.3}p{margin:0 0 12px}.name{color:var(--muted);font-size:14px}'
		. 'code{display:block;margin:12px 0;padding:10px 12px;border:1px solid var(--line);border-radius:8px;font:18px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;-webkit-user-select:all;user-select:all}'
		. 'a{color:var(--link)}main>:last-child{margin-bottom:0}';

	public function __construct(
		private readonly IFactory $l10nFactory,
		private readonly AppSettings $settings,
		private readonly IConfig $config,
		private readonly Defaults $defaults,
		private readonly ITimeFactory $timeFactory,
		private readonly BlockedPageSender $sender,
	) {
	}

	/**
	 * Answer a request a guard refuses. A person in a browser gets the page,
	 * which ends the request here; for everyone else, and when anything goes
	 * wrong, the decision is returned and core prints its plain text. The
	 * request is refused in every case: an exception in a guard would let it
	 * through.
	 */
	public static function answer(ContainerInterface $container, IRequest $request, GuardDecision $decision): GuardDecision {
		try {
			$container->get(self::class)->send($request, $decision);
		} catch (\Throwable) {
			// Core's plain text is the answer. Not logged: every request of a blocked address would add a line.
		}
		return $decision;
	}

	/**
	 * The page as a response, for a refusal in a middleware; null when the
	 * request is not a browser's page navigation.
	 */
	public function response(IRequest $request, GuardDecision $decision): ?Response {
		if (!self::isForAPerson($request)) {
			return null;
		}
		$response = new DataDisplayResponse($this->render($decision), Http::STATUS_FORBIDDEN);
		foreach (self::headers($decision) as $name => $value) {
			$response->addHeader($name, $value);
		}
		return $response;
	}

	private function send(IRequest $request, GuardDecision $decision): void {
		if (self::isForAPerson($request)) {
			$this->sender->send(Http::STATUS_FORBIDDEN, self::headers($decision), $this->render($decision));
		}
	}

	/**
	 * Pages are only served by index.php; the others are the entry points of
	 * WebDAV, OCS, public files and cron.
	 */
	private static function isForAPerson(IRequest $request): bool {
		return str_ends_with($request->getScriptName(), '/index.php') && FetchMetadata::isPageNavigation($request);
	}

	/**
	 * @return array<string, string>
	 */
	private static function headers(GuardDecision $decision): array {
		return [
			'Content-Type' => 'text/html; charset=utf-8',
			'Retry-After' => (string)$decision->getRetryAfter(),
			'Cache-Control' => 'no-store',
			'Content-Security-Policy' => "default-src 'none'; style-src 'sha256-" . base64_encode(hash('sha256', self::CSS, true)) . "'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
			'X-Content-Type-Options' => 'nosniff',
			'X-Frame-Options' => 'DENY',
			'Referrer-Policy' => 'no-referrer',
			'X-Robots-Tag' => 'noindex, nofollow',
		];
	}

	private function render(GuardDecision $decision): string {
		$l = $this->l10nFactory->get(Application::APP_ID);
		$title = $l->t('Access blocked');
		$until = $this->until($decision, $l);
		$ask = $l->t('If you think this is a mistake, contact your administrator and give them this reference:');
		$name = $this->defaults->getName();
		$reference = '<code dir="ltr">' . self::escape($decision->getReference()) . '</code>';
		$contact = self::linked($this->settings->blockedPageContact());

		if ($title === 'Access blocked' || str_starts_with($until, 'Access from your network') || str_starts_with($ask, 'If you think')) {
			$core = $this->l10nFactory->get('lib');
			$sentence = $core->t(self::CORE_TEXT, ['{reference}']);
			if (!str_starts_with($core->getLanguageCode(), 'en') && $sentence !== sprintf(self::CORE_TEXT, '{reference}')) {
				// The app is not translated yet: core's sentence rather than a language the visitor did not ask for.
				return $this->document($core->getLanguageCode(), $name, '<h1>' . self::escape($name) . '</h1>'
					. '<p>' . str_replace('{reference}', $reference, self::escape($sentence)) . '</p>'
					. ($contact === '' ? '' : '<p>' . $contact . '</p>'));
			}
		}
		return $this->document($l->getLanguageCode(), $title . ' – ' . $name, '<p class="name">' . self::escape($name) . '</p><h1>' . self::escape($title) . '</h1>'
			. '<p>' . self::escape($until) . '</p><p>' . self::escape($ask) . '</p>' . $reference
			. ($contact === '' ? '' : '<p>' . str_replace('{contact}', $contact, self::escape($l->t('Contact: %s', ['{contact}']))) . '</p>'));
	}

	/**
	 * @param string $content HTML
	 */
	private function document(string $language, string $title, string $content): string {
		return '<!DOCTYPE html><html lang="' . self::escape(str_replace('_', '-', $language)) . '" dir="' . self::escape($this->l10nFactory->getLanguageDirection($language)) . '">'
			. '<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
			. '<title>' . self::escape($title) . '</title><style>' . self::CSS . '</style></head>'
			. '<body><main>' . $content . '</main></body></html>';
	}

	/**
	 * How long the block lasts: the time it ends where the administrator told
	 * the server its time zone, else about how long. An address on a
	 * blocklist is blocked as long as it is listed, which nobody knows.
	 */
	private function until(GuardDecision $decision, IL10N $l): string {
		$seconds = $decision->getRetryAfter();
		if ($seconds <= 0 || str_starts_with($decision->getReference(), SourceRepository::REFERENCE_PREFIX)) {
			return $l->t('Access from your network is blocked.');
		}
		$zone = $this->timeZone();
		if ($zone === null) {
			return $l->t('Access from your network is blocked for about %s.', [TextRenderer::duration(self::rounded($seconds), $l)]);
		}
		$now = $this->timeFactory->getTime();
		$end = (new \DateTimeImmutable('@' . (int)(ceil(($now + $seconds) / self::ROUND_TO) * self::ROUND_TO)))->setTimezone($zone);
		$today = (new \DateTimeImmutable('@' . $now))->setTimezone($zone)->format('Y-m-d') === $end->format('Y-m-d');
		$time = (string)($today
			? $l->l('time', \DateTime::createFromImmutable($end), ['width' => 'short'])
			: $l->l('datetime', \DateTime::createFromImmutable($end), ['width' => 'long|short']));
		// TRANSLATORS %1$s is a time or a date with a time, %2$s a time zone such as Europe/Berlin
		return $l->t('Access from your network is blocked until about %1$s (time zone %2$s).', [$time, $zone->getName()]);
	}

	/**
	 * The zone set in config.php. Without one, or with UTC as in a server
	 * nobody configured, a time would mislead most people.
	 */
	private function timeZone(): ?\DateTimeZone {
		$name = $this->config->getSystemValueString('default_timezone', 'UTC');
		if ($name === '' || strtoupper($name) === 'UTC') {
			return null;
		}
		try {
			return new \DateTimeZone($name);
		} catch (\Exception) {
			return null;
		}
	}

	/**
	 * Rounded up to a unit that reads well: minutes in steps of five below
	 * two hours, then hours, then days.
	 */
	private static function rounded(int $seconds): int {
		$unit = match (true) {
			$seconds <= 7200 => self::ROUND_TO,
			$seconds <= 2 * 86400 => 3600,
			default => 86400,
		};
		return (int)ceil($seconds / $unit) * $unit;
	}

	/**
	 * The contact as HTML: escaped text, with its http(s) and email
	 * addresses as links.
	 */
	private static function linked(string $contact): string {
		$parts = preg_split('~(https?://[^\s<>"\']*[^\s<>"\'.,;:!?)]|[a-z0-9][a-z0-9._+-]*@[a-z0-9-]+(?:\.[a-z0-9-]+)+)~i', $contact, -1, PREG_SPLIT_DELIM_CAPTURE);
		if ($parts === false) {
			return self::escape($contact);
		}
		$html = '';
		foreach ($parts as $i => $part) {
			$text = self::escape($part);
			$html .= $i % 2 === 0 ? $text : '<a dir="ltr" href="' . (preg_match('~^https?://~i', $part) === 1 ? '' : 'mailto:') . $text . '">' . $text . '</a>';
		}
		return $html;
	}

	private static function escape(string $text): string {
		return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
	}
}
