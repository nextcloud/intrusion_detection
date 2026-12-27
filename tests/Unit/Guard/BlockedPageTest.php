<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Unit\Guard;

use OCA\IntrusionDetection\Config\AppSettings;
use OCA\IntrusionDetection\Guard\BlockedPage;
use OCA\IntrusionDetection\Guard\BlockedPageSender;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\Defaults;
use OCP\IConfig;
use OCP\IL10N;
use OCP\IRequest;
use OCP\L10N\IFactory;
use OCP\Security\Guard\GuardDecision;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Container\ContainerInterface;
use Test\TestCase;

class BlockedPageTest extends TestCase {
	/** Sunday, 27 December 2026, 14:02:10 UTC */
	private const NOW = 1798380130;
	private const NAVIGATION = ['Accept' => 'text/html,application/xhtml+xml', 'Sec-Fetch-Mode' => 'navigate', 'Sec-Fetch-Dest' => 'document'];

	private string $zone = 'UTC';
	private string $contact = '';
	private string $name = 'Example Cloud';
	private string $language = 'en';
	/** @var array<string, string> the app's translations */
	private array $texts = [];
	private string $coreLanguage = 'en';
	/** Core's translated sentence, null when it has none */
	private ?string $coreText = null;

	/** @var list<array{0: int, 1: array<string, string>, 2: string}> what was sent */
	private array $sent = [];

	public function testABrowserGetsThePageWithItsHeaders(): void {
		$decision = GuardDecision::deny(14400, 'K7Q2-MPXA');
		$this->assertSame($decision, $this->answer($decision));
		$this->assertCount(1, $this->sent);
		[$status, $headers, $body] = $this->sent[0];

		$this->assertSame(403, $status);
		$this->assertSame('text/html; charset=utf-8', $headers['Content-Type']);
		$this->assertSame('14400', $headers['Retry-After']);
		$this->assertSame('no-store', $headers['Cache-Control']);
		$this->assertStringContainsString('<title>Access blocked – Example Cloud</title>', $body);
		$this->assertStringContainsString('<code dir="ltr">K7Q2-MPXA</code>', $body);
		$this->assertStringContainsString('<html lang="en" dir="ltr">', $body);
		$this->assertStringNotContainsString('Contact:', $body);
	}

	public function testThePageNeedsNothingItsPolicyForbids(): void {
		$this->contact = 'https://help.example.com/';
		$this->answer(GuardDecision::deny(14400, 'K7Q2-MPXA'));
		[, $headers, $body] = $this->sent[0];

		$this->assertSame(1, preg_match('~<style>(.*)</style>~s', $body, $style));
		$hash = base64_encode(hash('sha256', $style[1], true));
		$this->assertSame("default-src 'none'; style-src 'sha256-" . $hash . "'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", $headers['Content-Security-Policy']);
		$this->assertDoesNotMatchRegularExpression('~<(script|img|link|form|iframe|object)|style=|url\(|@import~i', $body);
		$this->assertLessThan(4096, strlen($body));
	}

	/**
	 * @return array<string, array{string, int, string, string}> zone, seconds, reference, sentence
	 */
	public static function ends(): array {
		return [
			'today, rounded up to five minutes' => ['Europe/Berlin', 14400, 'K7Q2-MPXA', 'Access from your network is blocked until about 19:05 (time zone Europe/Berlin).'],
			'another day has a date' => ['Europe/Berlin', 86400, 'K7Q2-MPXA', 'Access from your network is blocked until about 2026-12-28 15:05 (time zone Europe/Berlin).'],
			'no zone: hours' => ['UTC', 14390, 'K7Q2-MPXA', 'Access from your network is blocked for about 4 hours.'],
			'no zone: minutes' => ['', 301, 'K7Q2-MPXA', 'Access from your network is blocked for about 10 minutes.'],
			'no zone: a day and a bit' => ['UTC', 90000, 'K7Q2-MPXA', 'Access from your network is blocked for about 25 hours.'],
			'no zone: days' => ['UTC', 604790, 'K7Q2-MPXA', 'Access from your network is blocked for about 7 days.'],
			'a zone that does not exist' => ['Mars/Olympus', 14400, 'K7Q2-MPXA', 'Access from your network is blocked for about 4 hours.'],
			'a listed address has no end' => ['Europe/Berlin', 300, 'LIST-DROP', 'Access from your network is blocked.'],
			'no time' => ['Europe/Berlin', 0, 'K7Q2-MPXA', 'Access from your network is blocked.'],
		];
	}

	#[DataProvider('ends')]
	public function testItSaysHowLongTheBlockLasts(string $zone, int $seconds, string $reference, string $sentence): void {
		$this->zone = $zone;
		$this->answer(GuardDecision::deny($seconds, $reference));
		$this->assertStringContainsString('<p>' . $sentence . '</p>', $this->sent[0][2]);
	}

	/**
	 * @return array<string, array{string, string}> contact, HTML
	 */
	public static function contacts(): array {
		return [
			'text' => ['Call the help desk: 1234', 'Call the help desk: 1234'],
			'an email address' => ['help@example.com', '<a dir="ltr" href="mailto:help@example.com">help@example.com</a>'],
			'a link in a sentence' => ['See https://help.example.com/a?b=1&c=2.', 'See <a dir="ltr" href="https://help.example.com/a?b=1&amp;c=2">https://help.example.com/a?b=1&amp;c=2</a>.'],
			'markup' => ['<img src=x onerror=alert(1)>"\'', '&lt;img src=x onerror=alert(1)&gt;&quot;&apos;'],
			'a script address' => ['javascript:alert(1)', 'javascript:alert(1)'],
			'a quote in a link' => ['https://example.com/"onclick="x', '<a dir="ltr" href="https://example.com/">https://example.com/</a>&quot;onclick=&quot;x'],
			'extra fields of an email' => ['help@example.com?cc=all@example.com', '<a dir="ltr" href="mailto:help@example.com">help@example.com</a>?cc=<a dir="ltr" href="mailto:all@example.com">all@example.com</a>'],
			'a percent sign' => ['100%s {contact}', '100%s {contact}'],
		];
	}

	#[DataProvider('contacts')]
	public function testTheContactIsEscapedAndItsAddressesAreLinks(string $contact, string $html): void {
		$this->contact = $contact;
		$this->answer(GuardDecision::deny(14400, 'K7Q2-MPXA'));
		$this->assertStringContainsString('<p>Contact: ' . $html . '</p>', $this->sent[0][2]);
	}

	public function testTheInstanceNameAndTheReferenceAreEscaped(): void {
		$this->name = '<b>R&D</b>';
		$this->answer(GuardDecision::deny(14400, '<i>'));
		$this->assertStringContainsString('<p class="name">&lt;b&gt;R&amp;D&lt;/b&gt;</p>', $this->sent[0][2]);
		$this->assertStringContainsString('<code dir="ltr">&lt;i&gt;</code>', $this->sent[0][2]);
	}

	public function testALanguageOnlyCoreIsTranslatedToShowsCoresSentence(): void {
		$this->coreLanguage = 'ar';
		$this->coreText = 'محظور <%s>.';
		$this->contact = 'help@example.com';
		$this->answer(GuardDecision::deny(14400, 'K7Q2-MPXA'));
		$body = $this->sent[0][2];
		$this->assertStringContainsString('<html lang="ar" dir="rtl">', $body);
		$this->assertStringContainsString('<title>Example Cloud</title>', $body);
		$this->assertStringContainsString('<main><h1>Example Cloud</h1><p>محظور &lt;<code dir="ltr">K7Q2-MPXA</code>&gt;.</p>'
			. '<p><a dir="ltr" href="mailto:help@example.com">help@example.com</a></p></main>', $body);
		$this->assertDoesNotMatchRegularExpression('~Access|mistake|Contact~', $body);
	}

	public function testALanguageNothingIsTranslatedToGetsTheEnglishPage(): void {
		$this->coreLanguage = 'de';
		$this->answer(GuardDecision::deny(14400, 'K7Q2-MPXA'));
		$this->assertStringContainsString('<html lang="en" dir="ltr">', $this->sent[0][2]);
		$this->assertStringContainsString('<h1>Access blocked</h1>', $this->sent[0][2]);
	}

	public function testATranslatedAppShowsItsOwnPage(): void {
		$this->language = $this->coreLanguage = 'de';
		$this->coreText = 'Gesperrt: %s';
		$this->texts = [
			'Access blocked' => 'Zugriff gesperrt',
			'Access from your network is blocked for about %s.' => 'Der Zugriff ist etwa %s gesperrt.',
			'If you think this is a mistake, contact your administrator and give them this reference:' => 'Nennen Sie Ihrer Administration diese Referenz:',
		];
		$this->answer(GuardDecision::deny(14400, 'K7Q2-MPXA'));
		$this->assertStringContainsString('<h1>Zugriff gesperrt</h1>', $this->sent[0][2]);
		$this->assertStringNotContainsString('Gesperrt:', $this->sent[0][2]);
	}

	public function testALanguageWrittenFromTheRightTurnsThePage(): void {
		$this->language = 'ar';
		$this->answer(GuardDecision::deny(14400, 'K7Q2-MPXA'));
		$this->assertStringContainsString('<html lang="ar" dir="rtl">', $this->sent[0][2]);
	}

	/**
	 * @return array<string, array{string, array<string, string>}> script name, headers
	 */
	public static function otherClients(): array {
		return [
			'WebDAV' => ['/remote.php', self::NAVIGATION],
			'OCS' => ['/ocs/v2.php', self::NAVIGATION],
			'the status page' => ['/status.php', self::NAVIGATION],
			'a sync client' => ['/index.php', ['Accept' => '*/*']],
			'a script of a page' => ['/index.php', ['Sec-Fetch-Mode' => 'cors', 'Sec-Fetch-Dest' => 'empty'] + self::NAVIGATION],
		];
	}

	/**
	 * @param array<string, string> $headers
	 */
	#[DataProvider('otherClients')]
	public function testOtherClientsKeepThePlainText(string $script, array $headers): void {
		$decision = GuardDecision::deny(14400, 'K7Q2-MPXA');
		$this->assertSame($decision, $this->answer($decision, $script, $headers));
		$this->assertSame([], $this->sent);
		$this->assertNull($this->page()->response($this->request($script, $headers), $decision));
	}

	public function testABrokenPageStillRefusesTheRequest(): void {
		$container = $this->createMock(ContainerInterface::class);
		$container->method('get')->willThrowException(new \RuntimeException('broken'));
		$decision = GuardDecision::deny(14400, 'K7Q2-MPXA');
		$this->assertSame($decision, BlockedPage::answer($container, $this->request('/index.php', self::NAVIGATION), $decision));
	}

	public function testTheResponseOfAMiddlewareIsTheSamePage(): void {
		$decision = GuardDecision::deny(14400, 'K7Q2-MPXA');
		$this->answer($decision);
		$response = $this->page()->response($this->request('/index.php', self::NAVIGATION), $decision);
		$this->assertNotNull($response);
		$this->assertSame(403, $response->getStatus());
		$this->assertSame($this->sent[0][2], $response->render());
		$this->assertEquals($this->sent[0][1], array_intersect_key($response->getHeaders(), $this->sent[0][1]));
	}

	/**
	 * @param array<string, string> $headers
	 */
	private function answer(GuardDecision $decision, string $script = '/index.php', array $headers = self::NAVIGATION): GuardDecision {
		$container = $this->createMock(ContainerInterface::class);
		$container->method('get')->with(BlockedPage::class)->willReturnCallback(fn (): BlockedPage => $this->page());
		return BlockedPage::answer($container, $this->request($script, $headers), $decision);
	}

	private function page(): BlockedPage {
		$l = $this->createMock(IL10N::class);
		$l->method('getLanguageCode')->willReturn($this->language);
		$l->method('t')->willReturnCallback(fn (string $text, array $parameters = []): string => vsprintf($this->texts[$text] ?? $text, $parameters));
		$l->method('n')->willReturnCallback(static fn (string $one, string $many, int $count): string => str_replace('%n', (string)$count, $count === 1 ? $one : $many));
		$l->method('l')->willReturnCallback(static fn (string $type, \DateTime $date): string => $date->format($type === 'time' ? 'H:i' : 'Y-m-d H:i'));
		$core = $this->createMock(IL10N::class);
		$core->method('getLanguageCode')->willReturn($this->coreLanguage);
		$core->method('t')->willReturnCallback(fn (string $text, array $parameters = []): string => vsprintf($this->coreText ?? $text, $parameters));
		$factory = $this->createMock(IFactory::class);
		$factory->method('get')->willReturnCallback(static fn (string $app): IL10N => $app === 'lib' ? $core : $l);
		$factory->method('getLanguageDirection')->willReturnCallback(static fn (string $language): string => $language === 'ar' ? 'rtl' : 'ltr');
		$settings = $this->createMock(AppSettings::class);
		$settings->method('blockedPageContact')->willReturn($this->contact);
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueString')->willReturn($this->zone);
		$defaults = $this->createMock(Defaults::class);
		$defaults->method('getName')->willReturn($this->name);
		$time = $this->createMock(ITimeFactory::class);
		$time->method('getTime')->willReturn(self::NOW);
		$sender = $this->createMock(BlockedPageSender::class);
		$sender->method('send')->willReturnCallback(function (int $status, array $headers, string $body): void {
			$this->sent[] = [$status, $headers, $body];
		});
		return new BlockedPage($factory, $settings, $config, $defaults, $time, $sender);
	}

	/**
	 * @param array<string, string> $headers
	 */
	private function request(string $script, array $headers): IRequest {
		$request = $this->createMock(IRequest::class);
		$request->method('getMethod')->willReturn('GET');
		$request->method('getScriptName')->willReturn($script);
		$request->method('getHeader')->willReturnCallback(static fn (string $name): string => $headers[$name] ?? '');
		return $request;
	}
}
