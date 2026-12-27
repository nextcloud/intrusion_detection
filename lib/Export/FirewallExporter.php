<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Export;

use OCA\IntrusionDetection\Config\AppSettings;
use OCA\IntrusionDetection\Db\Ban;
use OCA\IntrusionDetection\Db\BanMapper;
use OCA\IntrusionDetection\Net\ProtectedRanges;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\Security\ISecureRandom;
use Psr\Log\LoggerInterface;

/**
 * Writes the active blocks for firewalls and fail2ban into the export
 * directory ({@see ExportDirectory}). The app never runs a firewall command
 * itself; root-owned loaders pick the files up ({@see FirewallSnippets}).
 *
 * - `bans.txt`, `bans.nft`, `bans.ipset` are rewritten from the active blocks
 *   by the background job ({@see \OCA\IntrusionDetection\BackgroundJob\FirewallExportJob}),
 *   at its next run after a block was created, raised or lifted, after the
 *   first block ended that was in the files, or after the directory, the
 *   formats, the protection switch or the protected ranges changed. One
 *   cheap query tells whether the blocks did; a block ending alone does not
 *   change it, the time of the first one to end is kept with the files.
 *   Firewalls drop ended blocks by themselves (each entry carries its
 *   timeout), so with many blocks ending all the time the files are still
 *   written at most once per run of the job. Writing them takes a while
 *   with many blocks, so it never happens in the request that blocked an
 *   address. Each file is written to a new temporary file and renamed into
 *   place, so a reader never sees half a file.
 * - `bans.log` is appended to at once, one line per block and lift, and
 *   rotated to `bans.log.1` at 10 MB. In a cluster that is on the server that
 *   handled the request, so each server has the lines of its own requests only.
 * - The folder is local, and so is what was last written ({@see ExportNodes}).
 *   In a cluster the background job runs on one server at a time; each other
 *   one runs `occ intrusion:export:write --if-changed` from its own cron.
 * - The files never block loopback, the server itself or the brute-force
 *   allowlist ({@see ProtectedRanges}), and are empty while protection is off.
 *   With more than MAX_ENTRIES blocks, those that last longest are kept.
 *
 * Nothing is written while `intrusion_detection.export_dir` is unset or no
 * format is switched on. Failures are recorded for the admin page, never thrown
 * at the request that changed a block.
 */
class FirewallExporter {
	public const LOG_ROTATE_BYTES = 10 * 1024 * 1024;
	/** At most this many blocks are exported */
	public const MAX_ENTRIES = 50000;
	private const FILE_MODE = 0o640;

	public function __construct(
		private readonly ExportDirectory $directory,
		private readonly AppSettings $settings,
		private readonly BanMapper $bans,
		private readonly ExportNodes $nodes,
		private readonly ProtectedRanges $protected,
		private readonly ITimeFactory $timeFactory,
		private readonly ISecureRandom $random,
		private readonly LoggerInterface $logger,
	) {
	}

	/**
	 * @return list<ExportFormat>
	 */
	public function formats(): array {
		$values = $this->settings->exportFormats();
		$formats = [];
		foreach ($values as $value) {
			$format = ExportFormat::tryFrom($value);
			if ($format !== null) {
				$formats[] = $format;
			}
		}
		return $formats;
	}

	public function isActive(): bool {
		return $this->directory->configured() !== null && $this->formats() !== [];
	}

	/**
	 * The export on all servers: the latest write, the latest error, and each server.
	 */
	public function status(): ExportStatus {
		$written = null;
		$failed = null;
		$nodes = $this->nodes->all($this->timeFactory->getTime());
		foreach ($nodes as $node) {
			if ($node->lastWriteAt !== null && $node->lastWriteAt > ($written?->lastWriteAt ?? -1)) {
				$written = $node;
			}
			if ($node->error !== null && ($node->errorAt ?? 0) > ($failed?->errorAt ?? -1)) {
				$failed = $node;
			}
		}
		return new ExportStatus(
			$this->directory->configured(),
			$this->formats(),
			$written?->lastWriteAt,
			$this->directory->configured() === null ? ExportException::NOT_CONFIGURED : $failed?->error,
			$failed?->errorAt,
			$written === null ? 0 : $written->entries,
			$nodes,
		);
	}

	/**
	 * A block was created, raised or lifted: log it. The other files follow
	 * at the next run of the background job. Never throws.
	 */
	public function banChanged(Ban $ban, bool $lifted): void {
		if (!$this->isActive() || !$this->settings->isEnabled()) {
			return;
		}
		$now = $this->timeFactory->getTime();
		try {
			$this->nodes->seen($now);
		} catch (\Throwable $e) {
			// Only the list of servers misses this one; the log line does not need the database. Tried once per request.
			$this->logger->error('Intrusion detection could not record which server writes the firewall export', ['exception' => $e]);
		}
		if (!in_array(ExportFormat::Log, $this->formats(), true)) {
			return;
		}
		try {
			$this->appendLog($this->directory->resolve(), $lifted ? ExportRenderer::liftLine($ban, $now) : ExportRenderer::banLine($ban, $now));
		} catch (ExportException $e) {
			$this->recordError($e->reason, $now, false);
		}
	}

	/**
	 * Rewrite the snapshot files now.
	 *
	 * @throws ExportException when the directory cannot be used or a file cannot be written
	 */
	public function write(): ExportStatus {
		$now = $this->timeFactory->getTime();
		try {
			$dir = $this->directory->resolve();
			$changes = $this->bans->changeSignature($now);
			$entries = $this->entries($now);
			foreach ($this->formats() as $format) {
				if ($format->isSnapshot()) {
					$this->writeAtomically($dir . '/' . $format->fileName(), ExportRenderer::render($format, $entries, $now));
				}
			}
		} catch (ExportException $e) {
			$this->recordError($e->reason, $now, true);
			throw $e;
		}
		$this->nodes->save([
			'last_write_at' => $now,
			'run_at' => $now,
			'error' => null,
			'error_at' => null,
			'entries' => count($entries),
			'next_expiry' => self::nextChange($entries, $now),
			'signature' => $this->signature(),
			'bans' => $changes,
		], $now);
		$this->nodes->forget($now);
		return $this->status();
	}

	/**
	 * Before the app is removed: empty the files, so that the firewall drops
	 * the blocks and no addresses stay behind. They are kept as empty files,
	 * as the firewall and fail2ban may insist on finding them.
	 */
	public function clear(): void {
		if ($this->directory->configured() === null) {
			return;
		}
		$now = $this->timeFactory->getTime();
		try {
			$dir = $this->directory->resolve();
			foreach (ExportFormat::cases() as $format) {
				if (is_file($dir . '/' . $format->fileName())) {
					$this->writeAtomically($dir . '/' . $format->fileName(), ExportRenderer::render($format, [], $now));
				}
			}
			@unlink($dir . '/' . ExportFormat::Log->fileName() . '.1');
		} catch (ExportException $e) {
			$this->logger->warning('Intrusion detection could not empty the firewall export: {reason}', ['reason' => $e->reason]);
		}
	}

	/**
	 * For the background job: {@see writeIfChanged()}, with a failure only
	 * recorded in the status.
	 *
	 * @return bool whether the files were due
	 */
	public function writeIfDue(): bool {
		if (!$this->isActive()) {
			return false;
		}
		try {
			return $this->writeIfChanged() !== null;
		} catch (ExportException) {
			return true;
		}
	}

	/**
	 * Rewrite the files of this server only when a block was created, raised
	 * or lifted, the first block in the files ended (or an ipset timeout ran
	 * out), or the directory, the formats, the protection switch or the
	 * protected ranges changed. Otherwise one aggregate query is all it
	 * costs, and once an hour a write that the export still runs here.
	 *
	 * @return ?ExportStatus null when nothing changed
	 * @throws ExportException when the files are due and cannot be written
	 */
	public function writeIfChanged(): ?ExportStatus {
		$state = $this->nodes->own();
		$lastWrite = $state['last_write_at'] ?? null;
		$nextExpiry = is_int($state['next_expiry'] ?? null) ? $state['next_expiry'] : 0;
		$now = $this->timeFactory->getTime();
		$due = !is_int($lastWrite)
			|| ($state['signature'] ?? null) !== $this->signature()
			|| ($nextExpiry > 0 && $now >= $nextExpiry)
			|| ($state['bans'] ?? null) !== $this->bans->changeSignature($lastWrite);
		if ($due) {
			return $this->write();
		}
		if (!is_int($state['run_at'] ?? null) || $state['run_at'] <= $now - ExportNodes::REFRESH) {
			$state['run_at'] = $now;
			$this->nodes->save($state, $now);
		}
		return null;
	}

	/**
	 * The blocks to write: none while protection is off; the longest-lasting
	 * MAX_ENTRIES otherwise, sorted, without overlaps and with the protected
	 * ranges cut out.
	 *
	 * @return list<ExportEntry>
	 */
	private function entries(int $now): array {
		if (!$this->settings->isEnabled()) {
			return [];
		}
		$entries = [];
		foreach ($this->bans->findActiveForExport($now, self::MAX_ENTRIES) as $row) {
			try {
				$entries[] = ExportEntry::fromRow($row);
			} catch (\InvalidArgumentException) {
				$this->logger->warning('Intrusion detection skipped a block with an invalid range in the firewall export', ['reference' => $row['reference']]);
			}
		}
		return ExportEntry::disjoint(ExportEntry::sort($entries), $this->protected->ranges());
	}

	/**
	 * When the files must be written again at the latest: the first block
	 * that ends, or the first ipset timeout that runs out. 0 when nothing is blocked.
	 *
	 * @param list<ExportEntry> $entries
	 */
	private static function nextChange(array $entries, int $now): int {
		$next = 0;
		foreach ($entries as $entry) {
			$at = min($entry->expiresAt, $now + ExportRenderer::IPSET_MAX_TIMEOUT);
			$next = $next === 0 ? $at : min($next, $at);
		}
		return $next;
	}

	/**
	 * @throws ExportException
	 */
	private function writeAtomically(string $path, string $content): void {
		$temp = dirname($path) . '/.' . basename($path) . '.' . $this->random->generate(12, ISecureRandom::CHAR_LOWER . ISecureRandom::CHAR_DIGITS) . '.tmp';
		// "x" refuses to open an existing path, including a symbolic link someone placed there.
		$handle = @fopen($temp, 'xb');
		if ($handle === false) {
			throw new ExportException(ExportException::WRITE_FAILED);
		}
		$written = fwrite($handle, $content);
		$flushed = fflush($handle);
		fclose($handle);
		if ($written !== strlen($content) || !$flushed || !@chmod($temp, self::FILE_MODE) || !@rename($temp, $path)) {
			@unlink($temp);
			throw new ExportException(ExportException::WRITE_FAILED);
		}
	}

	/**
	 * @throws ExportException
	 */
	private function appendLog(string $dir, string $line): void {
		$path = $dir . '/' . ExportFormat::Log->fileName();
		for ($attempt = 0; $attempt < 3; $attempt++) {
			$handle = @fopen($path, 'ab');
			if ($handle === false) {
				throw new ExportException(ExportException::WRITE_FAILED);
			}
			try {
				if (!flock($handle, LOCK_EX)) {
					throw new ExportException(ExportException::WRITE_FAILED);
				}
				// Another process may have rotated the file while this one waited for the lock.
				clearstatcache(true, $path);
				$open = fstat($handle);
				$current = @stat($path);
				if ($open === false || $current === false || $open['ino'] !== $current['ino']) {
					continue;
				}
				if ($open['size'] >= self::LOG_ROTATE_BYTES) {
					@rename($path, $path . '.1');
					continue;
				}
				@chmod($path, self::FILE_MODE);
				if (fwrite($handle, $line) !== strlen($line)) {
					throw new ExportException(ExportException::WRITE_FAILED);
				}
				fflush($handle);
				return;
			} finally {
				flock($handle, LOCK_UN);
				fclose($handle);
			}
		}
		throw new ExportException(ExportException::WRITE_FAILED);
	}

	/**
	 * @param bool $ran whether the export ran, not only a log line failed
	 */
	private function recordError(string $reason, int $now, bool $ran): void {
		$state = $this->nodes->own();
		$new = ($state['error'] ?? null) !== $reason;
		if (!$new && is_int($state['seen_at'] ?? null) && $state['seen_at'] > $now - ExportNodes::REFRESH) {
			return;
		}
		if ($new) {
			$state['error'] = $reason;
			$state['error_at'] = $now;
			$this->logger->warning('Intrusion detection could not write the firewall export: {reason}', ['reason' => $reason]);
		}
		if ($ran) {
			$state['run_at'] = $now;
		}
		$this->nodes->save($state, $now);
	}

	/**
	 * Changes when the directory, the formats, the protection switch or the
	 * protected ranges (the allowlist, the server's addresses) change, so the
	 * job rewrites then.
	 */
	private function signature(): string {
		return hash('sha256', ($this->directory->configured() ?? '') . "\0" . implode(',', array_map(static fn (ExportFormat $f): string => $f->value, $this->formats()))
			. "\0" . ($this->settings->isEnabled() ? 'on' : 'off')
			. "\0" . json_encode($this->protected->ranges()));
	}
}
