<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\IntrusionDetection\Tests\Unit;

use PHPUnit\Framework\TestCase;

/**
 * The CI runs the tests in parts (`tests/shard.sh`). A test file no part
 * contains would never run, and nobody would notice.
 */
class ShardTest extends TestCase {
	public function testEveryTestFileIsInExactlyOnePart(): void {
		$parts = json_decode($this->shard('--list'), true, flags: JSON_THROW_ON_ERROR);
		$this->assertIsArray($parts);

		$found = [];
		foreach ($parts as $part) {
			$this->assertIsString($part);
			$paths = explode("\n", trim($this->shard($part)));
			foreach ($paths as $path) {
				$files = is_dir($path) ? $this->testFiles($path) : [$path];
				$this->assertNotSame([], $files, $part . ' has tests');
				array_push($found, ...$files);
			}
		}
		sort($found);

		$this->assertSame($this->testFiles(dirname(__DIR__)), $found);
	}

	public function testAnUnknownPartIsAnError(): void {
		$this->expectExceptionMessage('Unknown part');
		$this->shard('Integration 1/99');
	}

	/**
	 * What PHPUnit finds in a folder, sorted.
	 *
	 * @return list<string>
	 */
	private function testFiles(string $directory): array {
		$files = [];
		/** @var \SplFileInfo $file */
		foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS)) as $file) {
			if (str_ends_with($file->getFilename(), 'Test.php')) {
				$files[] = $file->getPathname();
			}
		}
		sort($files);
		return $files;
	}

	private function shard(string $argument): string {
		$process = proc_open([dirname(__DIR__) . '/shard.sh', $argument], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($process);
		$output = (string)stream_get_contents($pipes[1]);
		$errors = (string)stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		if (proc_close($process) !== 0) {
			throw new \RuntimeException($errors);
		}
		return $output;
	}
}
