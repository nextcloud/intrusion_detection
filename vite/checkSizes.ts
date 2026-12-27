/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// `npm run build:check`: fails when a page loads more JavaScript at once than
// its limit. Counted are the entry and everything it imports statically; what
// a page loads later, with import(), is not.

import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { gzipSync } from 'node:zlib'

/** Limits in kB after gzip, a little above what the pages need today */
const LIMITS: Record<string, number> = {
	'secure-account': 150,
	'settings-admin': 175,
	'settings-personal': 105,
	verify: 5,
}

const js = resolve(import.meta.dirname, '..', 'js')

/**
 * @param file - A built module
 * @param found - The modules found so far
 */
function withImports(file: string, found = new Set<string>()): Set<string> {
	if (!found.has(file)) {
		found.add(file)
		for (const [, imported] of readFileSync(resolve(js, file), 'utf8').matchAll(/(?:^|[;}\s])(?:import|export)\s*(?:[^"'()]*?from\s*)?["']\.\/([^"']+)["']/g)) {
			withImports(imported!, found)
		}
	}
	return found
}

for (const [entry, limit] of Object.entries(LIMITS)) {
	const files = [...withImports(`${entry}.mjs`)].map((file) => readFileSync(resolve(js, file)))
	const raw = files.reduce((sum, file) => sum + file.length, 0) / 1000
	const gzip = files.reduce((sum, file) => sum + gzipSync(file).length, 0) / 1000
	process.stdout.write(`${gzip > limit ? '✗' : '✓'} ${entry}: ${gzip.toFixed(0)} kB gzip of at most ${limit} kB (${raw.toFixed(0)} kB, ${files.length} files)\n`)
	if (gzip > limit) {
		process.exitCode = 1
	}
}

if (process.exitCode) {
	process.stderr.write('A page got larger. Load what it does not need at once with import(), or raise its limit in vite/checkSizes.ts and say why.\n')
}
