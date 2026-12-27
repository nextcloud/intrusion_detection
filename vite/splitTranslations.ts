/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { Plugin } from 'vite'

import { readFile } from 'node:fs/promises'

const LIBRARY = /\/@nextcloud\/vue\/dist\/.*\.mjs$/
const IMPORT = /import \{([^}]*)\} from "([^"]*\/_l10n\.mjs)";/
const PART = /\/_l10n\.mjs\?part=(t\d+)$/

/**
 * `@nextcloud/vue` keeps the translations of all its components in one
 * module, so every page would load those of the components that only another
 * page uses. This gives each component's translations a module of their own,
 * and Rollup then puts them where the component is.
 *
 * If a new version of the library is laid out differently, nothing is split
 * and `npm run build:check` reports the larger pages.
 */
export function splitTranslations(): Plugin {
	return {
		name: 'intrusion_detection:split-translations',
		apply: 'build',
		enforce: 'pre',

		async load(id) {
			const part = id.match(PART)?.[1]
			if (part === undefined) {
				return null
			}
			const source = await readFile(id.slice(0, id.indexOf('?')), 'utf8')
			const translations = source.match(new RegExp(`^const ${part} = .*;$`, 'm'))?.[0]
			if (translations === undefined) {
				this.error(`@nextcloud/vue has no translations "${part}" any more`)
			}
			return { code: `export ${translations}\n`, map: { mappings: '' } }
		},

		transform(code, id) {
			const [statement, names, path] = LIBRARY.test(id) ? code.match(IMPORT) ?? [] : []
			if (statement === undefined || names === undefined) {
				return null
			}
			const parts = names.split(',').map((name) => name.trim().split(' as ').at(-1)!).filter((name) => /^t\d+$/.test(name))
			const others = names.split(',').filter((name) => !/ as t\d+\s*$/.test(name))
			// On the same line, so that the source map stays right for every line below
			return {
				code: code.replace(statement, [
					`import {${others.join(',')}} from "${path}";`,
					...parts.map((part) => `import { ${part} } from "${path}?part=${part}";`),
				].join(' ')),
				map: null,
			}
		},
	}
}
