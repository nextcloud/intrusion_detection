/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import type { Server } from 'node:net'

import { createServer } from 'node:net'

/**
 * An SMTP server that accepts every message and keeps it in memory, just
 * enough to read the code a login needs.
 */
export class Mailbox {
	private readonly messages: string[] = []
	private readonly server: Server

	constructor() {
		this.server = createServer((socket) => {
			let buffer = ''
			let message: string[] | null = null
			socket.setEncoding('utf8')
			socket.on('error', () => socket.destroy())
			socket.write('220 localhost ESMTP\r\n')
			socket.on('data', (chunk: string) => {
				buffer += chunk
				for (let end = buffer.indexOf('\r\n'); end >= 0; end = buffer.indexOf('\r\n')) {
					const line = buffer.slice(0, end)
					buffer = buffer.slice(end + 2)
					if (message !== null) {
						if (line === '.') {
							this.messages.push(message.join('\n'))
							message = null
							socket.write('250 OK\r\n')
						} else {
							message.push(line)
						}
						continue
					}
					const command = line.slice(0, 4).toUpperCase()
					if (command === 'DATA') {
						message = []
						socket.write('354 Go ahead\r\n')
					} else if (command === 'QUIT') {
						socket.end('221 Bye\r\n')
					} else {
						socket.write('250 OK\r\n')
					}
				}
			})
		})
	}

	listen(port: number): Promise<void> {
		return new Promise((resolve, reject) => {
			this.server.once('error', reject)
			this.server.listen(port, '127.0.0.1', resolve)
		})
	}

	close(): Promise<void> {
		return new Promise((resolve) => this.server.close(() => resolve()))
	}

	/**
	 * The 6-digit code of the newest message to an address, or null.
	 *
	 * @param address The recipient
	 */
	codeFor(address: string): string | null {
		const message = this.messages.findLast((text) => text.includes(address))
		return message?.match(/confirmation code: (\d{6})/)?.[1] ?? null
	}
}
