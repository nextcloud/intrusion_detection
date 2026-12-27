/*!
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/**
 * One quoted CSV cell. A value that a spreadsheet would read as a formula
 * gets a leading `'`.
 *
 * @param value - The cell value
 */
export function csvCell(value: string): string {
	const safe = /^[=+\-@\t\r\0]/.test(value) ? `'${value}` : value
	return `"${safe.replaceAll('"', '""')}"`
}

/**
 * Download a table as a CSV file.
 *
 * @param name - The file name, without the date and the ending
 * @param rows - The rows, the headings first
 */
export function downloadCsv(name: string, rows: string[][]): void {
	const link = document.createElement('a')
	link.href = URL.createObjectURL(new Blob([rows.map((row) => row.map(csvCell).join(',')).join('\r\n')], { type: 'text/csv;charset=utf-8' }))
	link.download = `${name}-${new Date().toISOString().slice(0, 10)}.csv`
	link.click()
	URL.revokeObjectURL(link.href)
}

/**
 * A time as a CSV cell, empty for none.
 *
 * @param timestamp - Unix time
 */
export function csvTime(timestamp: number | null): string {
	return timestamp === null ? '' : new Date(timestamp * 1000).toISOString()
}
