import { escapeHtml } from "../layout.ts";

export function help(text: string): string {
	return `<span data-help>${escapeHtml(text)}</span>`;
}
