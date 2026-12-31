import packageMetadata from "../../package.json" with { type: "json" };
import { stylesheetUrl, type StylesheetName } from "./assets.ts";
import { tablerIcon } from "./icons.ts";

export const APP_VERSION = packageMetadata.version;

const THEME_BOOTSTRAP = `(function(){var c=null;try{c=localStorage.getItem("burrowgate-theme")}catch(e){}var d=c==="dark"||(c!=="light"&&window.matchMedia("(prefers-color-scheme: dark)").matches);document.documentElement.dataset.theme=d?"dark":"light"})()`;

export function escapeHtml(value: unknown): string {
	return String(value ?? "")
		.replaceAll("&", "&amp;")
		.replaceAll("<", "&lt;")
		.replaceAll(">", "&gt;")
		.replaceAll('"', "&quot;")
		.replaceAll("'", "&#039;");
}

export function authErrorToast(error: string): string {
	if (!error) return "";
	return `<div class="auth-alert" role="alert" id="authErrorToast">${tablerIcon("alert-circle")}<span>${escapeHtml(error)}</span></div>`;
}

export function page(title: string, body: string, script = "", stylesheet: StylesheetName = "burrowgate.css"): string {
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#121a29"><title>${escapeHtml(title)} | BurrowGate</title><link rel="icon" type="image/svg+xml" href="/_burrowgate/static/favicon.svg"><script>${THEME_BOOTSTRAP}</script><link rel="stylesheet" href="${stylesheetUrl(stylesheet, APP_VERSION)}"></head><body>${body}${script ? `<script>${script}</script>` : ""}</body></html>`;
}
