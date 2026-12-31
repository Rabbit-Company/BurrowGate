const ICONS = {
	table: '<path d="M3 5a2 2 0 0 1 2 -2h14a2 2 0 0 1 2 2v14a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-14z"/><path d="M3 10h18"/><path d="M10 3v18"/>',
	chart: '<path d="M4 19l16 0"/><path d="M4 15l4 -6l4 2l4 -5l4 4"/>',
	download: '<path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2 -2v-2"/><path d="M7 11l5 5l5 -5"/><path d="M12 4l0 12"/>',
	expand:
		'<path d="M16 4l4 0l0 4"/><path d="M14 10l6 -6"/><path d="M8 20l-4 0l0 -4"/><path d="M4 20l6 -6"/><path d="M16 20l4 0l0 -4"/><path d="M14 14l6 6"/><path d="M8 4l-4 0l0 4"/><path d="M4 4l6 6"/>',
	close: '<path d="M18 6l-12 12"/><path d="M6 6l12 12"/>',
};

let expanded = null;

export function element(name, className, text) {
	const node = document.createElement(name);
	if (className) node.className = className;
	if (text !== undefined) node.textContent = text;
	return node;
}

export function setTool(button, name, label) {
	button.title = label;
	button.setAttribute("aria-label", label);
	button.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${ICONS[name]}</svg>`;
}

export function toolButton(name, label) {
	const button = element("button", "chart-tool");
	button.type = "button";
	setTool(button, name, label);
	return button;
}

export function fileName(...parts) {
	const name = parts
		.join(" ")
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, "-")
		.replace(/^-|-$/g, "");
	return `${name || "chart"}.csv`;
}

export function csvText(rows) {
	const cell = (value) => {
		const raw = value === null || value === undefined ? "" : String(value);
		const text = typeof value === "string" && /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
		return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
	};
	return `${rows.map((row) => row.map(cell).join(",")).join("\r\n")}\r\n`;
}

export function downloadCsv(name, rows) {
	const url = URL.createObjectURL(new Blob([csvText(rows)], { type: "text/csv;charset=utf-8" }));
	const link = document.createElement("a");
	link.href = url;
	link.download = name;
	document.body.append(link);
	link.click();
	link.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function expandedView(key) {
	return expanded?.key === key ? expanded : null;
}

export function closeExpanded() {
	expanded?.dialog.close();
}

export function expand(key, title) {
	closeExpanded();
	const dialog = element("dialog", "chart-dialog");
	dialog.setAttribute("aria-label", title);
	const head = element("div", "chart-dialog-head");
	const heading = element("h2", "", title);
	const tools = element("div", "chart-tools");
	const close = toolButton("close", "Close large view");
	const body = element("div", "chart-dialog-body chart-body");
	head.append(heading, tools, close);
	dialog.append(head, body);
	close.addEventListener("click", () => dialog.close());
	dialog.addEventListener("click", (event) => {
		if (event.target === dialog) dialog.close();
	});
	dialog.addEventListener("close", () => {
		dialog.remove();
		if (expanded?.dialog === dialog) expanded = null;
		document.querySelector(`[data-expand="${CSS.escape(key)}"]`)?.focus();
	});
	document.body.append(dialog);
	dialog.showModal();
	expanded = { key, dialog, tools, body, heading };
	return expanded;
}

export function expandedHeight(reserved) {
	return Math.max(240, Math.min(620, window.innerHeight - reserved));
}
