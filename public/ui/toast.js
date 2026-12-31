const DURATION_MS = 10_000;
const MINIMUM_RESUME_MS = 1_500;
const MAX_TOASTS = 4;
const KINDS = new Set(["ok", "bad", "warn", "info"]);
const CLOSE_ICON =
	'<svg xmlns="http://www.w3.org/2000/svg" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M18 6l-12 12"/><path d="M6 6l12 12"/></svg>';

let stack = null;

function container() {
	if (stack?.isConnected) return stack;
	stack = document.createElement("section");
	stack.className = "toast-stack";
	stack.setAttribute("aria-label", "Notifications");
	document.body.append(stack);
	return stack;
}

function dismiss(node) {
	if (node.dataset.leaving) return;
	node.dataset.leaving = "true";
	node.classList.add("toast-leaving");
	const remove = () => node.remove();
	node.addEventListener("animationend", remove, { once: true });
	setTimeout(remove, 400);
}

export function showToast(message, kind = "ok") {
	const text = String(message ?? "").trim();
	if (!text) return;
	const tone = KINDS.has(kind) ? kind : "ok";
	const host = container();
	if (typeof host.showPopover === "function") {
		host.popover = "manual";
		const open = host.matches(":popover-open");
		if (open && document.querySelector("dialog[open]")) host.hidePopover();
		if (!host.matches(":popover-open")) host.showPopover();
	}

	for (const existing of host.querySelectorAll(".toast")) {
		if (existing.dataset.text === text && !existing.dataset.leaving) dismiss(existing);
	}

	const node = document.createElement("div");
	node.className = `toast ${tone}`;
	node.dataset.text = text;
	node.setAttribute("role", tone === "bad" ? "alert" : "status");
	const body = document.createElement("p");
	body.textContent = text;
	const close = document.createElement("button");
	close.type = "button";
	close.className = "toast-close";
	close.setAttribute("aria-label", "Dismiss notification");
	close.innerHTML = CLOSE_ICON;
	close.addEventListener("click", () => dismiss(node));
	const progress = document.createElement("span");
	progress.className = "toast-progress";
	progress.style.animationDuration = `${DURATION_MS}ms`;
	node.append(body, close, progress);
	host.append(node);

	let remaining = DURATION_MS;
	let started = Date.now();
	let timer = setTimeout(() => dismiss(node), remaining);
	let holds = 0;

	const pause = () => {
		holds += 1;
		if (holds > 1) return;
		clearTimeout(timer);
		remaining -= Date.now() - started;
		node.classList.add("toast-paused");
	};
	const resume = () => {
		holds = Math.max(0, holds - 1);
		if (holds > 0) return;
		started = Date.now();
		remaining = Math.max(MINIMUM_RESUME_MS, remaining);
		node.classList.remove("toast-paused");
		timer = setTimeout(() => dismiss(node), remaining);
	};
	node.addEventListener("mouseenter", pause);
	node.addEventListener("mouseleave", resume);
	node.addEventListener("focusin", pause);
	node.addEventListener("focusout", resume);

	const visible = [...host.querySelectorAll(".toast:not(.toast-leaving)")];
	for (const old of visible.slice(0, Math.max(0, visible.length - MAX_TOASTS))) dismiss(old);
}
