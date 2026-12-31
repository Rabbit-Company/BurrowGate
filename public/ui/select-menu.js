const FINE_POINTER = "(hover: hover) and (pointer: fine)";
const IDENTITY = ["id", "name", "data-input", "data-change", "data-action", "data-calendar-field", "data-field"];
const TYPING_PAUSE = 700;
let current = null;
function eligible(target) {
	return target instanceof HTMLSelectElement &&
		!target.multiple &&
		target.size <= 1 &&
		!target.disabled &&
		target.dataset.native === undefined &&
		matchMedia(FINE_POINTER).matches
		? target
		: null;
}
function shown(anchor) {
	return [...anchor.options].filter((option) => !option.hidden);
}
function unavailable(option) {
	return !option || option.disabled || (option.parentElement instanceof HTMLOptGroupElement && option.parentElement.disabled);
}
function identity(anchor) {
	const selector = `select${IDENTITY.filter((name) => anchor.hasAttribute(name))
		.map((name) => `[${name}="${CSS.escape(anchor.getAttribute(name) ?? "")}"]`)
		.join("")}`;
	return { selector, ordinal: [...document.querySelectorAll(selector)].indexOf(anchor) };
}
function build(anchor, options) {
	const menu = document.createElement("div");
	menu.className = "select-menu";
	menu.setAttribute("role", "listbox");
	let group = null;
	options.forEach((option, index) => {
		const parent = option.parentElement instanceof HTMLOptGroupElement ? option.parentElement : null;
		if (parent && parent !== group) {
			const title = document.createElement("div");
			title.className = "select-group";
			title.textContent = parent.label;
			menu.append(title);
		}
		group = parent;
		const item = document.createElement("div");
		const label = document.createElement("span");
		item.className = parent ? "select-option grouped" : "select-option";
		item.setAttribute("role", "option");
		item.setAttribute("aria-selected", String(option.index === anchor.selectedIndex));
		item.dataset.index = String(index);
		label.textContent = option.label || option.text || " ";
		item.append(label);
		if (unavailable(option)) {
			item.setAttribute("aria-disabled", "true");
		}
		menu.append(item);
	});
	menu.addEventListener("mousemove", (event) => {
		const item = event.target.closest(".select-option");
		if (current && item && Number(item.dataset.index) !== current.active) {
			activate(current, Number(item.dataset.index), false);
		}
	});
	return menu;
}
function place(open) {
	const box = open.anchor.getBoundingClientRect();
	const style = open.menu.style;
	const below = innerHeight - box.bottom - 12;
	const above = box.top - 12;
	const upward = below < Math.min(240, open.menu.scrollHeight) && above > below;
	style.minWidth = `${Math.round(box.width)}px`;
	style.maxHeight = `${Math.round(Math.min(340, Math.max(120, upward ? above : below)))}px`;
	style.left = `${Math.round(Math.max(8, Math.min(box.left, innerWidth - open.menu.offsetWidth - 8)))}px`;
	style.top = upward ? "" : `${Math.round(box.bottom + 5)}px`;
	style.bottom = upward ? `${Math.round(innerHeight - box.top + 5)}px` : "";
}
function activate(open, index, reveal = true) {
	open.active = index;
	for (const item of open.menu.querySelectorAll(".select-option")) {
		const on = Number(item.dataset.index) === index;
		item.classList.toggle("active", on);
		if (on && reveal) {
			item.scrollIntoView({ block: "nearest" });
		}
	}
}
function close() {
	if (!current) {
		return;
	}
	current.watcher.disconnect();
	current.menu.remove();
	current.anchor.removeAttribute("data-menu-open");
	current = null;
}
function follow(open) {
	if (open.anchor.isConnected) {
		return;
	}
	const next = document.querySelectorAll(open.selector)[open.ordinal];
	const options = next && eligible(next) ? shown(next) : [];
	const same = options.length === open.options.length && options.every((option, index) => option.value === open.options[index].value);
	if (!next || !same) {
		close();
		return;
	}
	open.anchor = next;
	open.options = options;
	next.setAttribute("data-menu-open", "");
	next.focus({ preventScroll: true });
	place(open);
}
function show(anchor) {
	close();
	const options = shown(anchor);
	if (options.length === 0) {
		return;
	}
	const menu = build(anchor, options);
	const watcher = new MutationObserver(() => {
		if (current) {
			follow(current);
		}
	});
	current = { anchor, menu, options, active: -1, typed: "", typedAt: 0, watcher, ...identity(anchor) };
	(anchor.closest("dialog") ?? document.body).append(menu);
	anchor.setAttribute("data-menu-open", "");
	place(current);
	activate(current, Math.max(0, options.indexOf(anchor.options[anchor.selectedIndex])));
	watcher.observe(document.body, { childList: true, subtree: true });
}
function choose(open, index) {
	const option = open.options[index];
	const anchor = open.anchor;
	if (!option || unavailable(option)) {
		return;
	}
	close();
	if (!option.selected) {
		option.selected = true;
		anchor.dispatchEvent(new Event("input", { bubbles: true }));
		anchor.dispatchEvent(new Event("change", { bubbles: true }));
	}
}
function step(open, from, direction) {
	for (let index = from; index >= 0 && index < open.options.length; index += direction) {
		if (!unavailable(open.options[index])) {
			activate(open, index);
			return;
		}
	}
}
function seek(open, key) {
	const now = Date.now();
	open.typed = now - open.typedAt > TYPING_PAUSE ? key : open.typed + key;
	open.typedAt = now;
	const wanted = open.typed.toLowerCase();
	const start = open.typed.length === 1 ? open.active + 1 : open.active;
	for (let offset = 0; offset < open.options.length; offset++) {
		const index = (start + offset + open.options.length) % open.options.length;
		const option = open.options[index];
		if (!unavailable(option) && (option.label || option.text).trim().toLowerCase().startsWith(wanted)) {
			activate(open, index);
			return;
		}
	}
}
function pressed(open, event) {
	const page = Math.max(1, Math.floor(open.menu.clientHeight / 34) - 1);
	switch (event.key) {
		case "Escape":
			close();
			return true;
		case "Tab":
			close();
			return false;
		case "Enter":
		case " ":
			if (event.key === " " && open.typed && Date.now() - open.typedAt <= TYPING_PAUSE) {
				seek(open, " ");
			} else {
				choose(open, open.active);
			}
			return true;
		case "ArrowDown":
			step(open, open.active + 1, 1);
			return true;
		case "ArrowUp":
			step(open, open.active - 1, -1);
			return true;
		case "PageDown":
			step(open, Math.min(open.options.length - 1, open.active + page), -1);
			return true;
		case "PageUp":
			step(open, Math.max(0, open.active - page), 1);
			return true;
		case "Home":
			step(open, 0, 1);
			return true;
		case "End":
			step(open, open.options.length - 1, -1);
			return true;
		default:
			if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
				seek(open, event.key);
				return true;
			}
			return false;
	}
}
export function installSelectMenus() {
	document.addEventListener(
		"mousedown",
		(event) => {
			const open = current;
			if (open && event.target instanceof Node && open.menu.contains(event.target)) {
				event.preventDefault();
				return;
			}
			const select = event.button === 0 ? eligible(event.target) : null;
			if (!select) {
				close();
				return;
			}
			event.preventDefault();
			select.focus();
			if (open?.anchor === select) {
				close();
			} else {
				show(select);
			}
		},
		true,
	);
	document.addEventListener("click", (event) => {
		const item = current && event.target instanceof Element ? event.target.closest(".select-option") : null;
		if (current && item && current.menu.contains(item)) {
			choose(current, Number(item.dataset.index));
		}
	});
	document.addEventListener(
		"keydown",
		(event) => {
			if (event.isComposing) {
				return;
			}
			if (current) {
				if (pressed(current, event)) {
					event.preventDefault();
					event.stopImmediatePropagation();
				}
				return;
			}
			const select = eligible(event.target);
			const opens = event.key === " " || event.key === "ArrowDown" || event.key === "ArrowUp" || event.key === "F4";
			if (select && opens && !event.ctrlKey && !event.metaKey) {
				event.preventDefault();
				show(select);
			}
		},
		true,
	);
	document.addEventListener(
		"focusin",
		(event) => {
			if (current && current.anchor.isConnected && event.target !== current.anchor) {
				close();
			}
		},
		true,
	);
	document.addEventListener(
		"scroll",
		(event) => {
			if (current && !(event.target instanceof Node && current.menu.contains(event.target))) {
				close();
			}
		},
		true,
	);
	window.addEventListener("resize", close);
	window.addEventListener("blur", close);
}
