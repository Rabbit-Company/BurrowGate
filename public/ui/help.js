(function () {
	const SHOW_DELAY_MS = 140;
	const HIDE_DELAY_MS = 180;
	const MARGIN = 8;
	const EXCLUDED = ".auth-card, .notice, .topbar, .help-popover, [data-help-inline]";
	const sources = new WeakMap();
	let popover = null;
	let current = null;
	let pinned = false;
	let timer = 0;
	let scheduled = false;

	function beside(source) {
		return { parent: source.parentNode, before: source };
	}

	function inHeading(source) {
		return { parent: source.previousElementSibling, before: null };
	}

	function inLabel(source) {
		const label = source.closest("label");
		const previous = source.previousElementSibling;
		if (previous && previous.tagName === "STRONG") return { parent: previous, before: null };
		const caption = label.querySelector(":scope > span");
		if (caption && !caption.querySelector("input, select, textarea, button")) return { parent: caption, before: null };
		return { parent: label, before: label.firstElementChild };
	}

	const RULES = [
		{ selector: "[data-help]", place: beside },
		{ selector: "h2 + p.muted, h3 + p.muted", place: inHeading },
		{ selector: "label small", place: inLabel },
	];

	function eligible(source) {
		if (source.dataset.helpDone || source.id || source.closest(EXCLUDED)) return false;
		if (source.querySelector("[id]")) return false;
		return source.textContent.trim().length > 0;
	}

	function createButton(source) {
		const button = document.createElement("button");
		button.type = "button";
		button.className = "help-tip";
		button.textContent = "?";
		button.setAttribute("aria-label", "More information");
		button.setAttribute("aria-expanded", "false");
		sources.set(button, source);
		return button;
	}

	function enhance() {
		scheduled = false;
		for (const rule of RULES) {
			for (const source of document.querySelectorAll(rule.selector)) {
				if (!eligible(source)) continue;
				const place = rule.place(source);
				if (!place || !place.parent) continue;
				source.dataset.helpDone = "1";
				source.classList.add("help-source");
				place.parent.insertBefore(createButton(source), place.before);
			}
		}
	}

	function schedule() {
		if (scheduled) return;
		scheduled = true;
		queueMicrotask(enhance);
	}

	function ensurePopover() {
		if (popover) return popover;
		popover = document.createElement("div");
		popover.className = "help-popover";
		popover.id = "helpPopover";
		popover.setAttribute("role", "tooltip");
		popover.hidden = true;
		popover.addEventListener("pointerenter", () => clearTimeout(timer));
		popover.addEventListener("pointerleave", () => {
			if (!pinned) hideSoon();
		});
		document.body.append(popover);
		return popover;
	}

	function position(button) {
		const rect = button.getBoundingClientRect();
		const width = popover.offsetWidth;
		const height = popover.offsetHeight;
		const left = Math.min(Math.max(MARGIN, rect.left + rect.width / 2 - width / 2), window.innerWidth - width - MARGIN);
		const below = rect.bottom + 6;
		const top = below + height > window.innerHeight - MARGIN && rect.top - 6 - height > MARGIN ? rect.top - 6 - height : below;
		popover.style.left = `${Math.round(left)}px`;
		popover.style.top = `${Math.round(top)}px`;
	}

	function show(button, pin) {
		const source = sources.get(button);
		if (!source) return;
		clearTimeout(timer);
		if (current && current !== button) current.setAttribute("aria-expanded", "false");
		ensurePopover();
		popover.innerHTML = source.innerHTML;
		popover.hidden = false;
		position(button);
		button.setAttribute("aria-expanded", "true");
		button.setAttribute("aria-describedby", popover.id);
		current = button;
		pinned = pin;
	}

	function hide() {
		clearTimeout(timer);
		if (!current) return;
		current.setAttribute("aria-expanded", "false");
		current.removeAttribute("aria-describedby");
		current = null;
		pinned = false;
		popover.hidden = true;
	}

	function hideSoon() {
		clearTimeout(timer);
		timer = setTimeout(hide, HIDE_DELAY_MS);
	}

	function tipOf(target) {
		return target instanceof Element ? target.closest(".help-tip") : null;
	}

	document.addEventListener("click", (event) => {
		const button = tipOf(event.target);
		if (!button) return;
		event.preventDefault();
		event.stopPropagation();
		if (current === button && pinned) hide();
		else show(button, true);
	});

	document.addEventListener("pointerover", (event) => {
		const button = tipOf(event.target);
		if (!button || event.pointerType !== "mouse" || (current === button && pinned)) return;
		clearTimeout(timer);
		timer = setTimeout(() => show(button, false), SHOW_DELAY_MS);
	});

	document.addEventListener("pointerout", (event) => {
		if (!tipOf(event.target) || event.pointerType !== "mouse" || pinned) return;
		hideSoon();
	});

	document.addEventListener("focusin", (event) => {
		const button = tipOf(event.target);
		if (button && button.matches(":focus-visible") && current !== button) show(button, false);
	});

	document.addEventListener("focusout", (event) => {
		if (tipOf(event.target) && !pinned) hideSoon();
	});

	document.addEventListener("pointerdown", (event) => {
		if (!current || tipOf(event.target)) return;
		if (event.target instanceof Node && popover.contains(event.target)) return;
		hide();
	});

	document.addEventListener("keydown", (event) => {
		if (event.key === "Escape" && current) {
			const button = current;
			hide();
			button.focus();
		}
	});

	window.addEventListener("resize", hide);
	window.addEventListener(
		"scroll",
		(event) => {
			if (current && !(event.target instanceof Node && popover.contains(event.target))) hide();
		},
		true,
	);

	enhance();
	new MutationObserver(schedule).observe(document.body, { childList: true, subtree: true });
})();
