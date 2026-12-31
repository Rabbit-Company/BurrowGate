const FINE_POINTER = "(hover: hover) and (pointer: fine)";
const SOURCES = 'input[type="date"], input[type="time"], input[type="datetime-local"]';
const IDENTITY = ["id", "name", "data-input", "data-change", "data-calendar-field", "data-id"];
const PLACEHOLDER = { date: "Pick a date", time: "Pick a time", "datetime-local": "Pick a date and time" };
const TYPING_PAUSE = 1000;
const nativeValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
const redraws = new WeakMap();
let current = null;
function two(value) {
	return String(value).padStart(2, "0");
}
const FORMAT_KEY = "burrowgate.admin.date-time-format";
const FORMAT_CONTROL = "dateTimeFormat";

function preference() {
	try {
		return localStorage.getItem(FORMAT_KEY) ?? "iso-24";
	} catch {
		return "iso-24";
	}
}

function firstWeekday() {
	try {
		const locale = new Intl.Locale(navigator.language);
		return ((locale.getWeekInfo?.() ?? locale.weekInfo)?.firstDay ?? 1) % 7;
	} catch {
		return 1;
	}
}

function twelveHourClock() {
	const chosen = preference();
	if (chosen !== "browser") return chosen === "mdy-12";
	try {
		return new Intl.DateTimeFormat(undefined, { hour: "numeric" }).resolvedOptions().hour12 === true;
	} catch {
		return false;
	}
}

function displayDate(date) {
	const chosen = preference();
	if (chosen === "browser") return date.toLocaleDateString(undefined, { dateStyle: "medium" });
	const year = String(date.getFullYear()).padStart(4, "0");
	const month = two(date.getMonth() + 1);
	const day = two(date.getDate());
	return chosen === "mdy-12" ? `${month}/${day}/${year}` : chosen === "dmy-24" ? `${day}/${month}/${year}` : `${year}-${month}-${day}`;
}

function displayTime(date) {
	const chosen = preference();
	if (chosen === "browser") return date.toLocaleTimeString(undefined, { timeStyle: "short" });
	if (chosen !== "mdy-12") return `${two(date.getHours())}:${two(date.getMinutes())}`;
	return `${two(date.getHours() % 12 || 12)}:${two(date.getMinutes())} ${date.getHours() >= 12 ? "PM" : "AM"}`;
}

function displayDateTime(date) {
	if (preference() === "browser") return date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
	return `${displayDate(date)} ${displayTime(date)}`;
}

function dayText(date) {
	return `${String(date.getFullYear()).padStart(4, "0")}-${two(date.getMonth() + 1)}-${two(date.getDate())}`;
}
function dayDate(day) {
	const date = new Date(2000, 0, 1);
	date.setFullYear(Number(day.slice(0, 4)), Number(day.slice(5, 7)) - 1, Number(day.slice(8, 10)));
	return date;
}
function addDays(day, count) {
	const date = dayDate(day);
	date.setDate(date.getDate() + count);
	return dayText(date);
}
function addMonths(day, count) {
	const date = dayDate(day);
	const wanted = date.getDate();
	date.setDate(1);
	date.setMonth(date.getMonth() + count);
	date.setDate(Math.min(wanted, new Date(date.getFullYear(), date.getMonth() + 1, 0).getDate()));
	return dayText(date);
}
function realDay(day) {
	return /^\d{4}-\d{2}-\d{2}$/u.test(day) && Number(day.slice(0, 4)) > 0 && dayText(dayDate(day)) === day;
}
function realTime(time) {
	return /^\d{2}:\d{2}$/u.test(time) && Number(time.slice(0, 2)) < 24 && Number(time.slice(3, 5)) < 60;
}
function clean(kind, value) {
	if (kind === "date") {
		return realDay(value) ? value : "";
	}
	if (kind === "time") {
		return realTime(value.slice(0, 5)) ? value.slice(0, 5) : "";
	}
	return realDay(value.slice(0, 10)) && value[10] === "T" && realTime(value.slice(11, 16)) ? value.slice(0, 16) : "";
}
function timeDate(day, time) {
	const date = dayDate(day);
	date.setHours(Number(time.slice(0, 2)), Number(time.slice(3, 5)), 0, 0);
	return date;
}
function shown(kind, value) {
	if (!value) {
		return "";
	}
	if (kind === "date") {
		return displayDate(dayDate(value));
	}
	return kind === "time" ? displayTime(timeDate("2000-01-01", value)) : displayDateTime(timeDate(value.slice(0, 10), value.slice(11)));
}
function upgrade(input) {
	const kind = input.getAttribute("type");
	let held = clean(kind, input.value);
	const write = () => nativeValue?.set?.call(input, shown(kind, held));
	input.dataset.moment = kind;
	input.type = "text";
	input.readOnly = true;
	input.placeholder = PLACEHOLDER[kind];
	input.setAttribute("autocomplete", "off");
	input.setAttribute("role", "combobox");
	input.setAttribute("aria-haspopup", "dialog");
	input.setAttribute("aria-expanded", "false");
	Object.defineProperty(input, "value", {
		configurable: true,
		get: () => held,
		set: (next) => {
			held = clean(kind, String(next));
			write();
		},
	});
	write();
	redraws.set(input, write);
}
function upgradeAll() {
	if (!matchMedia(FINE_POINTER).matches) {
		return;
	}
	for (const input of document.querySelectorAll(SOURCES)) {
		if (input.dataset.native === undefined) {
			upgrade(input);
		}
	}
}
function eligible(target) {
	return target instanceof HTMLInputElement && target.dataset.moment !== undefined && !target.disabled ? target : null;
}
function identity(anchor) {
	const selector = `input${IDENTITY.filter((name) => anchor.hasAttribute(name))
		.map((name) => `[${name}="${CSS.escape(anchor.getAttribute(name) ?? "")}"]`)
		.join("")}`;
	return { selector, ordinal: [...document.querySelectorAll(selector)].indexOf(anchor) };
}
function chosen(open) {
	const value = open.anchor.value;
	if (open.kind === "date") {
		return { day: value, time: "" };
	}
	return open.kind === "time" ? { day: "", time: value } : { day: value.slice(0, 10), time: value.slice(11) };
}
function bound(open, name) {
	return clean(open.kind, open.anchor.getAttribute(name) ?? "");
}
function clamp(open, value) {
	const min = bound(open, "min");
	const max = bound(open, "max");
	return min && value < min ? min : max && value > max ? max : value;
}
function dayAllowed(open, day) {
	const min = bound(open, "min").slice(0, 10);
	const max = bound(open, "max").slice(0, 10);
	return (!min || day >= min) && (!max || day <= max);
}
function spanAllowed(open, first, last) {
	const min = bound(open, "min");
	const max = bound(open, "max");
	return (!min || last >= min) && (!max || first <= max);
}
function element(tag, className, text = "") {
	const node = document.createElement(tag);
	node.className = className;
	node.textContent = text;
	return node;
}
function calendar(open, selected) {
	const today = dayText(new Date());
	const first = dayDate(open.month);
	const start = addDays(open.month, -((first.getDay() - firstWeekday() + 7) % 7));
	const box = element("div", "moment-calendar");
	const head = element("div", "moment-head");
	const back = element("div", "moment-step back");
	const forward = element("div", "moment-step");
	const week = element("div", "moment-week");
	const grid = element("div", "moment-days");
	back.dataset.step = "-1";
	back.setAttribute("role", "button");
	back.setAttribute("aria-label", "Previous month");
	forward.dataset.step = "1";
	forward.setAttribute("role", "button");
	forward.setAttribute("aria-label", "Next month");
	head.append(back, element("div", "moment-title", first.toLocaleDateString(undefined, { month: "long", year: "numeric" })), forward);
	grid.setAttribute("role", "grid");
	for (let index = 0; index < 7; index++) {
		week.append(element("span", "", dayDate(addDays(start, index)).toLocaleDateString(undefined, { weekday: "short" })));
	}
	for (let index = 0; index < 42; index++) {
		const day = addDays(start, index);
		const cell = element("div", "moment-day", String(Number(day.slice(8, 10))));
		cell.dataset.day = day;
		cell.setAttribute("role", "gridcell");
		cell.setAttribute("aria-label", dayDate(day).toLocaleDateString(undefined, { dateStyle: "full" }));
		cell.setAttribute("aria-selected", String(day === selected));
		cell.classList.toggle("outside", day.slice(0, 7) !== open.month.slice(0, 7));
		cell.classList.toggle("today", day === today);
		cell.classList.toggle("active", open.area === "days" && day === open.cursor);
		if (!dayAllowed(open, day)) {
			cell.setAttribute("aria-disabled", "true");
		}
		grid.append(cell);
	}
	box.append(head, week, grid);
	return box;
}
function minuteChoices(minute) {
	const choices = Array.from({ length: 12 }, (_, index) => index * 5);
	if (minute >= 0 && minute % 5 !== 0) {
		choices.push(minute);
		choices.sort((left, right) => left - right);
	}
	return choices;
}
function column(open, area, items) {
	const list = element("div", "moment-column");
	list.dataset.area = area;
	list.setAttribute("role", "listbox");
	list.classList.toggle("active", open.area === area);
	for (const item of items) {
		const option = element("div", "moment-option", item.label);
		option.dataset.value = String(item.value);
		option.setAttribute("role", "option");
		option.setAttribute("aria-selected", String(item.selected));
		if (item.disabled) {
			option.setAttribute("aria-disabled", "true");
		}
		list.append(option);
	}
	return list;
}
function clock(open, day, time) {
	const twelve = twelveHourClock();
	const hour = time ? Number(time.slice(0, 2)) : -1;
	const minute = time ? Number(time.slice(3, 5)) : -1;
	const afternoon = time ? hour >= 12 : open.afternoon;
	const limited = open.kind === "datetime-local" && day !== "";
	const box = element("div", "moment-clock");
	const hours = Array.from({ length: twelve ? 12 : 24 }, (_, index) => {
		const value = twelve ? index + (afternoon ? 12 : 0) : index;
		return {
			value,
			label: twelve ? String(index === 0 ? 12 : index) : two(value),
			selected: value === hour,
			disabled: limited && !spanAllowed(open, `${day}T${two(value)}:00`, `${day}T${two(value)}:59`),
		};
	});
	const minutes = minuteChoices(minute).map((value) => {
		const moment = `${day}T${two(Math.max(0, hour))}:${two(value)}`;
		return { value, label: two(value), selected: value === minute, disabled: limited && hour >= 0 && !spanAllowed(open, moment, moment) };
	});
	box.append(column(open, "hours", hours), column(open, "minutes", minutes));
	if (twelve) {
		box.append(
			column(open, "period", [
				{ value: 0, label: "AM", selected: !afternoon, disabled: false },
				{ value: 1, label: "PM", selected: afternoon, disabled: false },
			]),
		);
	}
	return box;
}
function footer(open) {
	const bar = element("div", "moment-foot");
	const action = (name, label, className = "moment-action") => {
		const button = element("div", className, label);
		button.dataset.act = name;
		button.setAttribute("role", "button");
		return button;
	};
	if (!open.anchor.required) {
		bar.append(action("clear", "Clear"));
	}
	bar.append(element("span", "moment-gap"));
	if (open.kind !== "time") {
		const today = action("today", "Today");
		if (!dayAllowed(open, dayText(new Date()))) {
			today.setAttribute("aria-disabled", "true");
		}
		bar.append(today);
	}
	if (open.kind !== "date") {
		bar.append(action("done", "Done", "moment-action primary"));
	}
	return bar;
}
function place(open) {
	const box = open.anchor.getBoundingClientRect();
	const style = open.panel.style;
	const height = open.panel.offsetHeight;
	const below = innerHeight - box.bottom - 12;
	const upward = below < height && box.top - 12 > below;
	const top = upward ? box.top - height - 5 : box.bottom + 5;
	style.left = `${Math.round(Math.max(8, Math.min(box.left, innerWidth - open.panel.offsetWidth - 8)))}px`;
	style.top = `${Math.round(Math.max(8, Math.min(top, innerHeight - height - 8)))}px`;
}
function draw(open) {
	const { day, time } = chosen(open);
	const body = element("div", "moment-body");
	if (open.kind !== "time") {
		body.append(calendar(open, day));
	}
	if (open.kind !== "date") {
		body.append(clock(open, day, time));
	}
	open.panel.replaceChildren(body, footer(open));
	open.panel.classList.toggle("keyed", open.keyed);
	for (const list of open.panel.querySelectorAll(".moment-column")) {
		const selected = list.querySelector('[aria-selected="true"]');
		if (selected) {
			list.scrollTop = selected.offsetTop - list.offsetTop - (list.clientHeight - selected.offsetHeight) / 2;
		}
	}
	place(open);
}
function close() {
	if (!current) {
		return;
	}
	const { anchor, before, panel } = current;
	current = null;
	panel.remove();
	anchor.removeAttribute("data-menu-open");
	anchor.setAttribute("aria-expanded", "false");
	if (anchor.isConnected && anchor.value !== before) {
		anchor.dispatchEvent(new Event("change", { bubbles: true }));
	}
}
function follow(open) {
	if (open.anchor.isConnected) {
		return;
	}
	const next = document.querySelectorAll(open.selector)[open.ordinal];
	if (!next || !eligible(next) || next.dataset.moment !== open.kind) {
		current = null;
		open.panel.remove();
		return;
	}
	open.anchor = next;
	next.setAttribute("data-menu-open", "");
	next.setAttribute("aria-expanded", "true");
	next.focus({ preventScroll: true });
	draw(open);
}
function show(anchor) {
	close();
	const kind = anchor.dataset.moment;
	const panel = element("div", `moment-menu ${kind === "datetime-local" ? "both" : kind}`);
	const now = new Date();
	panel.setAttribute("role", "dialog");
	panel.setAttribute("aria-label", PLACEHOLDER[kind]);
	const open = {
		anchor,
		kind,
		panel,
		month: "",
		cursor: "",
		area: kind === "time" ? "hours" : "days",
		afternoon: now.getHours() >= 12,
		keyed: false,
		before: anchor.value,
		typed: "",
		typedAt: 0,
		...identity(anchor),
	};
	const today = dayText(now);
	const min = bound(open, "min").slice(0, 10);
	const max = bound(open, "max").slice(0, 10);
	open.cursor = chosen(open).day || (min && today < min ? min : max && today > max ? max : today);
	open.month = `${open.cursor.slice(0, 7)}-01`;
	current = open;
	(anchor.closest("dialog") ?? document.body).append(panel);
	anchor.setAttribute("data-menu-open", "");
	anchor.setAttribute("aria-expanded", "true");
	draw(open);
}
function commit(open, value) {
	const next = value ? clamp(open, value) : "";
	if (next === open.anchor.value) {
		return;
	}
	open.anchor.value = next;
	open.anchor.dispatchEvent(new Event("input", { bubbles: true }));
}
function startTime(day) {
	const now = new Date();
	return day === dayText(now) ? `${two(Math.min(23, now.getHours() + 1))}:00` : "09:00";
}
function pickDay(open, day) {
	if (!dayAllowed(open, day)) {
		return;
	}
	open.cursor = day;
	open.month = `${day.slice(0, 7)}-01`;
	if (open.kind === "date") {
		commit(open, day);
		close();
		return;
	}
	commit(open, `${day}T${chosen(open).time || startTime(day)}`);
	draw(open);
}
function pickTime(open, hour, minute) {
	const time = `${two(hour)}:${two(minute)}`;
	if (open.kind === "time") {
		commit(open, time);
	} else {
		const day = chosen(open).day || (dayAllowed(open, open.cursor) ? open.cursor : dayText(new Date()));
		commit(open, `${day}T${time}`);
		open.cursor = chosen(open).day || open.cursor;
		open.month = `${open.cursor.slice(0, 7)}-01`;
	}
}
function timeNow(open) {
	const { time } = chosen(open);
	return time ? { hour: Number(time.slice(0, 2)), minute: Number(time.slice(3, 5)), set: true } : { hour: new Date().getHours(), minute: 0, set: false };
}
function pickPeriod(open, afternoon) {
	const { hour, minute, set } = timeNow(open);
	open.afternoon = afternoon;
	if (set) {
		pickTime(open, (hour % 12) + (afternoon ? 12 : 0), minute);
	}
}
function areas(open) {
	const list = open.kind === "time" ? [] : ["days"];
	if (open.kind !== "date") {
		list.push("hours", "minutes");
		if (twelveHourClock()) {
			list.push("period");
		}
	}
	return list;
}
function moveCursor(open, day) {
	const min = bound(open, "min").slice(0, 10);
	const max = bound(open, "max").slice(0, 10);
	open.cursor = min && day < min ? min : max && day > max ? max : day;
	open.month = `${open.cursor.slice(0, 7)}-01`;
	draw(open);
}
function stepTime(open, direction) {
	const { hour, minute, set } = timeNow(open);
	if (open.area === "hours") {
		pickTime(open, set ? (hour + direction + 24) % 24 : hour, minute);
	} else if (open.area === "minutes") {
		const next = direction > 0 ? Math.floor(minute / 5) * 5 + 5 : Math.ceil(minute / 5) * 5 - 5;
		pickTime(open, hour, set ? (next + 60) % 60 : minute);
	} else {
		pickPeriod(open, !(set ? hour >= 12 : open.afternoon));
	}
	draw(open);
}
function typeDigit(open, digit) {
	const now = Date.now();
	const { hour, minute, set } = timeNow(open);
	open.typed = now - open.typedAt > TYPING_PAUSE ? digit : open.typed + digit;
	open.typedAt = now;
	if (open.area === "hours") {
		if (Number(open.typed) > 23) {
			open.typed = digit;
		}
		const typed = Number(open.typed);
		const afternoon = set ? hour >= 12 : open.afternoon;
		const half = twelveHourClock() && typed <= 12;
		if (!half || typed > 0) {
			pickTime(open, half ? (typed % 12) + (afternoon ? 12 : 0) : typed, minute);
		}
		if (open.typed.length === 2 || typed > 2) {
			open.area = "minutes";
			open.typed = "";
		}
	} else if (open.area === "minutes") {
		if (Number(open.typed) > 59) {
			open.typed = digit;
		}
		pickTime(open, hour, Number(open.typed));
		if (open.typed.length === 2) {
			open.typed = "";
		}
	}
	draw(open);
}
function pressedDays(open, event) {
	const weekday = (dayDate(open.cursor).getDay() - firstWeekday() + 7) % 7;
	switch (event.key) {
		case "ArrowLeft":
			moveCursor(open, addDays(open.cursor, -1));
			return true;
		case "ArrowRight":
			moveCursor(open, addDays(open.cursor, 1));
			return true;
		case "ArrowUp":
			moveCursor(open, addDays(open.cursor, -7));
			return true;
		case "ArrowDown":
			moveCursor(open, addDays(open.cursor, 7));
			return true;
		case "Home":
			moveCursor(open, addDays(open.cursor, -weekday));
			return true;
		case "End":
			moveCursor(open, addDays(open.cursor, 6 - weekday));
			return true;
		case "PageUp":
			moveCursor(open, addMonths(open.cursor, event.shiftKey ? -12 : -1));
			return true;
		case "PageDown":
			moveCursor(open, addMonths(open.cursor, event.shiftKey ? 12 : 1));
			return true;
		case "Enter":
		case " ":
			pickDay(open, open.cursor);
			if (current === open && dayAllowed(open, open.cursor)) {
				open.area = "hours";
				draw(open);
			}
			return true;
		default:
			return false;
	}
}
function pressedTime(open, event) {
	const order = areas(open);
	const index = order.indexOf(open.area);
	switch (event.key) {
		case "ArrowUp":
			stepTime(open, -1);
			return true;
		case "ArrowDown":
			stepTime(open, 1);
			return true;
		case "ArrowLeft":
		case "ArrowRight": {
			const next = order[index + (event.key === "ArrowLeft" ? -1 : 1)];
			if (next) {
				open.area = next;
				open.typed = "";
				draw(open);
			}
			return true;
		}
		case "Enter":
		case " ":
			close();
			return true;
		default:
			if (/^\d$/u.test(event.key) && open.area !== "period") {
				typeDigit(open, event.key);
				return true;
			}
			if (open.area === "period" && /^[ap]$/iu.test(event.key)) {
				pickPeriod(open, event.key.toLowerCase() === "p");
				draw(open);
				return true;
			}
			return false;
	}
}
function pressed(open, event) {
	if (event.key === "Escape") {
		close();
		return true;
	}
	if (event.key === "Tab") {
		const order = areas(open);
		const next = order[order.indexOf(open.area) + (event.shiftKey ? -1 : 1)];
		if (!next) {
			close();
			return false;
		}
		open.area = next;
		open.typed = "";
		open.keyed = true;
		draw(open);
		return true;
	}
	if (event.ctrlKey || event.metaKey || event.altKey) {
		return false;
	}
	open.keyed = true;
	return open.area === "days" ? pressedDays(open, event) : pressedTime(open, event);
}
function clicked(open, target) {
	const item = target.closest("[data-day], [data-step], [data-act], .moment-option");
	if (!item || !open.panel.contains(item) || item.getAttribute("aria-disabled") === "true") {
		return;
	}
	open.keyed = false;
	if (item.dataset.day) {
		open.area = "days";
		pickDay(open, item.dataset.day);
		return;
	}
	if (item.dataset.step) {
		open.month = addMonths(open.month, Number(item.dataset.step));
		open.cursor = addMonths(open.cursor, Number(item.dataset.step));
		draw(open);
		return;
	}
	if (item.dataset.act === "clear") {
		commit(open, "");
		close();
		return;
	}
	if (item.dataset.act === "done") {
		close();
		return;
	}
	if (item.dataset.act === "today") {
		open.area = "days";
		pickDay(open, dayText(new Date()));
		return;
	}
	const area = item.closest(".moment-column")?.dataset.area;
	const value = Number(item.dataset.value);
	const { hour, minute } = timeNow(open);
	if (area === "hours") {
		pickTime(open, value, minute);
		open.area = "minutes";
	} else if (area === "minutes") {
		pickTime(open, hour, value);
		if (open.kind === "time") {
			close();
			return;
		}
	} else if (area === "period") {
		open.area = "period";
		pickPeriod(open, value === 1);
	}
	draw(open);
}
export function installDatePickers() {
	upgradeAll();
	document.addEventListener("formdata", (event) => {
		if (!(event.target instanceof HTMLFormElement)) return;
		for (const input of event.target.querySelectorAll("input[data-moment][name]")) {
			if (!input.disabled) event.formData.set(input.name, input.value);
		}
	});
	document.addEventListener("reset", (event) => {
		if (!(event.target instanceof HTMLFormElement)) return;
		const inputs = [...event.target.querySelectorAll("input[data-moment]")];
		const restore = () => {
			for (const input of inputs) input.value = input.getAttribute("value") ?? "";
		};
		restore();
		setTimeout(restore);
	});
	document.addEventListener("change", (event) => {
		if (!(event.target instanceof HTMLSelectElement) || event.target.id !== FORMAT_CONTROL) return;
		setTimeout(() => {
			for (const input of document.querySelectorAll("input[data-moment]")) redraws.get(input)?.();
		});
	});
	new MutationObserver(() => {
		upgradeAll();
		if (current) {
			follow(current);
		}
	}).observe(document.body, { childList: true, subtree: true });
	document.addEventListener(
		"mousedown",
		(event) => {
			const open = current;
			if (open && event.target instanceof Node && open.panel.contains(event.target)) {
				event.preventDefault();
				return;
			}
			const field = event.button === 0 ? eligible(event.target) : null;
			if (!field) {
				close();
				return;
			}
			event.preventDefault();
			field.focus();
			if (open?.anchor === field) {
				close();
			} else {
				show(field);
			}
		},
		true,
	);
	document.addEventListener("click", (event) => {
		if (current && event.target instanceof Element && current.panel.contains(event.target)) {
			clicked(current, event.target);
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
			const field = eligible(event.target);
			if (!field || event.ctrlKey || event.metaKey) {
				return;
			}
			if (event.key === " " || event.key === "ArrowDown" || event.key === "ArrowUp" || event.key === "F4") {
				event.preventDefault();
				show(field);
			} else if ((event.key === "Backspace" || event.key === "Delete") && !field.required && field.value) {
				event.preventDefault();
				field.value = "";
				field.dispatchEvent(new Event("input", { bubbles: true }));
				field.dispatchEvent(new Event("change", { bubbles: true }));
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
			const open = current;
			if (!open || (event.target instanceof Node && open.panel.contains(event.target))) {
				return;
			}
			const box = open.anchor.getBoundingClientRect();
			if (box.bottom < 0 || box.top > innerHeight) {
				close();
			} else {
				place(open);
			}
		},
		true,
	);
	window.addEventListener("resize", close);
	window.addEventListener("blur", close);
}
