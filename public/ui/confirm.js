const DESTRUCTIVE = new Set(["Delete", "Permanently", "Remove", "Revoke", "Purge", "Clear", "Reset", "Reject", "Forget", "Leave", "Block"]);
const LABELS = { Permanently: "Delete" };

function element(name, className, text) {
	const node = document.createElement(name);
	if (className) node.className = className;
	if (text !== undefined) node.textContent = text;
	return node;
}

function button(className, label, type = "button") {
	const node = element("button", className, label);
	node.type = type;
	return node;
}

function parts(message) {
	const text = String(message).trim();
	const end = text.indexOf("?");
	const title = end === -1 ? text : text.slice(0, end + 1);
	const detail = end === -1 ? "" : text.slice(end + 1).trim();
	const verb = /^[A-Z][a-z]+/.exec(title)?.[0] ?? "";
	return { title, detail, verb };
}

function frame(title, detail, role) {
	const dialog = element("dialog", "confirm-dialog");
	const heading = element("h2", "", title);
	heading.id = "confirmDialogTitle";
	dialog.setAttribute("aria-labelledby", heading.id);
	if (role) dialog.setAttribute("role", role);
	dialog.append(heading);
	if (detail) dialog.append(element("p", "confirm-detail", detail));
	return dialog;
}

function outside(dialog, event) {
	const box = dialog.getBoundingClientRect();
	return event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom;
}

function present(dialog, focusTarget, result, dismissible = true) {
	const opener = document.activeElement;
	let pressedOutside = false;
	return new Promise((resolve) => {
		dialog.addEventListener("mousedown", (event) => {
			pressedOutside = event.target === dialog && outside(dialog, event);
		});
		dialog.addEventListener("click", (event) => {
			if (dismissible && pressedOutside && event.target === dialog && outside(dialog, event)) dialog.close("cancel");
		});
		dialog.addEventListener("close", () => {
			const value = result(dialog.returnValue === "confirm");
			dialog.remove();
			if (opener instanceof HTMLElement && opener.isConnected) opener.focus({ preventScroll: true });
			resolve(value);
		});
		document.body.append(dialog);
		dialog.showModal();
		focusTarget.focus();
	});
}

export function confirmAction(message, options = {}) {
	const { title, detail, verb } = parts(message);
	const danger = options.danger ?? DESTRUCTIVE.has(verb);
	const label = options.confirmLabel ?? LABELS[verb] ?? (verb.length > 2 ? verb : "Confirm");
	const dialog = frame(title, detail, "alertdialog");
	const actions = element("div", "confirm-actions");
	const cancel = button("button secondary", options.cancelLabel ?? "Cancel");
	const accept = button(danger ? "button danger-solid" : "button", label);
	cancel.addEventListener("click", () => dialog.close("cancel"));
	accept.addEventListener("click", () => dialog.close("confirm"));
	actions.append(cancel, accept);
	dialog.append(actions);
	return present(dialog, danger ? cancel : accept, (confirmed) => confirmed);
}

export function promptAction(message, options = {}) {
	const { title, detail, verb } = parts(message);
	const danger = options.danger ?? DESTRUCTIVE.has(verb);
	const label = options.confirmLabel ?? LABELS[verb] ?? (verb.length > 2 ? verb : "Confirm");
	const dialog = frame(title, detail);
	const form = element("form", "confirm-form");
	const field = element("label", "confirm-field");
	const input = element("input", "input");
	const actions = element("div", "confirm-actions");
	const cancel = button("button secondary", options.cancelLabel ?? "Cancel");
	const accept = button(danger ? "button danger-solid" : "button", label, "submit");
	const ready = () => {
		accept.disabled = options.expect !== undefined && input.value !== options.expect;
	};
	input.type = options.type ?? "text";
	input.value = options.value ?? "";
	input.required = options.required ?? true;
	input.autocomplete = input.type === "password" ? "new-password" : "off";
	input.spellcheck = false;
	if (options.placeholder) input.placeholder = options.placeholder;
	if (options.minLength) input.minLength = options.minLength;
	if (input.type === "number") {
		input.min = String(options.min ?? 0);
		input.step = "1";
		input.inputMode = "numeric";
	}
	input.addEventListener("input", ready);
	ready();
	field.append(element("span", "", options.label ?? "Value"), input);
	cancel.addEventListener("click", () => dialog.close("cancel"));
	form.addEventListener("submit", (event) => {
		event.preventDefault();
		if (!accept.disabled) dialog.close("confirm");
	});
	actions.append(cancel, accept);
	form.append(field, actions);
	dialog.append(form);
	return present(dialog, input, (confirmed) => (confirmed ? input.value : null));
}

export function revealSecret(title, detail, secret) {
	const dialog = frame(title, detail);
	const row = element("div", "confirm-secret");
	const input = element("input", "input");
	const copy = button("button secondary", "Copy");
	const actions = element("div", "confirm-actions");
	const done = button("button", "Done");
	input.type = "text";
	input.readOnly = true;
	input.value = String(secret ?? "");
	input.setAttribute("aria-label", title);
	input.addEventListener("focus", () => input.select());
	copy.addEventListener("click", async () => {
		try {
			await navigator.clipboard.writeText(input.value);
		} catch {
			input.select();
			document.execCommand("copy");
		}
		copy.textContent = "Copied";
	});
	done.addEventListener("click", () => dialog.close("confirm"));
	row.append(input, copy);
	actions.append(done);
	dialog.append(row, actions);
	return present(dialog, input, () => undefined, false);
}
