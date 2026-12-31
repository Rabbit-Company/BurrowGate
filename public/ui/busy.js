export async function withBusyButton(button, task) {
	const width = button.style.minWidth;
	button.style.minWidth = `${button.offsetWidth}px`;
	button.disabled = true;
	button.setAttribute("aria-busy", "true");
	try {
		return await task();
	} finally {
		button.disabled = false;
		button.removeAttribute("aria-busy");
		button.style.minWidth = width;
	}
}
