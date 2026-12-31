const STORAGE_KEY = "burrowgate-theme";
const CHOICES = ["light", "dark", "auto"];
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");

function storedChoice() {
	try {
		const value = localStorage.getItem(STORAGE_KEY);
		return CHOICES.includes(value) ? value : "auto";
	} catch {
		return "auto";
	}
}

function resolvedTheme(choice) {
	if (choice === "auto") return systemDark.matches ? "dark" : "light";
	return choice;
}

function apply(choice) {
	const theme = resolvedTheme(choice);
	const changed = document.documentElement.dataset.theme !== theme;
	document.documentElement.dataset.theme = theme;
	for (const button of document.querySelectorAll("[data-theme-choice]")) {
		button.setAttribute("aria-pressed", String(button.dataset.themeChoice === choice));
	}
	if (changed) document.dispatchEvent(new CustomEvent("burrowgate:theme", { detail: { theme } }));
}

function choose(choice) {
	try {
		if (choice === "auto") localStorage.removeItem(STORAGE_KEY);
		else localStorage.setItem(STORAGE_KEY, choice);
	} catch {}
	apply(choice);
}

for (const button of document.querySelectorAll("[data-theme-choice]")) {
	button.addEventListener("click", () => choose(button.dataset.themeChoice));
}

systemDark.addEventListener("change", () => apply(storedChoice()));
window.addEventListener("storage", (event) => {
	if (event.key === STORAGE_KEY) apply(storedChoice());
});

apply(storedChoice());
