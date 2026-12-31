(() => {
	"use strict";

	// Runs before the page paints so the saved theme never flashes
	const KEY = "burrowgate-site-theme";
	const root = document.documentElement;
	const system = window.matchMedia("(prefers-color-scheme: dark)");

	const stored = () => {
		try {
			const value = localStorage.getItem(KEY);
			return value === "light" || value === "dark" ? value : "auto";
		} catch (err) {
			return "auto";
		}
	};

	const apply = (choice) => {
		root.dataset.theme = choice === "auto" ? (system.matches ? "dark" : "light") : choice;
		root.dataset.themeChoice = choice;
	};

	window.burrowgateTheme = {
		set(value) {
			const choice = value === "light" || value === "dark" ? value : "auto";
			try {
				if (choice === "auto") localStorage.removeItem(KEY);
				else localStorage.setItem(KEY, choice);
			} catch (err) {
				// The choice still applies to this page when storage is unavailable
			}
			apply(choice);
		},
	};

	system.addEventListener("change", () => apply(root.dataset.themeChoice || "auto"));
	apply(stored());
})();
