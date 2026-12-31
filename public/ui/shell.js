import { installDatePickers } from "./date-picker.js";
import { installSelectMenus } from "./select-menu.js";

const toggle = document.getElementById("navToggle");
const backdrop = document.getElementById("navBackdrop");
const sidebar = document.getElementById("sidebar");
const wide = window.matchMedia("(min-width: 961px)");

function setOpen(open) {
	document.body.classList.toggle("nav-open", open);
	toggle?.setAttribute("aria-expanded", String(open));
	toggle?.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
}

toggle?.addEventListener("click", () => setOpen(!document.body.classList.contains("nav-open")));
backdrop?.addEventListener("click", () => setOpen(false));
sidebar?.addEventListener("click", (event) => {
	if (event.target instanceof Element && event.target.closest("a")) setOpen(false);
});
document.addEventListener("keydown", (event) => {
	if (event.key === "Escape" && document.body.classList.contains("nav-open")) {
		setOpen(false);
		toggle?.focus();
	}
});
wide.addEventListener("change", (event) => {
	if (event.matches) setOpen(false);
});

const userMenu = document.getElementById("userMenu");
const HASH_ACTIONS = { "#account": "openAccount", "#users": "openUsers", "#sso": "openSso", "#audit": "openAudit" };
const ROLE_NAMES = { administrator: "Administrator", member: "Member" };

userMenu?.addEventListener("click", (event) => {
	if (event.target instanceof Element && event.target.closest(".menu-item")) userMenu.open = false;
});
document.addEventListener("pointerdown", (event) => {
	if (userMenu?.open && event.target instanceof Node && !userMenu.contains(event.target)) userMenu.open = false;
});
document.addEventListener("keydown", (event) => {
	if (event.key === "Escape" && userMenu?.open) {
		userMenu.open = false;
		userMenu.querySelector("summary")?.focus();
	}
});

async function showSignedInUser() {
	const summary = document.getElementById("menuUser");
	if (!summary) return;
	try {
		const response = await fetch("/_burrowgate/api/admin/me", { headers: { accept: "application/json" } });
		if (!response.ok) return;
		const user = await response.json();
		summary.querySelector("strong").textContent = user.username ?? "";
		summary.querySelector("span").textContent = ROLE_NAMES[user.role] ?? "";
		summary.hidden = !user.username;
		for (const item of userMenu.querySelectorAll("a[data-administrator]")) item.classList.toggle("hidden", user.role !== "administrator");
	} catch {
		summary.hidden = true;
	}
}

void showSignedInUser();
window.addEventListener("load", () => {
	const target = document.getElementById(HASH_ACTIONS[window.location.hash] ?? "");
	if (!target) return;
	history.replaceState(null, "", window.location.pathname + window.location.search);
	target.click();
});

const topbar = document.querySelector(".topbar");
if (topbar) {
	const measure = () => document.documentElement.style.setProperty("--topbar-offset", `${topbar.offsetHeight}px`);
	new ResizeObserver(measure).observe(topbar);
	measure();
}

installSelectMenus();
installDatePickers();
