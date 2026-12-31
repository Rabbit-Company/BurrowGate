const from = document.getElementById("dateFrom");
const to = document.getElementById("dateTo");
const apply = document.getElementById("applyDateRange");

function localValue(time) {
	const date = new Date(time);
	const pad = (part) => String(part).padStart(2, "0");
	return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

for (const button of document.querySelectorAll("[data-range-hours]")) {
	button.addEventListener("click", () => {
		if (!from || !to || !apply) return;
		const end = Math.ceil(Date.now() / 60_000) * 60_000;
		from.value = localValue(end - Number(button.dataset.rangeHours) * 3_600_000);
		to.value = localValue(end);
		apply.click();
	});
}
