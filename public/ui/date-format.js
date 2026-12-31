const STORAGE_KEY = "burrowgate.admin.date-time-format";
const FORMATS = new Set(["iso-24", "dmy-24", "mdy-12", "browser"]);

function twoDigits(value) {
	return String(value).padStart(2, "0");
}

export function storedDateTimeFormat() {
	try {
		const stored = localStorage.getItem(STORAGE_KEY);
		return stored && FORMATS.has(stored) ? stored : "iso-24";
	} catch {
		return "iso-24";
	}
}

export function formatDateTime(value, format = storedDateTimeFormat()) {
	const date = value instanceof Date ? value : new Date(typeof value === "string" && Number.isNaN(Number(value)) ? value : Number(value));
	if (Number.isNaN(date.getTime())) return "-";
	if (format === "browser") return date.toLocaleString();
	const year = date.getFullYear();
	const month = twoDigits(date.getMonth() + 1);
	const day = twoDigits(date.getDate());
	const minutes = twoDigits(date.getMinutes());
	const seconds = twoDigits(date.getSeconds());
	if (format === "mdy-12") {
		const suffix = date.getHours() >= 12 ? "PM" : "AM";
		return `${month}/${day}/${year} ${twoDigits(date.getHours() % 12 || 12)}:${minutes}:${seconds} ${suffix}`;
	}
	const time = `${twoDigits(date.getHours())}:${minutes}:${seconds}`;
	return format === "dmy-24" ? `${day}/${month}/${year} ${time}` : `${year}-${month}-${day} ${time}`;
}
