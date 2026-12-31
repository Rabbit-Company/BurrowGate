import { byId, escapeHtml } from "../admin-shared.js";

export const CHALLENGE_PROVIDER_SCHEMAS = {
	"pow-sha256": {
		label: "SHA-256 proof of work",
		fields: [{ key: "difficulty", label: "Difficulty", type: "number", min: 8, max: 63, default: 18, required: true }],
	},
	hcaptcha: {
		label: "hCaptcha",
		fields: [
			{ key: "siteKey", label: "Site key", type: "text", required: true, maxLength: 256 },
			{ key: "secretKey", label: "Secret key", type: "secret", required: true, maxLength: 512 },
			{ key: "theme", label: "Theme", type: "select", options: ["", "light", "dark", "auto"], default: "" },
			{ key: "size", label: "Size", type: "select", options: ["", "normal", "compact", "invisible"], default: "" },
		],
	},
	turnstile: {
		label: "Cloudflare Turnstile",
		fields: [
			{ key: "siteKey", label: "Site key", type: "text", required: true, maxLength: 256 },
			{ key: "secretKey", label: "Secret key", type: "secret", required: true, maxLength: 512 },
			{ key: "theme", label: "Theme", type: "select", options: ["", "light", "dark", "auto"], default: "" },
			{ key: "size", label: "Size", type: "select", options: ["", "normal", "flexible", "compact"], default: "" },
		],
	},
	"recaptcha-v2": {
		label: "reCAPTCHA v2",
		fields: [
			{ key: "siteKey", label: "Site key", type: "text", required: true, maxLength: 256 },
			{ key: "secretKey", label: "Secret key", type: "secret", required: true, maxLength: 512 },
			{ key: "theme", label: "Theme", type: "select", options: ["", "light", "dark"], default: "" },
			{ key: "size", label: "Size", type: "select", options: ["", "normal", "compact", "invisible"], default: "" },
		],
	},
	"recaptcha-v3": {
		label: "reCAPTCHA v3",
		fields: [
			{ key: "siteKey", label: "Site key", type: "text", required: true, maxLength: 256 },
			{ key: "secretKey", label: "Secret key", type: "secret", required: true, maxLength: 512 },
			{ key: "action", label: "Action name", type: "text", maxLength: 100 },
			{ key: "scoreThreshold", label: "Minimum score", type: "decimal", min: 0, max: 1, step: 0.05, default: 0.5, required: true },
		],
	},
	slider: {
		label: "Drag slider",
		fields: [
			{ key: "trackWidth", label: "Track width (px)", type: "number", min: 220, max: 400, default: 300, required: true },
			{ key: "pieceSize", label: "Piece size (px)", type: "number", min: 28, max: 56, default: 40, required: true },
			{ key: "pieceShape", label: "Piece shape", type: "select", options: ["circle", "square"], default: "circle" },
			{ key: "pieceColor", label: "Piece color", type: "color", default: "#2563eb" },
			{ key: "targetColor", label: "Target color", type: "color", default: "#22d3ee" },
			{ key: "trackColor", label: "Track color", type: "color", default: "#94a3b8" },
			{ key: "backgroundColor", label: "Background color", type: "color", default: "#0b1220" },
		],
	},
	trace: {
		label: "Trace the path",
		fields: [
			{
				key: "shape",
				label: "Track shape",
				type: "select",
				options: ["chokepoint", "bezier", "zigzag", "loop"],
				default: "chokepoint",
			},
			{ key: "pathWidth", label: "Path width (px)", type: "number", min: 48, max: 96, default: 60, required: true },
			{ key: "trackColor", label: "Track/wall color", type: "color", default: "#1e293b" },
			{ key: "targetColor", label: "Target color", type: "color", default: "#ff4d4d" },
			{ key: "trailColor", label: "Trail color", type: "color", default: "#22d3ee" },
			{ key: "ballColor", label: "Ball color", type: "color", default: "#2563eb" },
			{ key: "backgroundColor", label: "Background color", type: "color", default: "#0b1220" },
		],
	},
	password: {
		label: "Shared password",
		fields: [{ key: "password", label: "Password", type: "password", required: true, maxLength: 256 }],
	},
	quiz: {
		label: "Quiz questions",
		fields: [
			{
				key: "questionCount",
				label: "Questions per round",
				type: "number",
				min: 1,
				max: 20,
				default: 3,
				required: true,
				hint: "How many distinct random questions are drawn from the pool below each round.",
			},
			{
				key: "passPercent",
				label: "Pass threshold (%)",
				type: "number",
				min: 1,
				max: 100,
				default: 100,
				required: true,
				hint: "Visitor needs at least this percentage of the round's questions correct (rounded up) to pass. 100 requires every question correct.",
			},
			{ key: "optionColor", label: "Option button color", type: "color", default: "#0f172a" },
			{ key: "optionBorderColor", label: "Option border color", type: "color", default: "#202d4b" },
			{ key: "optionTextColor", label: "Option text color", type: "color", default: "#e5e7eb" },
			{ key: "accentColor", label: "Accent color (hover/focus)", type: "color", default: "#2563eb" },
			{
				key: "questions",
				label: "Questions",
				type: "qa-repeater",
				required: true,
				fullWidth: true,
				hint: "Each question keeps its own correct answer and wrong answers, so options are always relevant to what's asked. Order doesn't matter because a random set is drawn each round. Up to 50 questions.",
			},
		],
	},
	snake: {
		label: "Snake game",
		fields: [
			{ key: "gridSize", label: "Grid size", type: "number", min: 10, max: 40, default: 16, required: true },
			{ key: "applesRequired", label: "Apples required", type: "number", min: 1, max: 30, default: 5, required: true },
			{ key: "tickMs", label: "Speed (ms per move)", type: "number", min: 60, max: 500, default: 150, required: true },
			{ key: "backgroundColor", label: "Background color", type: "color", default: "#0b1220" },
			{ key: "appleColor", label: "Apple color", type: "color", default: "#22d3ee" },
			{ key: "snakeColor", label: "Snake body color", type: "color", default: "#2563eb" },
			{ key: "snakeHeadColor", label: "Snake head color", type: "color", default: "#60a5fa" },
		],
	},
};

const CHALLENGE_STEP_MAX = 16;

const QUIZ_QUESTION_MAX = 50;

function looksLikeEncryptedSecret(value) {
	return /^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u.test(String(value ?? ""));
}

function looksLikeArgon2Hash(value) {
	return /^\$argon2id\$/.test(String(value ?? ""));
}

function challengeStepFieldHtml(field, value) {
	const labelOpen = field.fullWidth ? '<label class="field-full">' : "<label>";
	if (field.type === "select") {
		const current = value ?? field.default;
		const options = field.options
			.map((option) => `<option value="${escapeHtml(option)}"${current === option ? " selected" : ""}>${escapeHtml(option || "Default")}</option>`)
			.join("");
		return `${labelOpen}<span>${escapeHtml(field.label)}</span><select class="select" data-challenge-field="${escapeHtml(field.key)}">${options}</select></label>`;
	}
	if (field.type === "secret") {
		const encrypted = looksLikeEncryptedSecret(value);
		const placeholder = encrypted ? "Leave blank to keep the current secret key" : field.label;
		const original = encrypted ? escapeHtml(String(value)) : "";
		return `${labelOpen}<span>${escapeHtml(field.label)}</span><input class="input" type="password" autocomplete="new-password" data-challenge-field="${escapeHtml(field.key)}" data-original-secret="${original}" maxlength="${field.maxLength}" placeholder="${escapeHtml(placeholder)}"></label>`;
	}
	if (field.type === "password") {
		const hashed = looksLikeArgon2Hash(value);
		const placeholder = hashed ? "Leave blank to keep the current password" : field.label;
		const original = hashed ? escapeHtml(String(value)) : "";
		return `${labelOpen}<span>${escapeHtml(field.label)}</span><input class="input" type="password" autocomplete="new-password" data-challenge-field="${escapeHtml(field.key)}" data-original-secret="${original}" maxlength="${field.maxLength}" placeholder="${escapeHtml(placeholder)}"></label>`;
	}
	if (field.type === "color") {
		return `${labelOpen}<span>${escapeHtml(field.label)}</span><input class="input color-input" type="color" data-challenge-field="${escapeHtml(field.key)}" value="${escapeHtml(String(value ?? field.default))}"></label>`;
	}
	if (field.type === "number") {
		return `${labelOpen}<span>${escapeHtml(field.label)}</span><input class="input" type="number" min="${field.min}" max="${field.max}" data-challenge-field="${escapeHtml(field.key)}" value="${escapeHtml(String(value ?? field.default))}">${field.hint ? `<small class="muted">${escapeHtml(field.hint)}</small>` : ""}</label>`;
	}
	if (field.type === "decimal") {
		return `${labelOpen}<span>${escapeHtml(field.label)}</span><input class="input" type="number" step="${field.step ?? 0.01}" min="${field.min}" max="${field.max}" data-challenge-field="${escapeHtml(field.key)}" value="${escapeHtml(String(value ?? field.default))}"></label>`;
	}
	if (field.type === "textlist") {
		const lines = Array.isArray(value) ? value.join("\n") : "";
		return `${labelOpen}<span>${escapeHtml(field.label)}</span><textarea class="input code-input" rows="4" data-challenge-field="${escapeHtml(field.key)}" placeholder="${escapeHtml(field.placeholder ?? "One per line")}">${escapeHtml(lines)}</textarea>${field.hint ? `<small class="muted">${escapeHtml(field.hint)}</small>` : ""}</label>`;
	}
	if (field.type === "qa-repeater") {
		return quizQuestionsFieldHtml(field, value);
	}
	return `${labelOpen}<span>${escapeHtml(field.label)}</span><input class="input" type="text" maxlength="${field.maxLength}" data-challenge-field="${escapeHtml(field.key)}" value="${escapeHtml(value ?? "")}"></label>`;
}

function quizQuestionCardHtml(entry) {
	const question = entry?.question ?? "";
	const correctAnswers = Array.isArray(entry?.correctAnswers) ? entry.correctAnswers.join("\n") : "";
	const wrongAnswers = Array.isArray(entry?.wrongAnswers) ? entry.wrongAnswers.join("\n") : "";
	return (
		'<div class="quiz-question-item">' +
		'<div class="quiz-question-header">' +
		'<span class="quiz-question-order"></span>' +
		'<div class="quiz-question-actions">' +
		'<button class="button secondary compact" type="button" data-quiz-question-up>Move up</button>' +
		'<button class="button secondary compact" type="button" data-quiz-question-down>Move down</button>' +
		'<button class="button danger compact" type="button" data-quiz-question-remove>Remove</button>' +
		"</div></div>" +
		`<label><span>Question</span><input class="input" type="text" maxlength="300" data-quiz-field="question" value="${escapeHtml(question)}"></label>` +
		`<label><span>Correct answers</span><textarea class="input" rows="3" placeholder="One per line" data-quiz-field="correctAnswers">${escapeHtml(correctAnswers)}</textarea><small class="muted">One per line. These are accepted alternate phrasings of the same answer. A random one is shown each round.</small></label>` +
		`<label><span>Wrong answers</span><textarea class="input" rows="3" placeholder="One per line" data-quiz-field="wrongAnswers">${escapeHtml(wrongAnswers)}</textarea><small class="muted">One per line. Up to 3 random ones are shown alongside the correct answer.</small></label>` +
		"</div>"
	);
}

function quizQuestionsFieldHtml(field, value) {
	const entries = Array.isArray(value) && value.length > 0 ? value : [null];
	const cards = entries.map(quizQuestionCardHtml).join("");
	return (
		`<div class="quiz-questions-field field-full" data-challenge-field="${escapeHtml(field.key)}">` +
		`<span>${escapeHtml(field.label)}</span>` +
		`<div class="quiz-question-list" data-quiz-question-list>${cards}</div>` +
		'<button class="button secondary compact" type="button" data-quiz-question-add>Add question</button>' +
		(field.hint ? `<small class="muted">${escapeHtml(field.hint)}</small>` : "") +
		"</div>"
	);
}

function renumberQuizQuestions(listEl) {
	const items = [...listEl.querySelectorAll(".quiz-question-item")];
	items.forEach((item, index) => {
		item.querySelector(".quiz-question-order").textContent = `Question ${index + 1}`;
		item.querySelector("[data-quiz-question-up]").disabled = index === 0;
		item.querySelector("[data-quiz-question-down]").disabled = index === items.length - 1;
		item.querySelector("[data-quiz-question-remove]").disabled = items.length <= 1;
	});
	const addButton = listEl.closest(".quiz-questions-field")?.querySelector("[data-quiz-question-add]");
	if (addButton) addButton.disabled = items.length >= QUIZ_QUESTION_MAX;
}

function addQuizQuestion(listEl) {
	if (listEl.querySelectorAll(".quiz-question-item").length >= QUIZ_QUESTION_MAX) return;
	listEl.insertAdjacentHTML("beforeend", quizQuestionCardHtml(null));
	renumberQuizQuestions(listEl);
}

function moveQuizQuestion(cardEl, direction) {
	const listEl = cardEl.closest("[data-quiz-question-list]");
	if (direction === "up") {
		const previous = cardEl.previousElementSibling;
		if (previous) listEl.insertBefore(cardEl, previous);
	} else {
		const next = cardEl.nextElementSibling;
		if (next) listEl.insertBefore(next, cardEl);
	}
	renumberQuizQuestions(listEl);
}

function removeQuizQuestion(cardEl) {
	const listEl = cardEl.closest("[data-quiz-question-list]");
	if (listEl.querySelectorAll(".quiz-question-item").length <= 1) return;
	cardEl.remove();
	renumberQuizQuestions(listEl);
}

function initQuizQuestionLists(root) {
	for (const listEl of root.querySelectorAll("[data-quiz-question-list]")) renumberQuizQuestions(listEl);
}

function challengeStepFieldsHtml(provider, config) {
	const schema = CHALLENGE_PROVIDER_SCHEMAS[provider];
	if (!schema) return '<div class="site-form-grid challenge-step-fields"></div>';
	return `<div class="site-form-grid challenge-step-fields">${schema.fields.map((field) => challengeStepFieldHtml(field, config?.[field.key])).join("")}</div>`;
}

function challengeStepProviderOptions(selected) {
	return Object.entries(CHALLENGE_PROVIDER_SCHEMAS)
		.map(([name, schema]) => `<option value="${escapeHtml(name)}"${name === selected ? " selected" : ""}>${escapeHtml(schema.label)}</option>`)
		.join("");
}

function challengeStepCardHtml(step) {
	const provider = CHALLENGE_PROVIDER_SCHEMAS[step.provider] ? step.provider : "pow-sha256";
	return `<div class="challenge-step-item"><div class="challenge-step-header"><span class="challenge-step-order"></span><select class="select challenge-step-provider">${challengeStepProviderOptions(provider)}</select><div class="challenge-step-actions"><button class="button secondary compact" type="button" data-challenge-step-up>Move up</button><button class="button secondary compact" type="button" data-challenge-step-down>Move down</button><button class="button danger compact" type="button" data-challenge-step-remove>Remove</button></div></div>${challengeStepFieldsHtml(provider, step.config)}</div>`;
}

function syncColorInputSwatches(root) {
	for (const input of root.querySelectorAll('input[type="color"]')) {
		const value = input.getAttribute("value");
		if (value) input.value = value;
	}
}

export function renderChallengeSteps(scope, steps) {
	const container = byId(`${scope}ChallengeSteps`);
	container.innerHTML = (steps ?? []).map((step) => challengeStepCardHtml(step)).join("");
	syncColorInputSwatches(container);
	initQuizQuestionLists(container);
	renumberChallengeSteps(scope);
}

function renumberChallengeSteps(scope) {
	const container = byId(`${scope}ChallengeSteps`);
	const items = [...container.querySelectorAll(".challenge-step-item")];
	items.forEach((item, index) => {
		item.querySelector(".challenge-step-order").textContent = `Step ${index + 1}`;
		item.querySelector("[data-challenge-step-up]").disabled = index === 0;
		item.querySelector("[data-challenge-step-down]").disabled = index === items.length - 1;
		item.querySelector("[data-challenge-step-remove]").disabled = items.length <= 1;
	});
	const addButton = document.querySelector(`button[data-challenge-add="${scope}"]`);
	if (addButton) addButton.disabled = items.length >= CHALLENGE_STEP_MAX;
}

function addChallengeStep(scope) {
	const container = byId(`${scope}ChallengeSteps`);
	if (container.querySelectorAll(".challenge-step-item").length >= CHALLENGE_STEP_MAX) return;
	container.insertAdjacentHTML("beforeend", challengeStepCardHtml(defaultChallengePolicy()[0]));
	syncColorInputSwatches(container);
	initQuizQuestionLists(container);
	renumberChallengeSteps(scope);
}

function moveChallengeStep(cardEl, direction) {
	const list = cardEl.closest(".challenge-step-list");
	if (direction === "up") {
		const previous = cardEl.previousElementSibling;
		if (previous) list.insertBefore(cardEl, previous);
	} else {
		const next = cardEl.nextElementSibling;
		if (next) list.insertBefore(next, cardEl);
	}
	renumberChallengeSteps(list.id.replace("ChallengeSteps", ""));
}

function removeChallengeStep(cardEl) {
	const list = cardEl.closest(".challenge-step-list");
	if (list.querySelectorAll(".challenge-step-item").length <= 1) return;
	const scope = list.id.replace("ChallengeSteps", "");
	cardEl.remove();
	renumberChallengeSteps(scope);
}

export function onChallengeStepProviderChange(selectEl) {
	const card = selectEl.closest(".challenge-step-item");
	card.querySelector(".challenge-step-fields").outerHTML = challengeStepFieldsHtml(selectEl.value, {});
	syncColorInputSwatches(card);
	initQuizQuestionLists(card);
}

export function collectChallengeSteps(scope) {
	const items = [...byId(`${scope}ChallengeSteps`).querySelectorAll(".challenge-step-item")];
	if (items.length === 0) throw new Error("Add at least one challenge step.");
	if (items.length > CHALLENGE_STEP_MAX) throw new Error(`No more than ${CHALLENGE_STEP_MAX} challenge steps are allowed.`);
	return items.map((item, index) => {
		const provider = item.querySelector(".challenge-step-provider").value;
		const schema = CHALLENGE_PROVIDER_SCHEMAS[provider];
		const config = {};
		for (const field of schema?.fields ?? []) {
			const input = item.querySelector(`[data-challenge-field="${field.key}"]`);
			if (!input) continue;
			if (field.type === "select") {
				if (input.value !== "") config[field.key] = input.value;
				continue;
			}
			if (field.type === "secret" || field.type === "password") {
				const value = input.value.trim() || input.dataset.originalSecret || "";
				if (field.required && !value) throw new Error(`Step ${index + 1}: ${field.label} is required.`);
				if (value) config[field.key] = value;
				continue;
			}
			if (field.type === "number") {
				const numberValue = Number(input.value);
				if (!Number.isInteger(numberValue) || numberValue < field.min || numberValue > field.max) {
					throw new Error(`Step ${index + 1}: ${field.label} must be a whole number from ${field.min} to ${field.max}.`);
				}
				config[field.key] = numberValue;
				continue;
			}
			if (field.type === "decimal") {
				const decimalValue = Number(input.value);
				if (!Number.isFinite(decimalValue) || decimalValue < field.min || decimalValue > field.max) {
					throw new Error(`Step ${index + 1}: ${field.label} must be a number from ${field.min} to ${field.max}.`);
				}
				config[field.key] = decimalValue;
				continue;
			}
			if (field.type === "textlist") {
				const lines = input.value
					.split("\n")
					.map((line) => line.trim())
					.filter(Boolean);
				if (field.required && lines.length === 0) throw new Error(`Step ${index + 1}: ${field.label} needs at least one line.`);
				if (lines.length > 0) config[field.key] = lines;
				continue;
			}
			if (field.type === "qa-repeater") {
				const splitLines = (value) =>
					value
						.split("\n")
						.map((line) => line.trim())
						.filter(Boolean);
				const entries = [...input.querySelectorAll(".quiz-question-item")]
					.map((card) => ({
						question: card.querySelector('[data-quiz-field="question"]').value.trim(),
						correctAnswers: splitLines(card.querySelector('[data-quiz-field="correctAnswers"]').value),
						wrongAnswers: splitLines(card.querySelector('[data-quiz-field="wrongAnswers"]').value),
					}))
					.filter((entry) => entry.question && entry.correctAnswers.length > 0 && entry.wrongAnswers.length > 0);
				if (field.required && entries.length === 0) throw new Error(`Step ${index + 1}: ${field.label} needs at least one complete question.`);
				if (entries.length > 0) config[field.key] = entries;
				continue;
			}
			const textValue = input.value.trim();
			if (field.required && !textValue) throw new Error(`Step ${index + 1}: ${field.label} is required.`);
			if (textValue) config[field.key] = textValue;
		}
		return { provider, config };
	});
}

export function updateRouteChallengePolicyControls() {
	const override = byId("routeChallengePolicyMode").value === "override";
	byId("routeChallengeStepsPanel").classList.toggle("hidden", !override);
	if (override && byId("routeChallengeSteps").querySelectorAll(".challenge-step-item").length === 0) {
		renderChallengeSteps("route", defaultChallengePolicy());
	}
}

export function defaultChallengePolicy() {
	return [{ provider: "pow-sha256", config: { difficulty: 18 } }];
}

export function bindChallengeStepsActions() {
	byId("routeChallengePolicyMode").addEventListener("change", updateRouteChallengePolicyControls);
}

export async function handleChallengeStepsClick(event) {
	const challengeAddButton = event.target.closest("button[data-challenge-add]");
	if (challengeAddButton) {
		addChallengeStep(challengeAddButton.dataset.challengeAdd);
		return true;
	}
	const challengeStepUpButton = event.target.closest("button[data-challenge-step-up]");
	if (challengeStepUpButton) {
		moveChallengeStep(challengeStepUpButton.closest(".challenge-step-item"), "up");
		return true;
	}
	const challengeStepDownButton = event.target.closest("button[data-challenge-step-down]");
	if (challengeStepDownButton) {
		moveChallengeStep(challengeStepDownButton.closest(".challenge-step-item"), "down");
		return true;
	}
	const challengeStepRemoveButton = event.target.closest("button[data-challenge-step-remove]");
	if (challengeStepRemoveButton) {
		removeChallengeStep(challengeStepRemoveButton.closest(".challenge-step-item"));
		return true;
	}
	const quizQuestionAddButton = event.target.closest("button[data-quiz-question-add]");
	if (quizQuestionAddButton) {
		addQuizQuestion(quizQuestionAddButton.closest(".quiz-questions-field").querySelector("[data-quiz-question-list]"));
		return true;
	}
	const quizQuestionUpButton = event.target.closest("button[data-quiz-question-up]");
	if (quizQuestionUpButton) {
		moveQuizQuestion(quizQuestionUpButton.closest(".quiz-question-item"), "up");
		return true;
	}
	const quizQuestionDownButton = event.target.closest("button[data-quiz-question-down]");
	if (quizQuestionDownButton) {
		moveQuizQuestion(quizQuestionDownButton.closest(".quiz-question-item"), "down");
		return true;
	}
	const quizQuestionRemoveButton = event.target.closest("button[data-quiz-question-remove]");
	if (quizQuestionRemoveButton) {
		removeQuizQuestion(quizQuestionRemoveButton.closest(".quiz-question-item"));
		return true;
	}
	return false;
}
