export interface Random {
	next(): number;
	between(min: number, max: number): number;
	integer(min: number, max: number): number;
	chance(probability: number): boolean;
	pick<T>(items: readonly T[]): T;
	weighted<T>(items: readonly (readonly [T, number])[]): T;
	id(prefix: string): string;
}

export function createRandom(seed: number): Random {
	let state = seed >>> 0;
	const next = () => {
		state = (state + 0x6d2b79f5) >>> 0;
		let value = state;
		value = Math.imul(value ^ (value >>> 15), value | 1);
		value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
		return ((value ^ (value >>> 14)) >>> 0) / 4_294_967_296;
	};
	const between = (min: number, max: number) => min + next() * (max - min);
	const integer = (min: number, max: number) => Math.floor(between(min, max + 1));
	return {
		next,
		between,
		integer,
		chance: (probability) => next() < probability,
		pick: (items) => items[Math.floor(next() * items.length)]!,
		weighted: (items) => {
			let total = 0;
			for (const [, weight] of items) total += weight;
			let roll = next() * total;
			for (const [item, weight] of items) {
				roll -= weight;
				if (roll <= 0) return item;
			}
			return items[items.length - 1]![0];
		},
		id: (prefix) =>
			`${prefix}_${Array.from({ length: 4 }, () =>
				Math.floor(next() * 0x1_0000_0000)
					.toString(16)
					.padStart(8, "0"),
			).join("")}`,
	};
}
