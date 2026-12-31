import type { Random } from "./random.ts";
import { BOTS, COUNTRY_WEIGHTS, HOSTILE_COUNTRY_WEIGHTS, NETWORKS, type DemoBot, type Network } from "./world.ts";

export type ClientKind = "visitor" | "integration" | "bot" | "attacker";

export interface Client {
	ip: string;
	country: string;
	network: Network;
	kind: ClientKind;
	bot: DemoBot | null;
	weight: number;
}

const TRANSIT_NETWORKS: readonly Network[] = [
	{ asn: 1299, org: "Arelion Sweden AB", countries: [], kind: "residential" },
	{ asn: 174, org: "Cogent Communications", countries: [], kind: "residential" },
	{ asn: 3356, org: "Level 3 Parent, LLC", countries: [], kind: "residential" },
	{ asn: 6939, org: "Hurricane Electric LLC", countries: [], kind: "hosting" },
	{ asn: 9002, org: "RETN Limited", countries: [], kind: "hosting" },
];
const DOCUMENTATION_BLOCKS = ["192.0.2", "198.51.100", "203.0.113"];

export interface ClientPool {
	visitors: Client[];
	integrations: Client[];
	bots: Client[];
	attackers: Client[];
	pick(random: Random, clients: Client[]): Client;
}

export function createClientPool(random: Random): ClientPool {
	const addresses: string[] = [];
	for (const block of DOCUMENTATION_BLOCKS) for (let host = 1; host <= 254; host++) addresses.push(`${block}.${host}`);
	for (let index = addresses.length - 1; index > 0; index--) {
		const swap = random.integer(0, index);
		[addresses[index], addresses[swap]] = [addresses[swap]!, addresses[index]!];
	}
	const takeAddress = (): string => {
		const address = addresses.pop();
		if (address) return address;
		const group = () => random.integer(0, 0xffff).toString(16);
		return `2001:db8:${group()}:${group()}::${group()}`;
	};
	const networkFor = (country: string, kinds: readonly Network["kind"][]): Network => {
		const local = NETWORKS.filter((network) => network.countries.includes(country) && kinds.includes(network.kind));
		if (local.length) return random.pick(local);
		const fallback = TRANSIT_NETWORKS.filter((network) => kinds.includes(network.kind));
		return random.pick(fallback.length ? fallback : TRANSIT_NETWORKS);
	};
	const weight = () => 1 / (0.04 + random.next() ** 2.2);
	const visitors: Client[] = Array.from({ length: 900 }, () => {
		const country = random.weighted(COUNTRY_WEIGHTS);
		const address = random.chance(0.3)
			? `2001:db8:${random.integer(0, 0xffff).toString(16)}:${random.integer(0, 0xffff).toString(16)}::${random.integer(1, 0xffff).toString(16)}`
			: takeAddress();
		return { ip: address, country, network: networkFor(country, ["residential", "mobile"]), kind: "visitor", bot: null, weight: weight() };
	});
	const integrations: Client[] = Array.from({ length: 46 }, () => {
		const network = random.pick(NETWORKS.filter((entry) => entry.kind === "cloud" || entry.kind === "hosting"));
		return { ip: takeAddress(), country: random.pick(network.countries), network, kind: "integration", bot: null, weight: weight() * 3 };
	});
	const bots: Client[] = BOTS.flatMap((bot) => {
		const network = NETWORKS.find((entry) => entry.asn === bot.network)!;
		return Array.from({ length: 3 }, () => ({
			ip: takeAddress(),
			country: random.pick(network.countries),
			network,
			kind: "bot" as const,
			bot,
			weight: bot.weight,
		}));
	});
	const attackers: Client[] = Array.from({ length: 150 }, () => {
		const country = random.weighted(HOSTILE_COUNTRY_WEIGHTS);
		return { ip: takeAddress(), country, network: networkFor(country, ["hosting", "cloud", "residential"]), kind: "attacker", bot: null, weight: weight() };
	});
	const totals = new Map<Client[], number>();
	return {
		visitors,
		integrations,
		bots,
		attackers,
		pick(source, clients) {
			let total = totals.get(clients);
			if (total === undefined) {
				total = clients.reduce((sum, client) => sum + client.weight, 0);
				totals.set(clients, total);
			}
			let roll = source.next() * total;
			for (const client of clients) {
				roll -= client.weight;
				if (roll <= 0) return client;
			}
			return clients[clients.length - 1]!;
		},
	};
}
