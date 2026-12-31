import { byId } from "../admin-shared.js";
import { api, queryString } from "./api.js";
import { renderActive } from "./connections.js";
import { rangeQuery } from "./date-range.js";
import { formatBytes, formatNumber, rangeDurationLabel } from "./format.js";
import { loadGeoMapGeometry, renderAsnList, renderGeoMap } from "./geo.js";
import { store } from "./store.js";

export async function loadOverview() {
	await loadGeoMapGeometry();
	const result = await api(`/streams/overview?${queryString({ streamId: store.selectedStreamId, ...rangeQuery() })}`);
	const rangeLabel = rangeDurationLabel(Number(result.rangeTo) - Number(result.rangeFrom));
	byId("rangeConnectionsLabel").textContent = `Connections (${rangeLabel})`;
	byId("uniqueIpsLabel").textContent = `Unique IPs (${rangeLabel})`;
	byId("clientToUpstreamLabel").textContent = `Client to origin (${rangeLabel})`;
	byId("upstreamToClientLabel").textContent = `Origin to client (${rangeLabel})`;
	byId("rangeErrorsLabel").textContent = `Errors (${rangeLabel})`;
	byId("rangeBlockedLabel").textContent = `Blocked (${rangeLabel})`;
	byId("rangeConnections").textContent = formatNumber(result.connections);
	byId("uniqueIps").textContent = formatNumber(result.uniqueIps);
	byId("rangeErrors").textContent = formatNumber(result.errors);
	byId("rangeBlocked").textContent = formatNumber(result.blocked);
	byId("clientToUpstream").textContent = formatBytes(result.clientToUpstreamBytes);
	byId("upstreamToClient").textContent = formatBytes(result.upstreamToClientBytes);
	store.geoStatus = result.geoip;
	store.geoData.events = result.countries.map((item) => ({ countryCode: item.countryCode, count: Number(item.connections) }));
	store.geoData.bandwidth = result.countries.map((item) => ({ countryCode: item.countryCode, count: Number(item.bytes) }));
	store.geoData.blocked = result.countries.map((item) => ({ countryCode: item.countryCode, count: Number(item.blocked) }));
	renderActive(result.active);
	renderGeoMap();
	renderAsnList(result.asns ?? []);
}
