#!/bin/sh
set -e

if [ "$(id -u)" != "0" ]; then
	exec "$@"
fi

uid="${PUID:-$(id -u bun)}"
gid="${PGID:-$(id -g bun)}"
for value in "$uid" "$gid"; do
	case "$value" in
	"" | *[!0-9]*)
		echo "PUID and PGID must be numbers" >&2
		exit 1
		;;
	esac
done

if [ "$uid" = "0" ]; then
	exec "$@"
fi

switch=""
for caps in "--inh-caps=+net_bind_service --ambient-caps=+net_bind_service" "none"; do
	[ "$caps" = "none" ] && caps=""
	if setpriv --reuid="$uid" --regid="$gid" --clear-groups $caps true 2>/dev/null; then
		switch="setpriv --reuid=$uid --regid=$gid --clear-groups $caps"
		break
	fi
done

if [ -z "$switch" ]; then
	echo "BurrowGate keeps running as root because this container is not allowed to switch users" >&2
	exec "$@"
fi

mkdir -p /app/data
foreign() {
	find /app/data \( -path /app/data/crowdsec-engine -o -path /app/data/geoip \) -prune -o \( ! -user "$uid" -o ! -group "$gid" \) "$@"
}

if [ -n "$(foreign -print -quit)" ] && ! foreign -exec chown -h "$uid:$gid" {} + 2>/dev/null; then
	echo "BurrowGate keeps running as root because the data directory cannot be handed to user $uid" >&2
	exec "$@"
fi

exec $switch "$@"
