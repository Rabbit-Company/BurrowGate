FROM oven/bun:1.5.0

USER root
RUN apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates openssl libcap2-bin nftables \
	&& rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --production --frozen-lockfile
COPY . .

RUN mkdir -p /app/data \
	&& chown -R bun:bun /app/data \
	&& chmod 0755 /app/docker-entrypoint.sh \
	&& setcap 'cap_net_bind_service=+ep' "$(readlink -f "$(command -v bun)")" \
	&& setcap 'cap_net_admin=+ep' "$(readlink -f "$(command -v nft)")"

EXPOSE 80 443 443/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD bun -e 'const response = await fetch("http://127.0.0.1/_burrowgate/health"); if (!response.ok) process.exit(1)'

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["bun", "src/index.ts"]