FROM node:22-alpine AS panel-builder
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable

WORKDIR /panel
COPY ./panel/package.json ./panel/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY ./panel ./
RUN pnpm build


FROM rust:1.100-alpine AS proxy-builder
RUN apk add --no-cache musl-dev

WORKDIR /build
COPY ./Cargo.toml ./Cargo.toml
COPY ./Cargo.lock ./Cargo.lock

# Build dependencies only, so they are cached until Cargo.toml/Cargo.lock change.
RUN mkdir -p ./src/server ./src/client
RUN echo "fn main() {println!(\"if you see this, the build broke\")}" > ./src/server/main.rs
RUN echo "fn main() {println!(\"if you see this, the build broke\")}" > ./src/client/main.rs
RUN cargo build --release
RUN rm -f ./target/release/deps/fkm_proxy_*

COPY . .
# The server binary embeds the panel.
COPY --from=panel-builder /panel/build ./panel/build
RUN cargo build --release
RUN cp -r ./target/release/fkm-proxy-server /build/proxy-server
RUN cp -r ./target/release/fkm-proxy-client /build/proxy-client


FROM alpine:latest AS proxy-server
COPY --from=proxy-builder /build/proxy-server /bin/proxy-server

ENTRYPOINT ["/bin/proxy-server"]


FROM nginx:alpine AS proxy-client
EXPOSE 80
COPY ./nginx/entrypoint.sh /entrypoint.sh

COPY --from=proxy-builder /build/proxy-client /bin/proxy-client
RUN chmod +x /bin/proxy-client

CMD ["/entrypoint.sh"]
