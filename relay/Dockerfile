# SPDX-License-Identifier: MIT OR Apache-2.0
# Build from the repository root: docker build -f relay/Dockerfile -t icereport-relay .
FROM rust:1.99-slim AS build
WORKDIR /src
COPY . .
RUN cd relay && cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/relay/target/release/icereport-relay-server /usr/local/bin/icereport-relay
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/icereport-relay"]
