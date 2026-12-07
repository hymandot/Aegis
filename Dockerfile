FROM node:22.15.0-bookworm-slim AS dashboard
WORKDIR /build/dashboard
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY dashboard/tsconfig.json ./
COPY dashboard/src ./src
RUN npm run build

FROM rust:1.91.1-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY .cargo ./.cargo
COPY gateway/src ./gateway/src
COPY gateway/tests ./gateway/tests
COPY dashboard/public ./dashboard/public
COPY --from=dashboard /build/dashboard/dist ./dashboard/dist
COPY native ./native
RUN cargo build --locked --release -j 2 && g++ -O2 -std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Werror native/simulator.cpp -o /build/aegis-simulator

FROM python:3.13.5-slim-bookworm
ENV PYTHONPATH=/app/python PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /app
COPY --from=build /build/target/release/aegis-edge /usr/local/bin/aegis-edge
COPY --from=build /build/aegis-simulator /usr/local/bin/aegis-simulator
COPY python/aegis ./python/aegis
USER 65532:65532
EXPOSE 8080 8883
ENTRYPOINT ["aegis-edge"]
