# Registry with the official images, can be replaced with a mirror.
ARG REGISTRY=docker.io/library
# local: build the binary here; ci: take dist/blackbox-ci-linux-amd64 built by the pipeline.
ARG ARTIFACT_SRC=local

FROM scratch AS build-ci
COPY dist/blackbox-ci-linux-amd64 /blackbox-ci

FROM ${REGISTRY}/golang:1.23-alpine AS build-local
WORKDIR /src
COPY go.mod ./
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /blackbox-ci ./cmd/blackbox-ci

FROM build-${ARTIFACT_SRC} AS build

# Alpine and not scratch: CI systems need a shell in the job image. CA certificates are included.
FROM ${REGISTRY}/alpine:3.21
RUN adduser -D -H blackbox
COPY --from=build --chmod=0755 /blackbox-ci /usr/local/bin/blackbox-ci
USER blackbox
ENTRYPOINT ["blackbox-ci"]
