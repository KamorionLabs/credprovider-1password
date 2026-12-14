# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The 1Password SDK runs its core as WebAssembly (wazero): no cgo needed.
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/op-credential-provider ./cmd/op-credential-provider

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/op-credential-provider /op-credential-provider
USER 65532:65532
ENTRYPOINT ["/op-credential-provider"]
