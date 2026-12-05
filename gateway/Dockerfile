# AgentGate Go services: gateway, auditor, loadgen, demo MCP server.
# One image, one binary per container (set via `command`).
# The compiler runs on the build machine's own platform and cross-compiles for
# the target, so an amd64 image built on an arm64 laptop does not compile Go
# under emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ ./cmd/...

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
USER nonroot:nonroot
EXPOSE 8080 9102
ENTRYPOINT ["/usr/local/bin/agentgate-gateway"]
CMD ["serve"]
