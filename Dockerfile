# Build the Quietly home server (or cmd/trust, which is not deployed yet).
#
#   docker build -t quietly-server --build-arg COMPONENT=server .
#
ARG COMPONENT=server

FROM golang:1.27.5-alpine AS build
ARG COMPONENT
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/quietly-${COMPONENT} ./cmd/${COMPONENT} \
 && ln -s quietly-${COMPONENT} /out/quietly-app

FROM alpine:3.24
RUN adduser -D -u 10001 quietly \
 && install -d -o quietly -g quietly -m 0700 /var/lib/quietly/attachments /var/lib/quietly/journal
# A new named volume takes over these directories with their owner.
# The binary has its own name, so that the operator's commands read as
# documented: docker compose exec server quietly-server admin ...
COPY --from=build /out/ /usr/local/bin/
USER quietly
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/quietly-app"]
