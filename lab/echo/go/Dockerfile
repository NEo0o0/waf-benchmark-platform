FROM golang:1.23-alpine AS builder

WORKDIR /build
COPY go.mod ./
COPY main.go ./
RUN go mod tidy && CGO_ENABLED=0 go build -o /echo-go .

FROM alpine:3.21

COPY --from=builder /echo-go /echo-go

EXPOSE 8080

ENTRYPOINT ["/echo-go"]
