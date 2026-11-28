FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /bao-broker .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /bao-broker /bao-broker
USER nonroot:nonroot
EXPOSE 8080 8081
ENTRYPOINT ["/bao-broker"]
