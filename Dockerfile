# FROM golang:1.25-alpine AS builder
# Mirrors of docker.io/library images, kept in sync by
# .github/workflows/mirror-images.yml (avoids Docker Hub / ECR pull rate limits)
FROM ghcr.io/fosrl/olm/golang:1.27-alpine AS builder

# Install git and ca-certificates
RUN apk --no-cache add ca-certificates git tzdata

# Set the working directory inside the container
WORKDIR /app

# Copy go mod and sum files
COPY go.mod go.sum ./

# Download all dependencies
RUN go mod download

# Copy the source code into the container
COPY . .

# Build the application
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w -X main.olmVersion=${VERSION}" -o /olm

FROM ghcr.io/fosrl/olm/alpine:3.25 AS runner

RUN apk --no-cache add ca-certificates tzdata iputils

COPY --from=builder /olm /usr/local/bin/
COPY entrypoint.sh /

RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
CMD ["olm"]