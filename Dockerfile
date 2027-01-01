# port49's container image (plan 7f, Task 1): one peer shape beside systemd
# and Kubernetes; nothing in port49 requires it (roadmap, "Deployment
# shapes").
#
#   target port49: the four static binaries on distroless, as uid 65532
#   target setup:  the compose stack's one-shot setup and etcd-init (root,
#                  alpine, etcdctl); never runs port49 itself

# Base images are pinned by digest (the tag is the comment); bump both together.
# The build stage runs on the builder's own architecture and cross-compiles, so
# an arm64 image needs no emulation: nothing after it runs a target binary.
# static-debian12:nonroot
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS base

# golang:1.26 (1.26.12, the current patch of the minor; a Go patch is often a security fix)
FROM --platform=$BUILDPLATFORM golang:1.26@sha256:32e4116251cf38ec753a68834050bf4c973d3fd6678ffc02a0d932d1bcd4b0f3 AS build
ARG TARGETOS TARGETARCH
# What the four binaries print for --version: the release's version, without the tag's v.
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -X github.com/blanketfish/port49/internal/version.Version=${VERSION}" -o /out/ \
      ./cmd/port49d ./cmd/port49-broker ./cmd/port49 ./cmd/port49-inventory ./deploy/compose/inventory-switch
# the five 0700 directories, as a tree COPY carries whole (see port49 below)
RUN install -d -m 0700 /out/tree/var/lib/port49-broker /out/tree/var/lib/port49-broker-inventory /out/tree/var/lib/port49-inventory /out/tree/var/spool/port49d /out/tree/run/port49
# Yubico's PIV attestation roots, which the shipped broker configs name. Mode 0644 is set here, not
# taken from the checkout: a builder's umask of 002 would make port49-broker refuse the file.
RUN install -D -m 0644 packaging/yubico/yubico-piv-attestation-roots.pem /out/tree/usr/share/port49/yubico-piv-attestation-roots.pem
# The base ships /var/local as root:staff 2775, which the layout check refuses (group write),
# and a COPY into an existing directory keeps the directory's own metadata. So the final image
# is the base's tree, corrected here, on scratch: /var/local becomes root:root 0755 and the
# one directory the base gives the nonroot user keeps it.
COPY --from=base / /rootfs/
RUN chown 65532:65532 /rootfs/home/nonroot && chown 0:0 /rootfs/var/local && chmod 00755 /rootfs/var/local

# v3.6.15
FROM gcr.io/etcd-development/etcd:v3.6.15@sha256:5ed4e32061aa061f970d6500629213e8579ef17571dcf9789074966acb9afad1 AS etcd

FROM scratch AS port49
COPY --from=build /rootfs/ /
# A file from the checkout takes its mode from the builder's umask (002 makes it group-writable), so
# each such COPY sets one (tests/shapes checks every one).
COPY --chmod=0644 LICENSE /LICENSE
# what the base image's config sets
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
WORKDIR /home/nonroot
COPY --from=build /out/port49d /out/port49-broker /out/port49 /out/port49-inventory /usr/local/bin/
# Each directory a process writes, 0700 and owned by the user it runs as. A
# named volume first mounted on one is created from it, ownership and mode
# included, so broker.state_dir passes port49-broker's check (writable by
# no group or other user; plan 7e, Ruling T15-b) on its first mount and on
# every one after; no fsGroup-like step is needed. Each COPY names the
# parent and so carries the directory itself with its mode: copying a
# directory's contents into a new one gives it 0755 on the classic builder.
# (This file needs BuildKit anyway: COPY --chmod. It names no # syntax= image,
# so the build runs the frontend that BuildKit itself has, and fetches none.)
# Root-owned, so the broker's file check passes (see tests/image).
COPY --from=build /out/tree/usr/share/port49/ /usr/share/port49/
COPY --from=build --chown=65532:65532 /out/tree/var/lib/ /var/lib/
COPY --from=build --chown=65532:65532 /out/tree/var/spool/ /var/spool/
COPY --from=build --chown=65532:65532 /out/tree/run/ /run/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/port49d"]

# alpine:3.22
FROM alpine:3.22@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f AS setup
COPY --from=etcd /usr/local/bin/etcdctl /usr/local/bin/etcdctl
COPY --from=build /out/port49d /out/inventory-switch /usr/local/bin/
COPY --chmod=0755 deploy/compose/setup.sh deploy/compose/etcd-init.sh /usr/local/bin/
ENTRYPOINT ["/bin/sh"]
