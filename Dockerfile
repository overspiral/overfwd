# Runtime image for the overfwd gateway.
#
# The binary is built ahead of time by the release workflow (native per-arch,
# stripped) and staged into the build context as `overfwd-<arch>`; this
# Dockerfile only packages it — it does not compile. The release binaries are
# built for the `-gnu` target (dynamically linked against glibc), so the runtime
# base is distroless `cc` (Debian 13), which ships glibc + libgcc_s. rustls with compiled-in
# `webpki-roots` means no OpenSSL/CA bundle is needed on top of that.
#
# TARGETARCH is set automatically by buildx (`amd64`/`arm64`) and selects the
# matching staged binary, so a COPY-only multi-arch build needs no emulation.
# Digest-pinned so builds are reproducible; Dependabot (docker ecosystem) bumps it.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
ARG TARGETARCH
COPY overfwd-${TARGETARCH} /usr/local/bin/overfwd
# Matches OVERFWD_BIND's default (0.0.0.0:8000); override OVERFWD_BIND to change.
EXPOSE 8000
USER nonroot
ENTRYPOINT ["/usr/local/bin/overfwd"]
