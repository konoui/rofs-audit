# The published image, see .github/workflows/release.yml. test/kubernetes.sh tests it.
FROM scratch
ARG TARGETARCH
COPY dist/$TARGETARCH/rofs-audit /
ENTRYPOINT ["/rofs-audit"]
LABEL org.opencontainers.image.source=https://github.com/konoui/rofs-audit
