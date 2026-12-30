# The template `httpbin` of E2B's tests answers on port 8080. Its own image has no shell, which envd runs commands by.
FROM ghcr.io/mccutchen/go-httpbin:2.26.0 AS httpbin
FROM debian:trixie-slim
COPY --from=httpbin /bin/go-httpbin /bin/go-httpbin
