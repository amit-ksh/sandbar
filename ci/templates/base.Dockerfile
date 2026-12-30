# What E2B's tests expect of the template `base`. Nothing of sandbar, virtax or E2B is in it.
FROM python:3.13-slim-trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git openssl procps sudo \
 && rm -rf /var/lib/apt/lists/*
