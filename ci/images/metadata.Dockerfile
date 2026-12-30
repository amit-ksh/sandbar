FROM scratch
COPY sandbar-metadata /bin/
ENTRYPOINT ["/bin/sandbar-metadata"]
