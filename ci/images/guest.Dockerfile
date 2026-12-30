# The guest service: files the worker puts into each machine beside the image it boots.
FROM scratch
COPY sandbar-guest envd /bin/
