# Ubuntu 24.04 environment for developing and running the tests on a Mac
#   docker build -t haetae-dev .
#   docker run --rm -it -v "$PWD":/src -w /src haetae-dev
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
      build-essential libcurl4-openssl-dev libjson-c-dev netcat-openbsd procps \
    && rm -rf /var/lib/apt/lists/*
CMD ["bash"]
