# Mac에서 개발·시연용 Ubuntu 24.04 환경 (제출물 아님)
#   docker build -t haetae-dev .
#   docker run --rm -it -v "$PWD":/src -w /src haetae-dev
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
      build-essential libcurl4-openssl-dev libjson-c-dev libssl-dev netcat-openbsd procps \
    && rm -rf /var/lib/apt/lists/*
CMD ["bash"]
