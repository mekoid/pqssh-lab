FROM debian:13-slim

RUN apt-get update && apt-get install -y \
    openssh-server openssh-client iproute2 \
    iputils-ping tcpdump time nano \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/ssh/ssh_host_*_key*

CMD ["/bin/bash"]
