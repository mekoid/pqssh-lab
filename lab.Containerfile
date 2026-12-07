FROM localhost/pqssh:lab AS experiment
COPY uji-pqssh.sh /usr/local/bin/uji-pqssh
RUN bash /usr/local/bin/uji-pqssh

FROM scratch
COPY --from=experiment /hasil/ /
