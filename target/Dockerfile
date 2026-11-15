# Intentionally weak lab target. Never deploy this image outside the VPCSentry lab.
#
# The weak TLS endpoint must be able to *negotiate* RC4 and 3DES, not merely
# list them in a config file. Current distribution OpenSSL builds compile those
# algorithms out, so this image builds OpenSSL 1.1.1 with weak SSL ciphers
# enabled and links nginx against it.
FROM alpine:3.14 AS builder

RUN apk add --no-cache build-base linux-headers perl pcre-dev zlib-dev curl tar

ARG OPENSSL_VERSION=1.1.1w
ARG NGINX_VERSION=1.24.0
WORKDIR /usr/src

RUN curl -fsSLO "https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz" \
    && tar xzf "openssl-${OPENSSL_VERSION}.tar.gz" \
    && cd "openssl-${OPENSSL_VERSION}" \
    && ./config --prefix=/opt/openssl --openssldir=/opt/openssl shared no-tests \
           enable-weak-ssl-ciphers \
    && make -j"$(nproc)" \
    && make install_sw

RUN curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
    && tar xzf "nginx-${NGINX_VERSION}.tar.gz" \
    && cd "nginx-${NGINX_VERSION}" \
    && ./configure \
           --prefix=/usr/local/nginx \
           --sbin-path=/usr/sbin/nginx \
           --conf-path=/etc/nginx/nginx.conf \
           --pid-path=/run/nginx/nginx.pid \
           --error-log-path=/var/log/nginx/error.log \
           --http-log-path=/var/log/nginx/access.log \
           --with-http_ssl_module \
           --with-http_v2_module \
           --with-cc-opt="-I/opt/openssl/include" \
           --with-ld-opt="-L/opt/openssl/lib -Wl,-rpath,/opt/openssl/lib" \
    && make -j"$(nproc)" \
    && make install


FROM alpine:3.14

RUN apk add --no-cache \
        bash \
        curl \
        libgcc \
        openssh \
        pcre \
        python3 \
        tcpdump \
        zlib

# Weak-cipher-capable OpenSSL and the nginx built against it.
COPY --from=builder /opt/openssl /opt/openssl
# install_sw does not install the sample config; req needs it for defaults.
COPY --from=builder /usr/src/openssl-1.1.1w/apps/openssl.cnf /opt/openssl/openssl.cnf
COPY --from=builder /usr/sbin/nginx /usr/sbin/nginx
COPY --from=builder /usr/local/nginx /usr/local/nginx
ENV LD_LIBRARY_PATH=/opt/openssl/lib
ENV PATH=/opt/openssl/bin:$PATH

# Weak, documented lab credentials (see target/README.md).
RUN adduser -D -s /bin/sh lab \
    && echo 'lab:labpass' | chpasswd

COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY admin/app.py /opt/admin/app.py
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh \
    && mkdir -p /run/nginx /var/log/nginx /etc/nginx/certs /evidence \
    && ssh-keygen -A

EXPOSE 22 8080 8443 9443

HEALTHCHECK --interval=5s --timeout=3s --retries=12 \
    CMD curl -fsS http://127.0.0.1:8080/health >/dev/null \
     && curl -kfsS https://127.0.0.1:8443/ >/dev/null || exit 1

ENTRYPOINT ["/entrypoint.sh"]
