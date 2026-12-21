ARG BASE_IMAGE=debian:bookworm-slim
FROM ${BASE_IMAGE}

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nginx-light \
        socat \
        curl \
        procps \
        iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY nginx.conf /etc/nginx/nginx.conf

# 一个正常首页：`/` 返回 200，未知路径返回 404，便于观察扫描类日志。
RUN mkdir -p /usr/share/nginx/html \
    && printf 'Sec-AI lab target\n' > /usr/share/nginx/html/index.html

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
