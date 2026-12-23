# Obligo plus syft, the one external tool image scans need.
#
#   docker build -t obligo .
#   docker run --rm -v "$PWD:/scan" obligo scan codebase /scan -c /scan/context.yaml
#   docker run --rm -v "$PWD:/scan" obligo scan docker redis:7.4.1 -c /scan/context.yaml
#
# syft pulls images straight from the registry. Images that exist only in the
# local daemon need: -v /var/run/docker.sock:/var/run/docker.sock
FROM anchore/syft:v1.58.0 AS syft

FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/aman99dex/Obligo" \
      org.opencontainers.image.description="Deployment-context-aware license compliance scanner" \
      org.opencontainers.image.licenses="MIT"

COPY --from=syft /syft /usr/local/bin/syft
COPY . /src
RUN pip install --no-cache-dir /src && rm -rf /src

ENTRYPOINT ["obligo"]
CMD ["--help"]
