# AllVisor in a container. Guide: docs/docker.md
#   docker build -t allvisor:local .
# The base is fixed by its digest, which covers amd64 and arm64. To update it: docker buildx imagetools inspect ubuntu:24.04
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS base
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 openssh-client iputils-ping ca-certificates tzdata tini \
 && rm -rf /var/lib/apt/lists/* /var/log/*.log /var/log/apt \
 # ping works without privileges in a container; with this mark it could not even start once they are dropped
 && { setcap -r /usr/bin/ping 2>/dev/null || true; }

FROM base AS packages
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-venv
COPY requirements.txt /tmp/
# Behind a proxy that opens HTTPS, give its authority: docker build --secret id=ca,src=company-ca.pem …  It does not stay in the image
RUN --mount=type=secret,id=ca if [ -s /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi \
 && python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: -r /tmp/requirements.txt \
 && /opt/venv/bin/pip uninstall -y pip

FROM base
RUN groupadd -g 10001 allvisor && useradd -u 10001 -g 10001 -d /data -s /usr/sbin/nologin -M allvisor \
 && install -d -o 10001 -g 10001 -m 700 /data && install -d /etc/allvisor
COPY --from=packages /opt/venv /opt/venv
WORKDIR /opt/allvisor
COPY LICENSE THIRD-PARTY.md requirements.txt ./
COPY licenses licenses
COPY web web
COPY app app
RUN /opt/venv/bin/python -m compileall -q app
ENV PATH=/opt/venv/bin:/usr/bin:/bin \
    PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1 \
    ALLVISOR_CONTAINER=1 ALLVISOR_LISTEN=0.0.0.0 ALLVISOR_DATA=/data ALLVISOR_DATABASE_FILE=/etc/allvisor/database.yaml
USER 10001:10001
VOLUME /data
EXPOSE 8701
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=10s --start-period=90s --retries=3 CMD ["python", "-m", "app.health"]
ENTRYPOINT ["tini", "--", "python", "-m", "app"]
LABEL org.opencontainers.image.title="AllVisor" \
      org.opencontainers.image.description="One panel for ESXi, vCenter, Proxmox, Hyper-V, XCP-ng, KVM, Nutanix, oVirt and KubeVirt" \
      org.opencontainers.image.vendor="NUTRADELIS S.L." \
      org.opencontainers.image.version="1.3.0" \
      org.opencontainers.image.licenses="LicenseRef-AllVisor"
