FROM python:3.14-alpine AS builder

RUN apk --no-cache upgrade && apk --no-cache add git

WORKDIR /opt/injector_common
COPY --from=injector_common ./ ./

WORKDIR /
RUN git clone https://github.com/OpenAEV-Platform/client-python

RUN pip3 install --no-cache-dir -U pip certifi

# poetry version available on Ubuntu 24.04
RUN pip3 install --no-cache-dir poetry==2.3.2 \
    && poetry config installer.re-resolve false \
    && poetry config virtualenvs.create false

ARG installdir=/opt/injector
ADD . ${installdir}
WORKDIR ${installdir}
RUN poetry install --only main

FROM python:3.14-alpine AS runner

RUN apk --no-cache upgrade
RUN pip install --no-cache-dir -U pip certifi

WORKDIR /opt/injector_common
COPY --from=injector_common ./ ./

ARG installdir=/opt/injector
WORKDIR ${installdir}
COPY --from=builder ${installdir} ${installdir}
COPY --from=builder /usr/local/lib/python3.14/site-packages /usr/local/lib/python3.14/site-packages

# Declare the build argument
ARG PYOAEV_GIT_BRANCH_OVERRIDE

RUN if [[ ${PYOAEV_GIT_BRANCH_OVERRIDE} ]] ; then \
        echo "Forcing specific version of client-python" && \
        apk add --no-cache git && \
        pip install --no-cache-dir pip3-autoremove && \
        pip-autoremove pyoaev -y && \
        pip install --no-cache-dir git+https://github.com/OpenAEV-Platform/client-python@${PYOAEV_GIT_BRANCH_OVERRIDE} ; \
    fi

# renovate: datasource=github-releases depName=projectdiscovery/nuclei
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_URL=https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip
ADD ${NUCLEI_URL} /tmp
RUN unzip /tmp/nuclei_${NUCLEI_VERSION}_linux_amd64.zip -d /usr/local/bin/

# Bundle the nuclei templates into the image at build time. Without this the
# container starts with NO templates on an ephemeral filesystem and re-downloads
# them on every restart, and a scan consumed during that first download reads a
# half-written template tree (intermittent empty/errored/hung scans). With the
# templates baked in, a fresh container can scan immediately; the injector still
# refreshes them synchronously at startup and periodically afterwards.
RUN nuclei -update-templates

# Set by CI to the built commit, shown on the injector page of the platform
ARG INJECTOR_COMMIT
ENV INJECTOR_COMMIT=${INJECTOR_COMMIT}

CMD ["python3", "-m", "nuclei.openaev_nuclei"]
