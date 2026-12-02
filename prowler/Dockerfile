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

# Install Prowler, like the netexec injector installs its CLI, in its own
# virtual environment: the Prowler wheel ships a top-level `prowler` package
# (same import name as this injector) and pins pydantic==2.12.5, so it cannot
# share the injector's environment. lz4 and zstd have no musl wheels.
# renovate: datasource=pypi depName=prowler
ARG PROWLER_VERSION=5.36.0
RUN apk --no-cache add \
    gcc \
    musl-dev
RUN apk add --repository=https://dl-cdn.alpinelinux.org/alpine/v3.22/main --no-cache python3=~3.12 python3-dev=~3.12
RUN python3.12 -m venv /opt/prowler \
    && /opt/prowler/bin/python -m pip install --no-cache-dir "prowler==${PROWLER_VERSION}" \
    && ln -s /opt/prowler/bin/prowler /usr/local/bin/prowler

CMD ["python3", "-m", "prowler"]
