FROM python:3.15-alpine AS builder

RUN apk --no-cache upgrade && apk --no-cache add git curl

WORKDIR /opt/injector_common
COPY --from=injector_common ./ ./

WORKDIR /
RUN git clone https://github.com/OpenAEV-Platform/client-python

RUN pip install --no-cache-dir -U pip certifi

# poetry version available on Ubuntu 24.04
RUN python3 -m pip install --no-cache-dir poetry==2.3.2 \
    && poetry config installer.re-resolve false \
    && poetry config virtualenvs.create false

ARG installdir=/opt/injector
ADD . ${installdir}
WORKDIR ${installdir}
RUN poetry install --only main && \
    python3 -m pip install --no-cache-dir -U pip certifi

FROM python:3.15-alpine AS runner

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

# Verify AWS CLI is installed
RUN aws --version || echo "AWS CLI installation verification"

# Set environment variables for AWS
ENV AWS_HOME=/root/.local/share/aws
# Create AWS data directory
RUN mkdir -p ${AWS_HOME}

CMD ["python3", "-m", "aws.openaev_aws"]
