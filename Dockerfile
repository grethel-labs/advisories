# Both base images are pinned by digest. To update, look the new digest up
# (for example with `docker buildx imagetools inspect python:3.13-alpine3.24`)
# and change the tag and the digest together.
ARG PYTHON_IMAGE=python:3.13-alpine3.24@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/advisories
WORKDIR /src
# Dependencies first, exactly as locked; the project itself in a second step.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md LICENSE NOTICE ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM ${PYTHON_IMAGE}
# pip is not needed at run time.
RUN python -m pip uninstall --yes pip \
    && addgroup -g 10001 advisories \
    && adduser -D -H -u 10001 -G advisories -h /data advisories \
    && mkdir /data \
    && chown 10001:10001 /data
COPY --from=build /opt/advisories /opt/advisories
COPY LICENSE NOTICE /usr/share/licenses/advisories/
ENV PATH=/opt/advisories/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ADVISORIES_DATA_DIR=/data \
    ADVISORIES_HOST=0.0.0.0
# The service writes below /data only; everything else can be read-only.
USER 10001:10001
VOLUME /data
EXPOSE 8080
STOPSIGNAL SIGTERM
ENTRYPOINT ["advisories"]
CMD ["serve"]
