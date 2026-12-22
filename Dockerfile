FROM python:3.14-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e

# Require Debian's shadow-utils security update or a newer revision.
RUN apt-get update --error-on=any \
    && apt-get install -y --only-upgrade --no-install-recommends login.defs passwd \
    && for pkg in login.defs passwd; do \
         dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$pkg")" ge '1:4.17.5-0+deb13u1' || exit 1; \
       done \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN python -m pip uninstall --yes pip

COPY app.py .

USER 10001:10001

EXPOSE 8080

CMD ["python", "app.py"]
