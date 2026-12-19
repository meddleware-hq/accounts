# The Meddleware identity provider image: upstream Keycloak with its build-time options baked in (ADR-0016, FU-0194).
#
# Why an optimised image: the pod runs with a read-only root filesystem, and `start --optimized` writes nothing outside /tmp and the data directory
# (both emptyDir volumes), whereas a plain `start` re-augments Keycloak on every boot and needs a writable /opt/keycloak (proved by the spike,
# k8s/base/auth/tests/keycloak-spike in the Meddleware workspace). Run it with: start --optimized, plus the runtime options as KC_* variables.

# The upstream image, pinned by digest (the exact bytes are fixed; Dependabot moves the pin). quay.io/keycloak/keycloak publishes no cosign signature, so
# the digest pin plus the Trivy scan of the result in CI is the control.
FROM quay.io/keycloak/keycloak:26.8.3@sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222

# OCI labels: who built this and from what (the release workflow overrides VERSION).
ARG VERSION=dev
LABEL org.opencontainers.image.title="accounts" \
      org.opencontainers.image.description="Keycloak with build-time options baked in, for the Meddleware identity layer" \
      org.opencontainers.image.source="https://github.com/meddleware-hq/accounts" \
      org.opencontainers.image.licenses="0BSD" \
      org.opencontainers.image.version="${VERSION}"

# The platform's login theme (ADR-0016, FU-0182): templates, one stylesheet on the design tokens, two small scripts. Keycloak reads themes from this directory at run time.
COPY --chown=1000:0 theme/ /opt/keycloak/themes/

# Build-time options only: the database vendor (PostgreSQL), and the health and metrics endpoints on the management port. Everything else (database
# URL, hostname, proxy headers, the bootstrap admin) is a runtime option, so one image serves every instance.
RUN /opt/keycloak/bin/kc.sh build --db=postgres --health-enabled=true --metrics-enabled=true

# The login theme is copied above (`theme/`); any provider JAR would be added here (none is needed today).

# Runs as the image's own non-root user (uid 1000); the platform's manifests set it explicitly too.
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
# The default command: the optimised start. Runtime options come from KC_* environment variables.
CMD ["start", "--optimized"]
