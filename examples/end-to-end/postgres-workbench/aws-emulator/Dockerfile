# Official AWS Emulator Docker build (from AWS Emulator User Guide:
# https://docs.aws.amazon.com/emulator/latest/userguide/getting-started-docker.html)
# Note: aws/aws-emulator RDS PostgreSQL runs an in-memory SQLite-backed wire protocol,
# which does NOT implement pg_advisory_xact_lock, hashtextextended, PL/pgSQL trigger
# functions, PARTITION BY RANGE, or FOR UPDATE SKIP LOCKED CTEs required by Kest's
# PostgresCoalescedStore. Use this container for RDS control-plane emulation alongside
# the real PostgreSQL 17 service in docker-compose.yml.
FROM public.ecr.aws/amazonlinux/amazonlinux:2023-minimal@sha256:115cd96018a95d1e173735e9f947986b0fe2bd6015e4e3f6e9dea9130f303c65

RUN curl -fsSL "https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-$(uname -m).rpm" \
    -o /tmp/aws-emulator.rpm \
    && rpm -i /tmp/aws-emulator.rpm \
    && rm /tmp/aws-emulator.rpm \
    && mkdir -p /home/emulator \
    && chown 1000 /home/emulator

USER 1000
ENV HOME=/home/emulator
ENV EMULATOR_BIND_ADDRESS=0.0.0.0
ENTRYPOINT ["aws-emulator"]
