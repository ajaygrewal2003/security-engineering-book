# VULNERABLE Dockerfile - every line here is something real teams ship.
FROM node:latest

ARG NPM_TOKEN=LAB-FAKE-NPM-TOKEN-0000-not-real
ENV DB_PASSWORD=LabFakeDbPassw0rd!

WORKDIR /app
COPY . /app
RUN echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > .npmrc && \
    npm ci && \
    rm -f .npmrc
RUN rm -f /app/.env /app/deploy_key

ADD https://example.com/install.sh /tmp/install.sh
RUN curl -fsSL https://example.com/get-agent.sh | sh

EXPOSE 3000
CMD ["node", "server.js"]
