# E8 runtime fixture. NODE_IMAGE is always a digest-pinned reference from
# runtimes.json; the build fails if it is not.
ARG NODE_IMAGE
FROM ${NODE_IMAGE}
WORKDIR /app
COPY app/package.json app/server.js ./
USER node
CMD ["node", "server.js"]
