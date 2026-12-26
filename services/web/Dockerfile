FROM node:22-alpine
LABEL dockerhue.lang=gateway
WORKDIR /app
# Runtime files only; *.test.js stays out of the image.
COPY server.js ./
COPY lib/ ./lib/
COPY public/ ./public/
USER node
EXPOSE 8080
CMD ["node", "server.js"]
