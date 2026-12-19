# Invented fixture for NeonREA tests; never built or run.
FROM node:latest AS web
WORKDIR /web
COPY package.json ./
RUN npm install && npm run build

FROM python:3.12-slim
ENV APP_MODE=fixture \
    APP_HINT=FAKE-DOCKERFILE-ENV-MARKER
WORKDIR /app
COPY --from=web /web/dist ./static
COPY tools/ ./tools/
RUN useradd --create-home app
USER app
EXPOSE 8000
CMD ["python", "tools/season.py"]
