FROM denoland/deno:alpine-2.9.10

# The port that your application listens to.
EXPOSE 3021

ENV PORT=3021
ENV DENO_NO_UPDATE_CHECK=1

WORKDIR /app

RUN chown -R deno:deno /app

# Install system dependencies
RUN apk add --no-cache unzip ffmpeg

# Prefer not to run as root.
USER deno

# These steps will be re-run upon each file change in your working directory:
COPY --chown=deno:deno . .

# Cache all dependencies (including dynamic worker entrypoints) at build time.
RUN deno cache ./src/app.ts ./src/services/worker/webp-worker.ts ./src/services/worker/ugoira-worker.ts

CMD ["run", "--cached-only", "--no-prompt", "--allow-all", "./src/app.ts"]
