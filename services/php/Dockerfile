FROM php:8.3-cli-alpine
LABEL dockerhue.lang=php
WORKDIR /app
COPY index.php .
# www-data (uid 82) ships with the official PHP Alpine image.
USER www-data
EXPOSE 8080
CMD ["php", "-S", "0.0.0.0:8080", "index.php"]
