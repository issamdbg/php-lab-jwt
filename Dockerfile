FROM php:8.4-cli

WORKDIR /app

# Production-like PHP settings for the lab (no stack traces in responses).
COPY php.ini /usr/local/etc/php/conf.d/zz-lab.ini

COPY . .
RUN mkdir -p storage \
    && chown -R www-data:www-data storage \
    && chmod 750 storage

USER www-data

EXPOSE 8085

# The server binds to all interfaces inside the container; compose.yaml only
# publishes it on 127.0.0.1 of the host.
CMD ["php", "-d", "opcache.enable=0", "-S", "0.0.0.0:8085", "-t", "public"]
