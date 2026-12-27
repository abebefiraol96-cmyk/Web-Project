FROM php:8.2-apache

RUN apt-get update \
    && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng tesseract-ocr-amh poppler-utils zbar-tools \
    && rm -rf /var/lib/apt/lists/*

RUN docker-php-ext-install pdo_mysql \
    && a2enmod rewrite headers \
    && sed -ri 's!/var/www/html!/var/www/html/public!g' /etc/apache2/sites-available/*.conf \
    && sed -ri 's!/var/www/!/var/www/html/public!g' /etc/apache2/apache2.conf /etc/apache2/conf-available/*.conf

# Allow the 10 MB uploads set in config.php (PHP's default is 2 MB).
RUN printf '%s\n' 'upload_max_filesize=10M' 'post_max_size=12M' \
    > /usr/local/etc/php/conf.d/uploads.ini

COPY . /var/www/html
RUN mkdir -p /var/www/html/storage/uploads /var/www/html/storage/pki \
    && chown -R www-data:www-data /var/www/html/storage

ENV APP_ENV=production
WORKDIR /var/www/html
